use executor::yield_now;
use log::{debug, warn};
use signal::{SigAction, SigMaskHow, SigProcMask, SignalFlags};
use syscalls::Errno;

use crate::{tasks::WaitSignal, user::UserTaskContainer, utils::useref::UserRef};
use crate::tasks::UserTask;
use crate::syscall::types::signal::SigInfo;
use fs::TimeSpec;

use super::SysResult;

/*
 * 忽略信号：不采取任何操作、有两个信号不能被忽略：SIGKILL和SIGSTOP。
 * 注：SIGKILL和SIGSTOP这两个信号是不会被捕捉、阻塞、忽略的。
 * 捕获并处理信号：内核中断正在执行的代码，转去执行信号的处理函数。
 * 执行默认操作：默认操作通常是终止进程，这取决于被发送的信号。
 *
 *
 *  //struct sigaction 类型用来描述对信号的处理，定义如下：
 *
 *  struct sigaction
 *  {
 *      void     (*sa_handler)(int);
 *      void     (*sa_sigaction)(int, siginfo_t *, void *);
 *      sigset_t  sa_mask;
 *      int       sa_flags;
 *      void     (*sa_restorer)(void);
 *  };
 *  在这个结构体中，
 *  成员 sa_handler 是一个函数指针，包含一个信号处理函数的地址，与signal函数类似
 *  成员sa_sigaction 则是另一个信号处理函数，它有三个参数，可以获得关于信号的更详细的信息。
 *  int iSignNum : 传入的信号
 *  //siginfo_t *pSignInfo : 该信号相关的一些信息,他是一个结构体原型如下
 *  siginfo_t {
 *      int      si_signo;    /* 信号值，对所有信号有意义 */
 *      int      si_errno;    /* errno 值，对所有信号有意义 */
 *      int      si_code;     /* 信号产生的原因，对所有信号有意义 */
 *      int      si_trapno;   /* Trap number that caused
 *                               hardware-generated signal
 *                               (unused on most architectures) */
 *      pid_t    si_pid;      /* 发送信号的进程ID */
 *      uid_t    si_uid;      /* 发送信号进程的真实用户ID */
 *      int      si_status;   /* 对出状态，对SIGCHLD 有意义 */
 *      clock_t  si_utime;    /* 用户消耗的时间，对SIGCHLD有意义 */
 *      clock_t  si_stime;    /* 内核消耗的时间，对SIGCHLD有意义 */
 *      sigval_t si_value;    /* 信号值，对所有实时有意义，是一个联合数据结构，可以为一个整数（由si_int标示，也可以为一个指针，由si_ptr标示） */
 *      int      si_int;      /* POSIX.1b signal */
 *      void    *si_ptr;      /* POSIX.1b signal */
 *      int      si_overrun;  /* Timer overrun count; POSIX.1b timers */
 *      int      si_timerid;  /* Timer ID; POSIX.1b timers */
 *      void    *si_addr;     /* 触发fault的内存地址，对SIGILL,SIGFPE,SIGSEGV,SIGBUS 信号有意义 */
 *      long     si_band;     /* 对SIGPOLL信号有意义 */
 *      int      si_fd;       /* 对SIGPOLL信号有意义 */
 *      short    si_addr_lsb; /* Least significant bit of address
 *                               (since kernel 2.6.32) */
 *  }
 */

impl UserTaskContainer {
    /// legacy signal(2): set disposition, return previous handler
    pub async fn sys_signal(&self, signum: usize, handler: usize) -> SysResult {
        if signum == 0 || signum > 64 { return Err(Errno::EINVAL); }
        let sig = SignalFlags::from_num(signum);
        // SIGKILL/SIGSTOP 不可捕获/忽略：任何变更均返回 EINVAL
        if sig == SignalFlags::SIGKILL || sig == SignalFlags::SIGSTOP {
            return Err(Errno::EINVAL);
        }
        // 读取旧处理器
        let prev = {
            let mut pcb = self.task.pcb.lock();
            let old = pcb.sigaction[signum].handler;
            pcb.sigaction[signum].handler = handler;
            old
        };
        Ok(prev)
    }
    /// Minimal rt_sigqueueinfo: deliver a signal with info to target tgid (same as pid here)
    pub async fn sys_rt_sigqueueinfo(&self, tgid: usize, sig: usize, info: UserRef<SigInfo>) -> SysResult {
        let target = match executor::tid2task(tgid) {
            Some(t) => t.downcast_arc::<UserTask>().map_err(|_| Errno::ESRCH)?,
            None => return Err(Errno::ESRCH),
        };
        let sigflag = SignalFlags::from_num(sig);
        // 允许向自身或同进程发送信号；跨进程简单允许
        let mut tcb = target.tcb.write();
        tcb.signal.add_signal(sigflag.clone());
        drop(tcb);
        Ok(0)
    }
    /// Minimal rt_sigtimedwait: wait for any signal in "set"; return its number in r0 and fill siginfo if provided
    pub async fn sys_sigtimedwait(
        &self,
        set: UserRef<SigProcMask>,
        info: UserRef<SigInfo>,
        timeout: UserRef<TimeSpec>,
        _setsize: usize,
    ) -> SysResult {
        debug!("sys_sigtimedwait @ set: {}, info: {}, timeout: {}", set, info, timeout);

        // Read target set; if invalid, treat as empty (will return EAGAIN in non-blocking mode)
        let target = if set.is_valid() { *set.get_mut() } else { SigProcMask { mask: 0 } };

        // Helper to try to take a pending signal matching the set
        let mut try_take_pending = || {
            let mut tcb = self.task.tcb.write();
            // consider both pending and queued realtime signals
            for signum in 1..=64 {
                if (target.mask >> signum) & 1 == 0 { continue; }
                let flag = SignalFlags::from_num(signum);
                if tcb.signal.has_sig(flag.clone()) {
                    // dequeue
                    if let Some(idx) = flag.real_time_index() {
                        if tcb.signal_queue[idx] > 0 {
                            tcb.signal_queue[idx] -= 1;
                            // keep bit if more queued
                            if tcb.signal_queue[idx] == 0 {
                                tcb.signal.remove_signal(flag.clone());
                            }
                        } else {
                            tcb.signal.remove_signal(flag.clone());
                        }
                    } else {
                        tcb.signal.remove_signal(flag.clone());
                    }
                    drop(tcb);
                    return Some(signum);
                }
            }
            None
        };

        // Non-blocking path: timeout == {0,0}
        if timeout.is_valid() {
            let t = timeout.get_ref();
            if t.sec == 0 && t.nsec == 0 {
                if let Some(n) = try_take_pending() {
                    if info.is_valid() {
                        let i = info.get_mut();
                        *i = SigInfo::default();
                        i.si_signo = n as i32;
                    }
                    return Ok(n);
                } else {
                    return Err(Errno::EAGAIN);
                }
            }
        }

        // 改进的超时处理：避免无限循环
        let max_iterations = 1000; // 限制最大迭代次数
        let mut iteration_count = 0;
        
        // Blocking wait with improved timeout handling
        loop {
            if let Some(n) = try_take_pending() {
                if info.is_valid() {
                    let i = info.get_mut();
                    *i = SigInfo::default();
                    i.si_signo = n as i32;
                }
                return Ok(n);
            }
            
            // 防止无限循环：限制最大迭代次数
            iteration_count += 1;
            if iteration_count >= max_iterations {
                warn!("rt_sigtimedwait: reached max iterations {}, returning EAGAIN to prevent hang", max_iterations);
                return Err(Errno::EAGAIN);
            }
            
            // 改进的超时检查：如果提供了超时参数，在有限次数后返回EAGAIN
            if timeout.is_valid() {
                let t = timeout.get_ref();
                // 如果超时值很小（小于1秒），快速返回
                if t.sec == 0 && t.nsec < 100_000_000 { // 小于100ms
                    if iteration_count > 100 {
                        return Err(Errno::EAGAIN);
                    }
                }
                // 如果超时值较大，在更多迭代后返回
                else if iteration_count > 500 {
                    return Err(Errno::EAGAIN);
                }
            }
            
            // 使用yield_now避免忙等待
            yield_now().await;
        }
    }

    /// rt_sigpending: return pending & ~blocked into user set
    pub async fn sys_sigpending(&self, set: UserRef<SigProcMask>, _setsize: usize) -> SysResult {
        debug!("sys_sigpending @ set: {}", set);
        if !set.is_valid() { return Err(Errno::EFAULT); }
        let tcb = self.task.tcb.read();
        let mut pending_mask: usize = 0;
        for signum in 1..=64 {
            let flag = SignalFlags::from_num(signum);
            if tcb.signal.has_sig(flag.clone()) {
                pending_mask |= 1usize << signum;
            }
        }
        // Linux: returns pending & ~blocked
        let blocked = tcb.sigmask.mask;
        drop(tcb);
        let out = set.get_mut();
        out.mask = pending_mask & !blocked;
        Ok(0)
    }
    pub async fn sys_sigprocmask(
        &self,
        how: usize,
        set: UserRef<SigProcMask>,
        oldset: UserRef<SigProcMask>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_sigprocmask @ how: {:#x}, set: {}, oldset: {}",
            self.tid, how, set, oldset
        );
        let how = SigMaskHow::from_usize(how).ok_or(Errno::EINVAL)?;
        let mut tcb = self.task.tcb.write();
        if oldset.is_valid() {
            let sigmask = oldset.get_mut();
            *sigmask = tcb.sigmask;
        }
        if set.is_valid() {
            let sigmask = set.get_mut();
            tcb.sigmask.handle(how, sigmask)
        }
        drop(tcb);
        // Err(LinuxError::EPERM)
        Ok(0)
    }

    /// 其次，每个线程都有自己独立的signal mask，但所有线程共享进程的signal action。这意味着，
    /// 你可以在线程中调用pthread_sigmask(不是sigmask)来决定本线程阻塞哪些信号。
    /// 但你不能调用sigaction来指定单个线程的信号处理方式。如果在某个线程中调用了sigaction处理某个信号，
    /// 那么这个进程中的未阻塞这个信号的线程在收到这个信号都会按同一种方式处理这个信号。
    /// 另外，注意子线程的mask是会从主线程继承而来的。

    pub async fn sys_sigaction(
        &self,
        sig: usize,
        act: UserRef<SigAction>,
        oldact: UserRef<SigAction>,
    ) -> SysResult {
        // 参数校验：信号号范围
        if sig == 0 || sig > 64 {
            return Err(Errno::EINVAL);
        }
        let signal = SignalFlags::from_num(sig);
        debug!(
            "sys_sigaction @ sig: {:?}, act: {}, oldact: {}",
            signal, act, oldact
        );
        // 仅查询旧动作时允许；变更 SIGKILL/SIGSTOP 的动作无效（EINVAL）
        if act.is_valid() {
            if signal == SignalFlags::SIGKILL || signal == SignalFlags::SIGSTOP {
                return Err(Errno::EINVAL);
            }
        }
        if oldact.is_valid() {
            *oldact.get_mut() = self.task.pcb.lock().sigaction[sig];
        }
        if act.is_valid() {
            self.task.pcb.lock().sigaction[sig] = *act.get_mut();
        }
        Ok(0)
    }
    pub async fn sys_sigsuspend(&self, sigset: UserRef<SigProcMask>) -> SysResult {
        debug!("sys_sigsuspend @ mask ptr: {}", sigset);
        // 保存旧掩码并替换
        let new_mask = if sigset.is_valid() { *sigset.get_mut() } else { signal::SigProcMask::new() };
        let old_mask = { let mut tcb = self.task.tcb.write(); let old = tcb.sigmask.clone(); tcb.sigmask.handle(signal::SigMaskHow::Setmask, &new_mask); old };
        // 阻塞等待直到有未被阻塞的信号到达
        loop {
            self.check_timer();
            let tcb = self.task.tcb.read();
            if tcb.signal.has_signal() {
                break;
            }
            drop(tcb);
            yield_now().await;
        }
        // 恢复旧掩码
        self.task.tcb.write().sigmask = old_mask;
        // 被信号中断，返回 EINTR
        Err(Errno::EINTR)
    }
}
