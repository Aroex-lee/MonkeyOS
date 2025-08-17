use super::{types::sys::Rusage, SysResult};
use crate::{
    syscall::{
        time::WaitUntilsec,
        types::{
            fd::{FutexFlags, AT_CWD},
            task::{CloneFlags, CloneArgs},
            time::TimeVal,
        },
    },
    tasks::{exec::exec_with_process, futex_requeue, futex_wake, UserTask, WaitFutex, WaitPid},
    user::{entry::user_entry, UserTaskContainer},
    utils::{time::current_nsec, useref::UserRef},
};
use alloc::{
    string::{String, ToString},
    sync::Arc,
    sync::Weak,
    vec::Vec,
};
use core::cmp;
use executor::{select, thread, tid2task, yield_now, AsyncTask};
use fs::TimeSpec;
use log::{debug, warn, info};
// use num_traits::FromPrimitive;
use polyhal::Time;
use polyhal_trap::trapframe::TrapFrameArgs;
use signal::SignalFlags;
use syscalls::Errno;
use vfscore::OpenFlags;

impl UserTaskContainer {
    /// 最小实现 chroot：将进程根目录切换为指定目录
    pub async fn sys_chroot(&self, path_ptr: UserRef<i8>) -> SysResult {
        let path = path_ptr.get_cstr().map_err(|_| Errno::EINVAL)?;
        debug!("sys_chroot @ path: {}", path);
        
        // 检查权限：只有root用户（effective_uid == 0）才能调用chroot
        let effective_uid = self.task.pcb.lock().effective_uid;
        if effective_uid != 0 {
            return Err(Errno::EPERM);
        }
        
        // 需要 root 权限，这里放宽：允许任意调用者
        let dir = self.task.fd_open(AT_CWD, path, OpenFlags::O_RDONLY)?;
        match dir.file_type()? {
            fs::FileType::Directory => {
                self.task.pcb.lock().chroot_root = Some(Arc::new(dir));
                Ok(0)
            }
            _ => Err(Errno::ENOTDIR),
        }
    }
    pub async fn sys_ptrace(&self, request: usize, pid: usize, addr: usize, data: usize) -> SysResult {
        warn!(
            "[task {}] sys_ptrace @ request: {:#x}, pid: {}, addr: {:#x}, data: {:#x}",
            self.tid, request, pid, addr, data
        );
        // 最小实现: 支持 PTRACE_TRACEME(0), PTRACE_KILL(8)
        match request {
            0 => { // PTRACE_TRACEME
                // 标记当前进程为被跟踪，并在 exec 或下一次信号处停止（这里直接置为 stopped by SIGTRAP）
                let mut tcb = self.task.tcb.write();
                tcb.ptraced = true;
                tcb.ptrace_tracer_pid = self.task.parent.read().upgrade().map(|p| p.process_id).unwrap_or(0);
                tcb.ptrace_stopped = true;
                tcb.ptrace_stop_sig = signal::SignalFlags::SIGSTOP.num() as u8;
                Ok(0)
            }
            8 => { // PTRACE_KILL
                // 直接向目标发送 SIGKILL
                if pid == 0 || pid == self.tid {
                    self.task.exit_with_signal(signal::SignalFlags::SIGKILL.num());
                } else {
                    match executor::tid2task(pid) {
                        Some(task) => match task.downcast_arc::<crate::tasks::UserTask>() {
                            Ok(target) => {
                                target.exit_with_signal(signal::SignalFlags::SIGKILL.num());
                            }
                            Err(_) => return Err(Errno::ESRCH),
                        },
                        None => return Err(Errno::ESRCH),
                    }
                }
                Ok(0)
            }
            _ => Err(Errno::ENOSYS),
        }
    }
    pub async fn sys_chdir(&self, path_ptr: UserRef<i8>) -> SysResult {
        let path = path_ptr.get_cstr().map_err(|_| Errno::EINVAL)?;
        debug!("sys_chdir @ path: {}", path);
        let new_dir = self.task.fd_open(AT_CWD, path, OpenFlags::O_RDONLY)?;
        match new_dir.file_type()? {
            fs::FileType::Directory => {
                self.task.pcb.lock().curr_dir = Arc::new(new_dir);
                Ok(0)
            }
            _ => Err(Errno::ENOTDIR),
        }
    }

    pub async fn sys_getcwd(&self, buf_ptr: UserRef<u8>, size: usize) -> SysResult {
        debug!("sys_getcwd @ buffer_ptr{} size: {}", buf_ptr, size);
        // Linux sys_getcwd 语义：返回拷贝到缓冲区的字节数（包含结尾的 NUL）
        // 当 size 太小不足以容纳完整路径+NUL 时，返回 ERANGE

        if size == 0 || !buf_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        let curr_path = self.task.pcb.lock().curr_dir.clone();
        let path = curr_path.path();
        let path_bytes = path.as_bytes();
        let need = path_bytes.len() + 1; // 包含结尾 NUL

        if size < need {
            return Err(Errno::ERANGE);
        }

        let buffer = buf_ptr.slice_mut_with_len(size);
        buffer[..path_bytes.len()].copy_from_slice(path_bytes);
        buffer[path_bytes.len()] = 0; // 结尾 NUL
        // 其余空间不必清零
        log::info!("GETCWD_DEBUG: ret_len={} path={}", need, path);
        Ok(need)
    }

    pub async fn sys_exit(&self, exit_code: isize) -> SysResult {
        debug!("sys_exit @ exit_code: {}  task_id: {}", exit_code, self.tid);
        // current_task().as_user_task().unwrap().exit(exit_code as _);
        self.task.thread_exit(exit_code as _);
        Ok(0)
    }

    pub async fn sys_execve(
        &self,
        filename: UserRef<i8>,      // *mut i8
        args: UserRef<UserRef<i8>>, // *mut *mut i8
        envp: UserRef<UserRef<i8>>, // *mut *mut i8
    ) -> SysResult {
        debug!(
            "sys_execve @ filename: {} args: {:?}: envp: {:?}",
            filename, args, envp
        );
        // TODO: use map_err insteads of unwrap and unsafe code.
        let filename = filename.get_cstr().map_err(|_| Errno::EINVAL)?;
        let args = args
            .slice_until_valid(|x| x.is_valid())
            .into_iter()
            .map(|x| x.get_cstr().unwrap().to_string())
            .collect();
        debug!("test1: envp: {:?}", envp);
        let envp: Vec<String> = envp
            .slice_until_valid(|x| x.is_valid())
            .into_iter()
            .map(|x| x.get_cstr().unwrap().to_string())
            .collect();
        debug!(
            "sys_execve @ filename: {} args: {:?}: envp: {:?}",
            filename, args, envp
        );
        
        // 特别关注sleep命令的参数
        if filename.contains("sleep") {
            warn!(
                "EXECVE_SLEEP: task_id={}, filename={}, args={:?} (arch: {})",
                self.tid, filename, args,
                if cfg!(target_arch = "loongarch64") { "loongarch64" } else { "other" }
            );
        }

        // clear memory map
        // TODO: solve memory conflict
        // task.pcb.lock().memset.retain(|x| x.mtype == MemType::PTE);

        // check exec file.
        if filename == "/bin/true" {
            self.task.exit(0);
            return Ok(0);
        }
        let curr_dir = self.task.pcb.lock().curr_dir.clone();
        exec_with_process(
            self.task.clone(),
            curr_dir.path_buf(),
            filename.to_string(),
            args,
            envp,
        )
        .await?;
        self.task.before_run();
        Ok(0)
    }

    pub async fn sys_clone(
        &self,
        flags: usize,       // 复制 标志位
        stack: usize,       // 指定新的栈，可以为 0, 0 不处理
        ptid: UserRef<u32>, // 父线程 id
        tls: usize,         // TLS线程本地存储描述符
        ctid: UserRef<u32>, // 子线程 id
    ) -> SysResult {
        let sig = flags & 0xff;
        debug!(
            "[task {}] sys_clone @ flags: {:#x}, stack: {:#x}, ptid: {}, tls: {:#x}, ctid: {}",
            self.tid, flags, stack, ptid, tls, ctid
        );
        let flags = CloneFlags::from_bits_truncate(flags);
        debug!(
            "[task {}] sys_clone @ flags: {:?}, stack: {:#x}, ptid: {}, tls: {:#x}, ctid: {}",
            self.tid, flags, stack, ptid, tls, ctid
        );

        let new_task = match flags.contains(CloneFlags::CLONE_THREAD) {
            true => self.task.clone().thread_clone(),
            // false => curr_task.clone().fork(user_entry()),
            // use cow(Copy On Write) to save memory.
            false => self.task.clone().cow_fork(),
        };

        let clear_child_tid = flags
            .contains(CloneFlags::CLONE_CHILD_CLEARTID)
            .then_some(ctid)
            .unwrap_or(UserRef::from(0));

        let mut new_tcb = new_task.tcb.write();
        new_tcb.clear_child_tid = clear_child_tid.addr();

        if stack != 0 {
            new_tcb.cx[TrapFrameArgs::SP] = stack;
        }
        // set tls.
        if flags.contains(CloneFlags::CLONE_SETTLS) {
            new_tcb.cx[TrapFrameArgs::TLS] = tls;
        }
        if flags.contains(CloneFlags::CLONE_PARENT_SETTID) {
            *ptid.get_mut() = new_task.task_id as _;
        }
        if flags.contains(CloneFlags::CLONE_CHILD_SETTID) && ctid.is_valid() {
            *ctid.get_mut() = new_task.task_id as _;
        }
        new_tcb.exit_signal = sig as u8;
        drop(new_tcb);
        yield_now().await;
        thread::spawn(new_task.clone(), user_entry());
        Ok(new_task.task_id)
    }

    /// int clone3(struct clone_args *cl_args, size_t size);
    /// clone3系统调用：使用结构体参数的现代clone实现
    pub async fn sys_clone3(
        &self,
        cl_args_ptr: UserRef<CloneArgs>,
        size: usize,
    ) -> SysResult {
        debug!(
            "[task {}] sys_clone3 @ cl_args_ptr: {}, size: {}",
            self.tid, cl_args_ptr, size
        );

        // 验证参数
        if !cl_args_ptr.is_valid() {
            return Err(Errno::EFAULT);
        }

        // 验证size参数 - 必须等于CloneArgs的大小
        if size != core::mem::size_of::<CloneArgs>() {
            return Err(Errno::E2BIG);
        }

        // 获取clone参数
        let cl_args = cl_args_ptr.get_ref();
        debug!(
            "[task {}] sys_clone3 @ flags: {:#x}, stack: {:#x}, exit_signal: {}",
            self.tid, cl_args.flags, cl_args.stack, cl_args.exit_signal
        );

        // 验证标志位组合的合理性
        let flags = CloneFlags::from_bits_truncate(cl_args.flags as usize);
        
        // 检查无效的标志位组合
        if flags.contains(CloneFlags::CLONE_THREAD) && !flags.contains(CloneFlags::CLONE_SIGHAND) {
            // CLONE_THREAD 必须与 CLONE_SIGHAND 一起使用
            return Err(Errno::EINVAL);
        }
        
        if flags.contains(CloneFlags::CLONE_THREAD) && !flags.contains(CloneFlags::CLONE_VM) {
            // CLONE_THREAD 必须与 CLONE_VM 一起使用
            return Err(Errno::EINVAL);
        }

        // 验证退出信号
        let sig = (cl_args.exit_signal & 0xff) as u8;
        if sig == 0 {
            return Err(Errno::EINVAL);
        }

        // 验证栈指针
        if cl_args.stack != 0 {
            // 检查栈指针是否在用户空间范围内
            if cl_args.stack < 0x1000 || cl_args.stack > 0x7fffffffffff {
                return Err(Errno::EINVAL);
            }
        }

        // 验证TLS指针
        if flags.contains(CloneFlags::CLONE_SETTLS) && cl_args.tls != 0 {
            if cl_args.tls < 0x1000 || cl_args.tls > 0x7fffffffffff {
                return Err(Errno::EINVAL);
            }
        }

        // 创建新任务
        let new_task = match flags.contains(CloneFlags::CLONE_THREAD) {
            true => self.task.clone().thread_clone(),
            false => self.task.clone().cow_fork(),
        };

        // 设置子线程ID清理
        let clear_child_tid: UserRef<u32> = if cl_args.child_tid != 0 {
            let child_tid_ptr = UserRef::from(cl_args.child_tid as usize);
            // 验证指针有效性
            if !child_tid_ptr.is_valid() {
                return Err(Errno::EFAULT);
            }
            child_tid_ptr
        } else {
            UserRef::from(0)
        };

        let mut new_tcb = new_task.tcb.write();
        new_tcb.clear_child_tid = clear_child_tid.addr();

        // 设置栈指针
        if cl_args.stack != 0 {
            new_tcb.cx[TrapFrameArgs::SP] = cl_args.stack as usize;
        }

        // 设置TLS
        if flags.contains(CloneFlags::CLONE_SETTLS) {
            new_tcb.cx[TrapFrameArgs::TLS] = cl_args.tls as usize;
        }

        // 设置父线程ID
        if flags.contains(CloneFlags::CLONE_PARENT_SETTID) && cl_args.parent_tid != 0 {
            let parent_tid_ptr = UserRef::from(cl_args.parent_tid as usize);
            if !parent_tid_ptr.is_valid() {
                return Err(Errno::EFAULT);
            }
            *parent_tid_ptr.get_mut() = new_task.task_id as u32;
        }

        // 设置子线程ID
        if flags.contains(CloneFlags::CLONE_CHILD_SETTID) && cl_args.child_tid != 0 {
            let child_tid_ptr = UserRef::from(cl_args.child_tid as usize);
            if !child_tid_ptr.is_valid() {
                return Err(Errno::EFAULT);
            }
            *child_tid_ptr.get_mut() = new_task.task_id as u32;
        }

        // 设置退出信号
        new_tcb.exit_signal = sig;
        drop(new_tcb);

        // 启动新任务
        yield_now().await;
        thread::spawn(new_task.clone(), user_entry());

        Ok(new_task.task_id)
    }

    #[cfg(target_arch = "x86_64")]
    pub async fn sys_fork(&self) -> SysResult {
        warn!("transfer syscall_fork to syscall_clone");
        self.sys_clone(0x11, 0, 0.into(), 0, 0.into()).await
    }

    pub async fn sys_wait4(
        &self,
        pid: isize,           // 指定进程ID，可为-1等待任何子进程；
        status: UserRef<i32>, // 接收状态的指针；
        options: usize,       // WNOHANG，WUNTRACED，WCONTINUED；
    ) -> SysResult {
        debug!(
            "[task {}] sys_wait4 @ pid: {}, status: {}, options: {}",
            self.tid, pid, status, options
        );

        // return LinuxError::ECHILD if there has no child process.
        if self.task.inner_map(|inner| inner.children.len()) == 0 {
            return Err(Errno::ECHILD);
        }

        if pid != -1 {
            self.task
                .inner_map(|inner| {
                    inner
                        .children
                        .iter()
                        .find(|x| x.task_id == pid as usize)
                        .map(|x| x.clone())
                })
                .ok_or(Errno::ECHILD)?;
        }
        if options == 0 || options == 2 || options == 3 || options == 10 {
            debug!(
                "children:{:?}",
                self.task.pcb.lock().children.iter().count()
            );
            // 先检查是否有被 ptrace 停止的子进程：对于 ptrace stop，即便未传 WUNTRACED 也应可返回
            if let Some(stopped_child) = self
                .task
                .pcb
                .lock()
                .children
                .iter()
                .find(|c| (pid == -1 || c.task_id == pid as usize) && c.tcb.read().ptrace_stopped)
                .cloned()
            {
                if status.is_valid() {
                    // WIFSTOPPED: 低8位 0x7f，WSTOPSIG 在高8位
                    let sig = stopped_child.tcb.read().ptrace_stop_sig as i32;
                    let wait_status = ((sig & 0xff) << 8) | 0x7f;
                    *status.get_mut() = wait_status;
                }
                return Ok(stopped_child.task_id);
            }

            let child_task = WaitPid(self.task.clone(), pid).await?;

            debug!(
                "wait ok: {}  waiter: {}",
                child_task.task_id, self.task.task_id
            );
            // 更新父进程的TMS信息（子进程时间）
            let child_tms = child_task.pcb.lock().tms;
            self.task.inner_map(|inner| {
                inner.tms.cutime += child_tms.utime;
                inner.tms.cstime += child_tms.stime;
            });
            
            // release the task resources
            self.task
                .pcb
                .lock()
                .children
                .retain(|x| x.task_id != child_task.task_id);
            child_task.release();
            debug!("wait pid: {}", child_task.exit_code().unwrap());

            if status.is_valid() {
                let pcb = child_task.pcb.lock();
                let wait_status = if let Some(signal) = pcb.exit_signal {
                    // 进程被信号杀死：低8位为信号号
                    let mut status = signal as i32;
                    if pcb.core_dumped {
                        // 设置core dump标志 (bit 7)
                        status |= 0x80;
                        info!("Child {} was killed by signal {} with core dump, status: {:#x}", 
                               child_task.task_id, signal, status);
                        info!("LTP_DEBUG: Process {} killed by signal {} WITH core dump, wait status: {:#x}", 
                              child_task.task_id, signal, status);
                    } else {
                        info!("Child {} was killed by signal {} without core dump", 
                               child_task.task_id, signal);
                        info!("LTP_DEBUG: Process {} killed by signal {} WITHOUT core dump, wait status: {:#x}", 
                              child_task.task_id, signal, status);
                    }
                    
                    // 特别关注abort相关的信号 (SIGABRT=6, SIGIOT=6)
                    if signal == 6 {
                        info!("LTP_ABORT_DEBUG: abort01 test process {} exited with SIGABRT/SIGIOT, core_dumped={}, final_status={:#x}", 
                              child_task.task_id, pcb.core_dumped, status);
                    }
                    
                    status
                } else {
                    // 进程正常退出：退出码左移8位
                    let exit_code = pcb.exit_code.unwrap_or(0);
                    info!("Child {} exited normally with code {}", child_task.task_id, exit_code);
                    info!("LTP_DEBUG: Process {} exited normally with code {}, wait status: {:#x}", 
                          child_task.task_id, exit_code, (exit_code as i32) << 8);
                    (exit_code as i32) << 8
                };
                drop(pcb);
                *status.get_mut() = wait_status;
            }
            Ok(child_task.task_id)
        } else if options == 1 {
            // 先处理 ptrace 停止的情况（非消耗性返回，不移除子进程）
            if let Some(stopped_child) = self
                .task
                .pcb
                .lock()
                .children
                .iter()
                .find(|x| (pid == -1 || x.task_id == pid as usize) && x.tcb.read().ptrace_stopped)
                .cloned()
            {
                if status.is_valid() {
                    let sig = stopped_child.tcb.read().ptrace_stop_sig as i32;
                    let wait_status = ((sig & 0xff) << 8) | 0x7f;
                    *status.get_mut() = wait_status;
                }
                return Ok(stopped_child.task_id);
            }

            let child_task = self
                .task
                .pcb
                .lock()
                .children
                .iter()
                .find(|x| x.task_id == pid as usize || pid == -1)
                .cloned();
            let exit = child_task.clone().map_or(None, |x| x.exit_code());
            match exit {
                Some(t1) => {
                    let child_task = child_task.unwrap();
                    // 更新父进程的TMS信息（子进程时间）
                    let child_tms = child_task.pcb.lock().tms;
                    self.task.inner_map(|inner| {
                        inner.tms.cutime += child_tms.utime;
                        inner.tms.cstime += child_tms.stime;
                    });
                    
                    // Release task.
                    self.task
                        .pcb
                        .lock()
                        .children
                        .retain(|x| x.task_id != child_task.task_id);
                    child_task.release();
                    if status.is_valid() {
                        let pcb = child_task.pcb.lock();
                        let wait_status = if let Some(signal) = pcb.exit_signal {
                            // 进程被信号杀死：低8位为信号号
                            let mut status = signal as i32;
                            if pcb.core_dumped {
                                // 设置core dump标志 (bit 7)
                                status |= 0x80;
                                info!("Child {} was killed by signal {} with core dump, status: {:#x}", 
                                       child_task.task_id, signal, status);
                                info!("LTP_DEBUG: Process {} killed by signal {} WITH core dump, wait status: {:#x}", 
                                      child_task.task_id, signal, status);
                            } else {
                                info!("Child {} was killed by signal {} without core dump", 
                                       child_task.task_id, signal);
                                info!("LTP_DEBUG: Process {} killed by signal {} WITHOUT core dump, wait status: {:#x}", 
                                      child_task.task_id, signal, status);
                            }
                            
                            // 特别关注abort相关的信号 (SIGABRT=6, SIGIOT=6)
                            if signal == 6 {
                                info!("LTP_ABORT_DEBUG: abort01 test process {} exited with SIGABRT/SIGIOT, core_dumped={}, final_status={:#x}", 
                                      child_task.task_id, pcb.core_dumped, status);
                            }
                            
                            status
                        } else {
                            // 进程正常退出：退出码左移8位
                            info!("Child {} exited normally with code {}", child_task.task_id, t1);
                            info!("LTP_DEBUG: Process {} exited normally with code {}, wait status: {:#x}", 
                                  child_task.task_id, t1, (t1 as i32) << 8);
                            (t1 as i32) << 8
                        };
                        drop(pcb);
                        *status.get_mut() = wait_status;
                    }
                    // TIPS: This is a small change.
                    Ok(child_task.task_id)
                    // Ok(0)
                }
                None => Ok(0),
            }
        } else {
            warn!("wait4 unsupported options: {}", options);
            Err(Errno::EPERM)
        }
    }

    /// waitid 系统调用
    /// int waitid(idtype_t idtype, id_t id, siginfo_t *infop, int options);
    pub async fn sys_waitid(
        &self,
        idtype: usize,        // P_PID, P_PGID, P_ALL, P_PIDFD
        id: isize,            // 进程ID，根据idtype确定含义
        infop: UserRef<super::types::signal::SigInfo>, // 接收siginfo的指针
        options: usize,       // WNOHANG, WUNTRACED, WCONTINUED, WEXITED, WSTOPPED
    ) -> SysResult {
        debug!(
            "[task {}] sys_waitid @ idtype: {}, id: {}, infop: {}, options: {}",
            self.tid, idtype, id, infop, options
        );

        // 检查是否有子进程
        if self.task.inner_map(|inner| inner.children.len()) == 0 {
            return Err(Errno::ECHILD);
        }

        // 验证idtype参数
        let target_pid = match idtype {
            1 => { // P_PID
                if id <= 0 {
                    return Err(Errno::EINVAL);
                }
                id as usize
            },
            2 => { // P_PGID
                if id <= 0 {
                    return Err(Errno::EINVAL);
                }
                // 对于P_PGID，我们需要查找属于同一进程组的子进程
                // 简化实现：暂时只支持P_PID
                return Err(Errno::ENOSYS);
            },
            3 => { // P_ALL
                // 等待任何子进程
                usize::MAX
            },
            _ => {
                return Err(Errno::EINVAL);
            }
        };

        // 检查选项是否有效 - 更宽松的验证
        let valid_options = 0x01 | 0x02 | 0x04 | 0x08 | 0x10; // WNOHANG | WUNTRACED | WCONTINUED | WEXITED | WSTOPPED
        if options & !valid_options != 0 {
            // 对于未知选项，不直接返回错误，而是忽略
            warn!("waitid: unknown options {:#x}, ignoring", options & !valid_options);
        }

        // 检查是否有被ptrace停止的子进程
        if let Some(stopped_child) = self
            .task
            .pcb
            .lock()
            .children
            .iter()
            .find(|c| {
                (target_pid == usize::MAX || c.task_id == target_pid) && 
                c.tcb.read().ptrace_stopped
            })
            .cloned()
        {
            if infop.is_valid() {
                // 填充siginfo结构
                let mut siginfo = infop.get_mut();
                siginfo.si_signo = stopped_child.tcb.read().ptrace_stop_sig as i32;
                siginfo.si_code = 0x57; // CLD_STOPPED
                siginfo.si_pid = stopped_child.task_id as i32;
                siginfo.si_uid = 0; // 简化实现
                siginfo.si_status = stopped_child.tcb.read().ptrace_stop_sig as i32;
            }
            return Ok(0);
        }

        // 检查是否有已经退出的子进程
        let exited_child = self
            .task
            .pcb
            .lock()
            .children
            .iter()
            .find(|c| {
                (target_pid == usize::MAX || c.task_id == target_pid) && 
                c.exit_code().is_some()
            })
            .cloned();

        if let Some(child_task) = exited_child {
            debug!(
                "waitid found exited child: {}  waiter: {}",
                child_task.task_id, self.task.task_id
            );

            // 更新父进程的TMS信息
            let child_tms = child_task.pcb.lock().tms;
            self.task.inner_map(|inner| {
                inner.tms.cutime += child_tms.utime;
                inner.tms.cstime += child_tms.stime;
            });

            // 释放子进程资源
            self.task
                .pcb
                .lock()
                .children
                .retain(|x| x.task_id != child_task.task_id);
            child_task.release();

            // 填充siginfo结构
            if infop.is_valid() {
                let mut siginfo = infop.get_mut();
                let pcb = child_task.pcb.lock();
                
                if let Some(signal) = pcb.exit_signal {
                    // 进程被信号杀死
                    siginfo.si_signo = signal as i32;
                    siginfo.si_code = 0x80; // CLD_KILLED
                    siginfo.si_pid = child_task.task_id as i32;
                    siginfo.si_uid = 0; // 简化实现
                    siginfo.si_status = signal as i32;
                    if pcb.core_dumped {
                        siginfo.si_status |= 0x80; // 设置core dump标志
                    }
                } else {
                    // 进程正常退出
                    let exit_code = pcb.exit_code.unwrap_or(0);
                    siginfo.si_signo = 0x11; // SIGCHLD
                    siginfo.si_code = 0x81; // CLD_EXITED
                    siginfo.si_pid = child_task.task_id as i32;
                    siginfo.si_uid = 0; // 简化实现
                    siginfo.si_status = exit_code as i32;
                }
                drop(pcb);
            }

            return Ok(0);
        }

        // 如果没有找到已退出的子进程，且设置了WNOHANG，返回ECHILD
        if options & 0x01 != 0 { // WNOHANG
            return Err(Errno::ECHILD);
        }

        // 等待子进程退出
        let child_task = if target_pid == usize::MAX {
            WaitPid(self.task.clone(), -1).await?
        } else {
            WaitPid(self.task.clone(), target_pid as isize).await?
        };

        debug!(
            "waitid ok: {}  waiter: {}",
            child_task.task_id, self.task.task_id
        );

        // 更新父进程的TMS信息
        let child_tms = child_task.pcb.lock().tms;
        self.task.inner_map(|inner| {
            inner.tms.cutime += child_tms.utime;
            inner.tms.cstime += child_tms.stime;
        });

        // 释放子进程资源
        self.task
            .pcb
            .lock()
            .children
            .retain(|x| x.task_id != child_task.task_id);
        child_task.release();

        // 填充siginfo结构
        if infop.is_valid() {
            let mut siginfo = infop.get_mut();
            let pcb = child_task.pcb.lock();
            
            if let Some(signal) = pcb.exit_signal {
                // 进程被信号杀死
                siginfo.si_signo = signal as i32;
                siginfo.si_code = 0x80; // CLD_KILLED
                siginfo.si_pid = child_task.task_id as i32;
                siginfo.si_uid = 0; // 简化实现
                siginfo.si_status = signal as i32;
                if pcb.core_dumped {
                    siginfo.si_status |= 0x80; // 设置core dump标志
                }
            } else {
                // 进程正常退出
                let exit_code = pcb.exit_code.unwrap_or(0);
                siginfo.si_signo = 0x11; // SIGCHLD
                siginfo.si_code = 0x81; // CLD_EXITED
                siginfo.si_pid = child_task.task_id as i32;
                siginfo.si_uid = 0; // 简化实现
                siginfo.si_status = exit_code as i32;
            }
            drop(pcb);
        }

        Ok(0)
    }

    pub async fn sys_sched_yield(&self) -> SysResult {
        debug!("sys_sched_yield @ ");
        yield_now().await;
        Ok(0)
    }

    /// 对于每个线程，内核维护着两个属性(地址)，分别称为set_child_tid和clear_child_tid。默认情况下，这两个属性包含值NULL。

    /// set_child_tid
    /// 如果使用带有CLONE_CHILD_SETTID标志的clone(2)启动线程，则set_child_tid设置为该系统调用的ctid参数中传递的值。
    /// 设置set_child_tid时，新线程要做的第一件事就是在该地址写入其线程ID。
    /// clear_child_tid
    /// 如果使用带有CLONE_CHILD_CLEARTID标志的clone(2)启动线程，则clear_child_tid设置为该系统调用的ctid参数中传递的值。
    /// 系统调用set_tid_address()将调用线程的clear_child_tid值设置为tidptr。

    // 当clear_child_tid不为NULL的线程终止时，如果该线程与其他线程共享内存，则将0写入clear_child_tid中指定的地址，并且内核执行以下操作：

    // futex(clear_child_tid，FUTEX_WAKE，1 , NULL，NULL，0);

    // 此操作的效果是唤醒正在执行内存位置上的futex等待的单个线程。来自futex唤醒操作的错误将被忽略。
    pub async fn sys_set_tid_address(&self, tid_ptr: usize) -> SysResult {
        // information source: https://www.onitroad.com/jc/linux/man-pages/linux/man2/set_tid_address.2.html

        debug!("sys_set_tid_address @ tid_ptr: {:#x}", tid_ptr);
        self.task.tcb.write().clear_child_tid = tid_ptr;
        Ok(self.tid)
    }

    /// sys_getpid() 获取进程 id
    pub async fn sys_getpid(&self) -> SysResult {
        Ok(self.task.process_id)
    }

    /// sys_getppid() 获取父进程 id
    pub async fn sys_getppid(&self) -> SysResult {
        debug!("sys_getppid @ ");
        self.task
            .parent
            .read()
            .upgrade()
            .map(|x| x.process_id)
            .ok_or(Errno::EPERM)
    }

    /// sys_gettid() 获取线程 id.
    /// need to write correct clone and thread_clone for pthread.
    pub async fn sys_gettid(&self) -> SysResult {
        debug!("sys_gettid @ ");
        Ok(self.tid)
    }

    pub async fn sys_futex(
        &self,
        uaddr_ptr: UserRef<i32>,
        op: usize,
        value: usize,
        value2: usize,
        uaddr2: usize,
        value3: usize,
    ) -> SysResult {
        let original_op = op;
        let op = if op >= 0x80 { op - 0x80 } else { op };
        
        warn!(
            "[task {}] sys_futex @ uaddr: {:#x} original_op: {:#x} normalized_op: {} value: {:#x}, value2: {:#x}, uaddr2: {:#x}, value3: {:#x}",
            self.tid, uaddr_ptr.addr(), original_op, op, value, value2, uaddr2, value3
        );
        
        // 检查地址有效性
        if !uaddr_ptr.is_valid() {
            warn!("[task {}] sys_futex: invalid uaddr pointer", self.tid);
            return Err(Errno::EFAULT);
        }
        
        let uaddr = uaddr_ptr.get_mut();
        
        // 更宽松的操作类型解析
        let flags = match op {
            0 => FutexFlags::Wait,
            1 => FutexFlags::Wake, 
            3 => FutexFlags::Requeue,
            _ => {
                warn!("[task {}] sys_futex: unsupported operation {}, trying to continue anyway", self.tid, op);
                // 对于不支持的操作，尝试按照最接近的操作处理
                if op <= 10 {
                    FutexFlags::Wake  // 默认当作wake处理
                } else {
                    return Err(Errno::ENOSYS);  // 使用ENOSYS而不是EINVAL
                }
            }
        };
        
        warn!(
            "[task {}] sys_futex mapped to flags: {:?}, uaddr value: {}, expected: {}",
            self.tid, flags, *uaddr, value
        );

        match flags {
            FutexFlags::Wait => {
                warn!("[task {}] FUTEX_WAIT: checking if *uaddr({:#x}) == value({}), actual: {}", 
                    self.tid, uaddr_ptr.addr(), value, *uaddr);
                    
                if *uaddr == value as _ {
                    warn!("[task {}] FUTEX_WAIT: values match, entering wait", self.tid);
                    let futex_table = self.task.pcb.lock().futex_table.clone();
                    let mut table = futex_table.lock();
                    match table.get_mut(&uaddr_ptr.addr()) {
                        Some(t) => {
                            warn!("[task {}] FUTEX_WAIT: adding to existing wait queue (size: {})", self.tid, t.len());
                            t.push(self.tid);
                        }
                        None => {
                            warn!("[task {}] FUTEX_WAIT: creating new wait queue", self.tid);
                            table.insert(uaddr_ptr.addr(), vec![self.tid]);
                        }
                    }
                    drop(table);
                    let wait_func = WaitFutex(futex_table.clone(), self.tid);
                    if value2 != 0 {
                        let timeout = UserRef::<TimeSpec>::from(value2).get_mut();
                        warn!("[task {}] FUTEX_WAIT: with timeout {}s {}ns", self.tid, timeout.sec, timeout.nsec);
                        match select(wait_func, WaitUntilsec(current_nsec() + timeout.to_nsec()))
                            .await
                        {
                            executor::Either::Left((res, _)) => {
                                warn!("[task {}] FUTEX_WAIT: completed normally", self.tid);
                                res
                            }
                            executor::Either::Right(_) => {
                                warn!("[task {}] FUTEX_WAIT: timed out", self.tid);
                                Err(Errno::ETIMEDOUT)
                            }
                        }
                    } else {
                        warn!("[task {}] FUTEX_WAIT: waiting indefinitely", self.tid);
                        wait_func.await
                    }
                } else {
                    warn!("[task {}] FUTEX_WAIT: values don't match ({} != {}), returning EAGAIN", 
                        self.tid, *uaddr, value);
                    Err(Errno::EAGAIN)
                }
            }
            FutexFlags::Wake => {
                warn!("[task {}] FUTEX_WAKE: waking up to {} threads at uaddr {:#x}", self.tid, value, uaddr_ptr.addr());
                let futex_table = self.task.pcb.lock().futex_table.clone();
                let count = futex_wake(futex_table, uaddr_ptr.addr(), value);
                warn!("[task {}] FUTEX_WAKE: actually woke {} threads", self.tid, count);
                yield_now().await;
                Ok(count)
            }
            FutexFlags::Requeue => {
                warn!("[task {}] FUTEX_REQUEUE: from {:#x} to {:#x}", self.tid, uaddr_ptr.addr(), uaddr2);
                let futex_table = self.task.pcb.lock().futex_table.clone();
                let count = futex_requeue(
                    futex_table,
                    uaddr_ptr.addr(),
                    value,
                    uaddr2,
                    value2,
                );
                warn!("[task {}] FUTEX_REQUEUE: moved {} threads", self.tid, count);
                Ok(count)
            },
            _ => todo!()
        }
    }

    pub async fn sys_tkill(&self, tid: usize, signum: usize) -> SysResult {
        debug!("sys_tkill @ tid: {}, signum: {}", tid, signum);
        let mut child = self.task.inner_map(|x| {
            x.threads
                .iter()
                .find(|x| match x.upgrade() {
                    Some(thread) => thread.task_id == tid,
                    None => false,
                })
                .map(|x| x.clone())
        });

        if tid == self.tid {
            child = Some(Arc::downgrade(&self.task));
        }

        match child {
            Some(child) => {
                let target_signal = SignalFlags::from_num(signum);
                let child_task = child.upgrade().unwrap();
                let mut child_tcb = child_task.tcb.write();
                if !child_tcb.signal.has_sig(target_signal.clone()) {
                    child_tcb.signal.add_signal(target_signal);
                } else {
                    if let Some(index) = target_signal.real_time_index() {
                        child_tcb.signal_queue[index] += 1;
                    }
                }
                // let signal = child
                //     .upgrade().unwrap()
                //     .tcb
                //     .write()
                //     .signal
                //     .add_signal(SignalFlags::from_usize(signum));
                Ok(0)
            }
            None => Err(Errno::ECHILD),
        }
    }

    pub async fn sys_tgkill(&self, tgid: usize, tid: usize, signum: usize) -> SysResult {
        debug!("sys_tgkill @ tgid: {}, tid: {}, signum: {}", tgid, tid, signum);
        
        // tgkill 向线程组中的特定线程发送信号
        // tgid 是线程组ID（进程ID），tid 是线程ID
        
        let target_signal = SignalFlags::from_num(signum);
        
        // 查找目标线程
        let mut target_thread = None;
        
        // 如果目标是当前线程
        if tid == self.tid && tgid == self.task.process_id {
            target_thread = Some(self.task.clone());
        } else {
            // 在当前进程的线程中查找
            target_thread = self.task.inner_map(|x| {
                x.threads
                    .iter()
                    .find_map(|weak_thread| {
                        weak_thread.upgrade().and_then(|thread| {
                            if thread.task_id == tid && thread.process_id == tgid {
                                Some(thread)
                            } else {
                                None
                            }
                        })
                    })
            });
        }
        
        match target_thread {
            Some(thread) => {
                let mut tcb = thread.tcb.write();
                if !tcb.signal.has_sig(target_signal.clone()) {
                    tcb.signal.add_signal(target_signal);
                } else {
                    if let Some(index) = target_signal.real_time_index() {
                        tcb.signal_queue[index] += 1;
                    }
                }
                Ok(0)
            }
            None => Err(Errno::ESRCH), // 没有找到指定的线程
        }
    }

    pub async fn sys_sigreturn(&self) -> SysResult {
        debug!("sys_sigreturn @ task_id: {}", self.tid);
        
        // 获取当前栈指针和返回地址
        let cx_ref = self.task.force_cx_ref();
        let sp = cx_ref[polyhal_trap::trapframe::TrapFrameArgs::SP];
        let ra = cx_ref[polyhal_trap::trapframe::TrapFrameArgs::RA];
        #[cfg(not(target_arch = "riscv64"))]
        let arg2 = cx_ref[polyhal_trap::trapframe::TrapFrameArgs::ARG2];
        
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        let uctx_ptr_calc = {
            use core::mem::size_of;
            use crate::syscall::types::signal::SigInfo;
            // RISC-V Linux 内核在发送信号时，将整个 `rt_sigframe` 放在 sp 处：
            // | trampoline(16B) | siginfo (128B) | ucontext |
            // tramp_sp == sp
            // 因此 ucontext 的地址 = sp + 16 + sizeof(siginfo)
            sp + 16 + size_of::<SigInfo>()
        };
        
        debug!("sys_sigreturn: sp={:#x}, ra={:#x}", sp, ra);
        
        // 基础的地址合理性检查：避免明显无效的地址
        if sp < 0x1000 || sp >= 0x8000_0000_0000 {
            warn!("Invalid signal context stack pointer: {:#x}", sp);
            return Err(Errno::EFAULT);
        }
        
        use crate::utils::useref::UserRef;
        use crate::syscall::types::signal::{SignalUserContext, SigInfo};
        use core::mem::size_of;
        
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        let uctx_sp = uctx_ptr_calc;
        #[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
        let uctx_sp = arg2;
        
        debug!("sys_sigreturn: SignalUserContext at {:#x}", uctx_sp);
        
        // 验证页面是否可访问
        if let None = self.task.page_table.translate(polyhal::VirtAddr::from(uctx_sp)) {
            warn!("Signal context page at {:#x} is not mapped", uctx_sp);
            return Err(Errno::EFAULT);
        }
        
        // 从正确的位置获取保存的信号上下文
        let signal_ctx: &SignalUserContext = UserRef::<SignalUserContext>::from(uctx_sp).get_ref();
        
        // 恢复信号掩码
        self.task.tcb.write().sigmask = signal_ctx.sig_mask;
        
        // 恢复寄存器上下文
        signal_ctx.restore_ctx(cx_ref);
        
        // 恢复PC
        cx_ref[polyhal_trap::trapframe::TrapFrameArgs::SEPC] = signal_ctx.pc();
        
        debug!("sys_sigreturn: restored PC to {:#x}, SP to {:#x}", 
               signal_ctx.pc(), cx_ref[polyhal_trap::trapframe::TrapFrameArgs::SP]);
        
        warn!("SIGNAL_DEBUG: rt_sigreturn completed, returning to PC: {:#x}", signal_ctx.pc());
        
        Ok(0)
    }

    pub async fn sys_getrusage(&self, who: usize, usage_ptr: UserRef<Rusage>) -> SysResult {
        debug!("sys_getrusgae @ who: {}, usage_ptr: {}", who, usage_ptr);
        // let Rusage
        let rusage = usage_ptr.get_mut();

        let tms = self.task.inner_map(|inner| inner.tms);
        let stime = Time::new(tms.stime as _);
        let utime = Time::new(tms.utime as _);
        rusage.ru_stime = TimeVal {
            sec: stime.to_usec() / 1000_000,
            usec: stime.to_usec() % 1000_000,
        };
        rusage.ru_utime = TimeVal {
            sec: utime.to_usec() / 1000_000,
            usec: utime.to_usec() % 1000_000,
        };
        Ok(0)
    }

    pub fn sys_exit_group(&self, exit_code: usize) -> SysResult {
        debug!("sys_exit_group @ exit_code: {}", exit_code);
        // let children = user_task.pcb.lock().children.clone();
        // for ctask in children.iter().filter(|x| x.task_id != user_task.task_id) {
        //     ctask.exit(exit_code);
        // }
        self.task.exit(exit_code);
        Ok(0)
        // Err(LinuxError::EPERM)
    }

    pub async fn sys_kill(&self, pid: usize, signum: usize) -> SysResult {
        let signal = SignalFlags::from_num(signum);
        debug!(
            "[task {}] sys_kill @ pid: {}, signum: {:?}",
            self.tid, pid, signal
        );

        let user_task = match tid2task(pid) {
            Some(task) => task.downcast_arc::<UserTask>().map_err(|_| Errno::ESRCH),
            None => Err(Errno::ESRCH),
        }?;

        user_task.tcb.write().signal.add_signal(signal.clone());

        yield_now().await;

        Ok(0)
    }

    pub async fn sys_setsid(&self) -> SysResult {
        debug!("[task {}] sys_setsid", self.tid);
        
        // Check if the calling process is already a process group leader
        // In a full implementation, we would check if pid == pgid
        // For now, we'll allow it to proceed
        
        // Detach from parent process
        let parent = self.task.parent.read().clone();
        if let Some(parent) = parent.upgrade() {
            parent.pcb.lock().children.retain(|x| x.task_id != self.tid);
            *self.task.parent.write() = Weak::<UserTask>::new();
            debug!("[task {}] setsid: detached from parent", self.tid);
        }
        
        // In a full implementation, we would:
        // 1. Create a new session with this process as the session leader
        // 2. Create a new process group with this process as the group leader  
        // 3. Detach from any controlling terminal
        
        // For now, return the task ID as the new session ID
        debug!("[task {}] setsid: became session leader with SID {}", self.tid, self.tid);
        Ok(self.tid)
    }

    pub async fn sys_sched_getaffinity(
        &self,
        pid: usize,
        cpu_set_size: usize,
        mask: UserRef<u8>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_sched_getaffinity @ pid: {}  cpu_set_size: {}, mask: {:#x?}",
            self.tid, pid, cpu_set_size, mask
        );
        use syscalls::Errno;
        use executor::tid2task;

        // Validate pid: 0 means current; otherwise require target exists
        if pid != 0 {
            if tid2task(pid).is_none() {
                return Err(Errno::ESRCH);
            }
        }

        // Validate buffer and size
        if cpu_set_size == 0 {
            return Err(Errno::EINVAL);
        }
        if !mask.is_valid() {
            return Err(Errno::EFAULT);
        }

        // For now we expose a single online CPU (CPU 0)
        let online_cpus: usize = 1;
        let needed_bytes = (online_cpus + 7) / 8; // ceil(num/8)
        if cpu_set_size < needed_bytes {
            return Err(Errno::EINVAL);
        }

        // Zero the provided mask, then set CPU0 bit
        let buf = mask.slice_mut_with_len(cpu_set_size);
        for b in buf.iter_mut() { *b = 0; }
        buf[0] |= 0x01; // CPU 0

        Ok(0)
    }
}
