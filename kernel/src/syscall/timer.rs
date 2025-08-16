use super::{
    types::time::{ITimerSpec, PosixTimer, SigEvent, TimerT, TimerFDFile, TIMERFD_FILE_TYPE},
    SysResult,
};
use crate::{
    user::UserTaskContainer,
    utils::{
        time::current_nsec,
        useref::UserRef,
    },
};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use log::debug;
use syscalls::Errno;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use sync::Mutex;

// 全局Timer管理器
static TIMER_MANAGER: Mutex<TimerManager> = Mutex::new(TimerManager {
    next_id: 1,
    timers: BTreeMap::new(),
    next_fd: 1000, // 从1000开始分配文件描述符，避免冲突
    timerfd_files: BTreeMap::new(),
});

struct TimerManager {
    next_id: TimerT,
    timers: BTreeMap<TimerT, Arc<Mutex<PosixTimer>>>,
    next_fd: usize,
    timerfd_files: BTreeMap<usize, TimerFDFile>, // 文件描述符 -> TimerFD文件
}

impl TimerManager {
    fn new() -> Self {
        Self {
            next_id: 1,
            timers: BTreeMap::new(),
            next_fd: 1000,
            timerfd_files: BTreeMap::new(),
        }
    }

    fn create_timer(&mut self, clock_id: usize, notification: SigEvent, owner_pid: usize) -> TimerT {
        let id = self.next_id;
        self.next_id += 1;
        
        let timer = PosixTimer {
            id,
            clock_id,
            itimer: ITimerSpec::default(),
            overrun_count: 0,
            is_active: false,
            owner_pid,
            notification,
            start_time: 0,
            next_fire_time: 0,
        };
        
        self.timers.insert(id, Arc::new(Mutex::new(timer)));
        id
    }

    fn delete_timer(&mut self, timer_id: TimerT, owner_pid: usize) -> Result<(), Errno> {
        if let Some(timer) = self.timers.get(&timer_id) {
            let owner_pid_check = {
                let timer_guard = timer.lock();
                timer_guard.owner_pid
            };
            
            if owner_pid_check != owner_pid {
                return Err(Errno::EPERM);
            }
            
            self.timers.remove(&timer_id);
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }

    fn get_timer(&self, timer_id: TimerT) -> Option<Arc<Mutex<PosixTimer>>> {
        self.timers.get(&timer_id).cloned()
    }

    fn create_timerfd(&mut self, clock_id: usize, flags: usize, owner_pid: usize) -> usize {
        let fd = self.next_fd;
        self.next_fd += 1;
        
        let timer_id = self.create_timer(clock_id, SigEvent::default(), owner_pid);
        
        let timerfd_file = TimerFDFile {
            timer_id,
            clock_id,
            flags,
            owner_pid,
        };
        
        self.timerfd_files.insert(fd, timerfd_file);
        fd
    }

    fn get_timerfd(&self, fd: usize) -> Option<&TimerFDFile> {
        self.timerfd_files.get(&fd)
    }

    fn remove_timerfd(&mut self, fd: usize) -> Option<TimerFDFile> {
        if let Some(timerfd_file) = self.timerfd_files.remove(&fd) {
            // 同时删除关联的Timer
            self.timers.remove(&timerfd_file.timer_id);
            Some(timerfd_file)
        } else {
            None
        }
    }

    fn update_timer_overrun(&mut self, timer_id: TimerT) -> Result<(), Errno> {
        if let Some(timer) = self.timers.get(&timer_id) {
            let mut timer_guard = timer.lock();
            if timer_guard.is_active {
                let current_time = current_nsec();
                
                // 检查Timer是否应该触发
                if current_time >= timer_guard.next_fire_time {
                    // 计算超限次数
                    if timer_guard.itimer.interval.sec > 0 || timer_guard.itimer.interval.nsec > 0 {
                        // 周期性Timer
                        let interval_ns = timer_guard.itimer.interval.sec * 1_000_000_000 + timer_guard.itimer.interval.nsec;
                        if interval_ns > 0 {
                            let elapsed_since_start = if timer_guard.start_time > 0 {
                                current_time - timer_guard.start_time
                            } else {
                                0
                            };
                            
                            let total_delay_ns = timer_guard.itimer.value.sec * 1_000_000_000 + timer_guard.itimer.value.nsec;
                            if total_delay_ns > 0 {
                                let expected_fires = elapsed_since_start / total_delay_ns;
                                let actual_fires = (current_time - timer_guard.next_fire_time) / interval_ns;
                                timer_guard.overrun_count = if actual_fires > expected_fires {
                                    actual_fires - expected_fires
                                } else {
                                    0
                                };
                                
                                // 更新下次触发时间
                                timer_guard.next_fire_time += interval_ns;
                            }
                        }
                    } else {
                        // 一次性Timer
                        timer_guard.is_active = false;
                        timer_guard.overrun_count = 0;
                    }
                }
            }
        }
        Ok(())
    }
}

impl UserTaskContainer {
    /// POSIX Timer Create 系统调用
    /// int timer_create(clockid_t clockid, struct sigevent *sevp, timer_t *timerid);
    pub async fn sys_timer_create(
        &self,
        clock_id: usize,
        sevp_ptr: UserRef<SigEvent>,
        timer_id_ptr: UserRef<TimerT>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timer_create @ clock_id: {}, sevp_ptr: {}, timer_id_ptr: {}",
            self.tid, clock_id, sevp_ptr, timer_id_ptr
        );

        // 验证时钟ID
        if clock_id > super::types::time::CLOCK_THREAD_CPUTIME_ID {
            return Err(Errno::EINVAL);
        }

        // 验证timer_id指针
        if !timer_id_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        // 获取通知设置
        let notification = if sevp_ptr.is_valid() {
            let sevp = sevp_ptr.get_ref();
            
            // 验证通知类型
            if sevp.sigev_notify > super::types::time::SIGEV_THREAD {
                return Err(Errno::EINVAL);
            }
            
            *sevp
        } else {
            // 默认通知设置：发送SIGALRM信号
            SigEvent {
                sigev_value: 0,
                sigev_signo: 14, // SIGALRM
                sigev_notify: super::types::time::SIGEV_SIGNAL,
                sigev_notify_function: 0,
                sigev_notify_attributes: 0,
            }
        };

        // 创建Timer
        let timer_id = {
            let mut manager = TIMER_MANAGER.lock();
            manager.create_timer(clock_id, notification, self.tid)
        };

        // 返回Timer ID
        *timer_id_ptr.get_mut() = timer_id;
        
        debug!("Created timer with ID: {}", timer_id);
        Ok(0)
    }

    /// POSIX Timer SetTime 系统调用
    /// int timer_settime(timer_t timerid, int flags, const struct itimerspec *new_value, struct itimerspec *old_value);
    pub async fn sys_timer_settime(
        &self,
        timer_id: TimerT,
        flags: usize,
        new_value_ptr: UserRef<ITimerSpec>,
        old_value_ptr: UserRef<ITimerSpec>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timer_settime @ timer_id: {}, flags: {}, new_value_ptr: {}, old_value_ptr: {}",
            self.tid, timer_id, flags, new_value_ptr, old_value_ptr
        );

        // 验证Timer ID
        if timer_id == 0 {
            return Err(Errno::EINVAL);
        }

        let manager = TIMER_MANAGER.lock();
        let timer = manager.get_timer(timer_id).ok_or(Errno::EINVAL)?;
        
        let mut timer_guard = timer.lock();
        
        // 检查权限
        if timer_guard.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }

        // 保存旧值
        if old_value_ptr.is_valid() {
            *old_value_ptr.get_mut() = timer_guard.itimer;
        }

        // 设置新值 - 必须提供new_value指针
        if !new_value_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        let new_value = new_value_ptr.get_ref();
        
        // 验证时间值
        if new_value.value.nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        
        if new_value.interval.nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }

        let current_time = current_nsec();
        
        // 检查是否应该激活Timer
        if new_value.value.sec > 0 || new_value.value.nsec > 0 {
            timer_guard.is_active = true;
            timer_guard.overrun_count = 0;
            
            // 计算Timer的启动时间和下次触发时间
            if (flags & super::types::time::TIMER_ABSTIME) != 0 {
                // 绝对时间模式：直接使用指定的时间
                timer_guard.start_time = 0; // 绝对时间模式下不需要start_time
                timer_guard.next_fire_time = new_value.value.sec * 1_000_000_000 + new_value.value.nsec;
            } else {
                // 相对时间模式：从当前时间开始计算
                timer_guard.start_time = current_time;
                let delay_ns = new_value.value.sec * 1_000_000_000 + new_value.value.nsec;
                timer_guard.next_fire_time = current_time + delay_ns;
            }
            
            debug!("Timer {} activated: start_time={}, next_fire_time={}", 
                   timer_id, timer_guard.start_time, timer_guard.next_fire_time);
        } else {
            timer_guard.is_active = false;
            timer_guard.start_time = 0;
            timer_guard.next_fire_time = 0;
            debug!("Timer {} deactivated", timer_id);
        }
        
        timer_guard.itimer = *new_value;

        Ok(0)
    }

    /// POSIX Timer Delete 系统调用
    /// int timer_delete(timer_t timerid);
    pub async fn sys_timer_delete(&self, timer_id: TimerT) -> SysResult {
        debug!(
            "[task {}] sys_timer_delete @ timer_id: {}",
            self.tid, timer_id
        );

        // 验证Timer ID
        if timer_id == 0 {
            return Err(Errno::EINVAL);
        }

        let mut manager = TIMER_MANAGER.lock();
        manager.delete_timer(timer_id, self.tid)?;
        
        debug!("Timer {} deleted successfully", timer_id);
        Ok(0)
    }

    /// POSIX Timer GetTime 系统调用
    /// int timer_gettime(timer_t timerid, struct itimerspec *curr_value);
    pub async fn sys_timer_gettime(
        &self,
        timer_id: TimerT,
        curr_value_ptr: UserRef<ITimerSpec>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timer_gettime @ timer_id: {}, curr_value_ptr: {}",
            self.tid, timer_id, curr_value_ptr
        );

        // 验证Timer ID
        if timer_id == 0 {
            return Err(Errno::EINVAL);
        }

        if !curr_value_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        let manager = TIMER_MANAGER.lock();
        let timer = manager.get_timer(timer_id).ok_or(Errno::EINVAL)?;
        
        let mut timer_guard = timer.lock();
        
        // 检查权限
        if timer_guard.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }

        // 计算当前剩余时间
        let current_time = current_nsec();
        let mut remaining_time = timer_guard.itimer;
        
        if timer_guard.is_active && (timer_guard.itimer.value.sec > 0 || timer_guard.itimer.value.nsec > 0) {
            // 如果timer是激活的，计算剩余时间
            let total_remaining_ns = timer_guard.itimer.value.sec * 1_000_000_000 + timer_guard.itimer.value.nsec;
            
            if total_remaining_ns > 0 && timer_guard.start_time > 0 {
                // 计算实际经过的时间
                let elapsed_ns = if current_time >= timer_guard.start_time {
                    current_time - timer_guard.start_time
                } else {
                    0
                };
                
                // 计算剩余时间
                let remaining_ns = if elapsed_ns >= total_remaining_ns {
                    0
                } else {
                    total_remaining_ns - elapsed_ns
                };
                
                // 如果是周期性timer，计算下一个周期的剩余时间
                if timer_guard.itimer.interval.sec > 0 || timer_guard.itimer.interval.nsec > 0 {
                    let interval_ns = timer_guard.itimer.interval.sec * 1_000_000_000 + timer_guard.itimer.interval.nsec;
                    if interval_ns > 0 {
                        // 计算当前周期数
                        let current_period = elapsed_ns / total_remaining_ns;
                        // 计算下一个周期的开始时间
                        let next_period_start = timer_guard.start_time + (current_period + 1) * total_remaining_ns;
                        // 计算到下一个周期的剩余时间
                        let next_period_remaining = if current_time >= next_period_start {
                            0
                        } else {
                            next_period_start - current_time
                        };
                        
                        remaining_time.value.sec = next_period_remaining / 1_000_000_000;
                        remaining_time.value.nsec = next_period_remaining % 1_000_000_000;
                        
                        debug!("Timer {}: periodic, next_period_remaining={}ns", timer_id, next_period_remaining);
                    } else {
                        remaining_time.value.sec = remaining_ns / 1_000_000_000;
                        remaining_time.value.nsec = remaining_ns % 1_000_000_000;
                    }
                } else {
                    remaining_time.value.sec = remaining_ns / 1_000_000_000;
                    remaining_time.value.nsec = remaining_ns % 1_000_000_000;
                }
                
                debug!("Timer {}: elapsed={}ns, remaining={}ns", timer_id, elapsed_ns, remaining_ns);
            }
        }

        *curr_value_ptr.get_mut() = remaining_time;
        debug!("Timer {} gettime: remaining={}.{}s, interval={}.{}s", 
               timer_id, 
               remaining_time.value.sec, remaining_time.value.nsec,
               remaining_time.interval.sec, remaining_time.interval.nsec);
        Ok(0)
    }

    /// POSIX Timer GetOverrun 系统调用
    /// int timer_getoverrun(timer_t timerid);
    pub async fn sys_timer_getoverrun(&self, timer_id: TimerT) -> SysResult {
        debug!(
            "[task {}] sys_timer_getoverrun @ timer_id: {}",
            self.tid, timer_id
        );

        // 验证Timer ID
        if timer_id == 0 {
            return Err(Errno::EINVAL);
        }

        let mut manager = TIMER_MANAGER.lock();
        
        // 首先更新Timer的超限计数
        manager.update_timer_overrun(timer_id)?;
        
        let timer = manager.get_timer(timer_id).ok_or(Errno::EINVAL)?;
        let timer_guard = timer.lock();
        
        // 检查权限
        if timer_guard.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }

        let overrun_count = timer_guard.overrun_count;
        debug!("Timer {} overrun count: {}", timer_id, overrun_count);
        Ok(overrun_count)
    }
}

// TimerFD 相关实现
impl UserTaskContainer {
    /// TimerFD Create 系统调用
    /// int timerfd_create(int clockid, int flags);
    pub async fn sys_timerfd_create(
        &self,
        clock_id: usize,
        flags: usize,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timerfd_create @ clock_id: {}, flags: {}",
            self.tid, clock_id, flags
        );

        // 验证时钟ID
        if clock_id > super::types::time::CLOCK_THREAD_CPUTIME_ID {
            return Err(Errno::EINVAL);
        }

        // 验证flags
        if flags & !(super::types::time::TFD_CLOEXEC | super::types::time::TFD_NONBLOCK) != 0 {
            return Err(Errno::EINVAL);
        }

        // 创建TimerFD
        let fd = {
            let mut manager = TIMER_MANAGER.lock();
            manager.create_timerfd(clock_id, flags, self.tid)
        };

        debug!("Created timerfd with fd: {}", fd);
        Ok(fd)
    }

    /// TimerFD SetTime 系统调用
    /// int timerfd_settime(int fd, int flags, const struct itimerspec *new_value, struct itimerspec *old_value);
    pub async fn sys_timerfd_settime(
        &self,
        fd: usize,
        flags: usize,
        new_value_ptr: UserRef<ITimerSpec>,
        old_value_ptr: UserRef<ITimerSpec>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timerfd_settime @ fd: {}, flags: {}, new_value_ptr: {}, old_value_ptr: {}",
            self.tid, fd, flags, new_value_ptr, old_value_ptr
        );

        // 验证文件描述符
        if fd == 0 {
            return Err(Errno::EINVAL);
        }

        // 验证flags
        if flags & !super::types::time::TFD_TIMER_ABSTIME != 0 {
            return Err(Errno::EINVAL);
        }

        let manager = TIMER_MANAGER.lock();
        
        // 获取TimerFD文件信息
        let timerfd_file = manager.get_timerfd(fd).ok_or(Errno::EBADF)?;
        
        // 检查权限
        if timerfd_file.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }
        
        let timer = manager.get_timer(timerfd_file.timer_id).ok_or(Errno::EINVAL)?;
        let mut timer_guard = timer.lock();

        // 保存旧值
        if old_value_ptr.is_valid() {
            *old_value_ptr.get_mut() = timer_guard.itimer;
        }

        // 设置新值 - 必须提供new_value指针
        if !new_value_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        let new_value = new_value_ptr.get_ref();
        
        // 验证时间值
        if new_value.value.nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        
        if new_value.interval.nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }

        let current_time = current_nsec();
        
        // 检查是否应该激活Timer
        if new_value.value.sec > 0 || new_value.value.nsec > 0 {
            timer_guard.is_active = true;
            timer_guard.overrun_count = 0;
            
            // 计算Timer的启动时间和下次触发时间
            if (flags & super::types::time::TFD_TIMER_ABSTIME) != 0 {
                // 绝对时间模式：直接使用指定的时间
                timer_guard.start_time = 0;
                timer_guard.next_fire_time = new_value.value.sec * 1_000_000_000 + new_value.value.nsec;
            } else {
                // 相对时间模式：从当前时间开始计算
                timer_guard.start_time = current_time;
                let delay_ns = new_value.value.sec * 1_000_000_000 + new_value.value.nsec;
                timer_guard.next_fire_time = current_time + delay_ns;
            }
            
            debug!("TimerFD {} activated: start_time={}, next_fire_time={}", 
                   fd, timer_guard.start_time, timer_guard.next_fire_time);
        } else {
            timer_guard.is_active = false;
            timer_guard.start_time = 0;
            timer_guard.next_fire_time = 0;
            debug!("TimerFD {} deactivated", fd);
        }
        
        timer_guard.itimer = *new_value;

        Ok(0)
    }

    /// TimerFD GetTime 系统调用
    /// int timerfd_gettime(int fd, struct itimerspec *curr_value);
    pub async fn sys_timerfd_gettime(
        &self,
        fd: usize,
        curr_value_ptr: UserRef<ITimerSpec>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_timerfd_gettime @ fd: {}, curr_value_ptr: {}",
            self.tid, fd, curr_value_ptr
        );

        // 验证文件描述符
        if fd == 0 {
            return Err(Errno::EINVAL);
        }

        if !curr_value_ptr.is_valid() {
            return Err(Errno::EINVAL);
        }

        let manager = TIMER_MANAGER.lock();
        
        // 获取TimerFD文件信息
        let timerfd_file = manager.get_timerfd(fd).ok_or(Errno::EBADF)?;
        
        // 检查权限
        if timerfd_file.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }
        
        let timer = manager.get_timer(timerfd_file.timer_id).ok_or(Errno::EINVAL)?;
        let mut timer_guard = timer.lock();

        // 计算当前剩余时间
        let current_time = current_nsec();
        let mut remaining_time = timer_guard.itimer;
        
        if timer_guard.is_active && (timer_guard.itimer.value.sec > 0 || timer_guard.itimer.value.nsec > 0) {
            // 如果timer是激活的，计算剩余时间
            let total_remaining_ns = timer_guard.itimer.value.sec * 1_000_000_000 + timer_guard.itimer.value.nsec;
            
            if total_remaining_ns > 0 && timer_guard.start_time > 0 {
                // 计算实际经过的时间
                let elapsed_ns = if current_time >= timer_guard.start_time {
                    current_time - timer_guard.start_time
                } else {
                    0
                };
                
                // 计算剩余时间
                let remaining_ns = if elapsed_ns >= total_remaining_ns {
                    0
                } else {
                    total_remaining_ns - elapsed_ns
                };
                
                // 如果是周期性timer，计算下一个周期的剩余时间
                if timer_guard.itimer.interval.sec > 0 || timer_guard.itimer.interval.nsec > 0 {
                    let interval_ns = timer_guard.itimer.interval.sec * 1_000_000_000 + timer_guard.itimer.interval.nsec;
                    if interval_ns > 0 {
                        // 计算当前周期数
                        let current_period = elapsed_ns / total_remaining_ns;
                        // 计算下一个周期的开始时间
                        let next_period_start = timer_guard.start_time + (current_period + 1) * total_remaining_ns;
                        // 计算到下一个周期的剩余时间
                        let next_period_remaining = if current_time >= next_period_start {
                            0
                        } else {
                            next_period_start - current_time
                        };
                        
                        remaining_time.value.sec = next_period_remaining / 1_000_000_000;
                        remaining_time.value.nsec = next_period_remaining % 1_000_000_000;
                        
                        debug!("TimerFD {}: periodic, next_period_remaining={}ns", fd, next_period_remaining);
                    } else {
                        remaining_time.value.sec = remaining_ns / 1_000_000_000;
                        remaining_time.value.nsec = remaining_ns % 1_000_000_000;
                    }
                } else {
                    remaining_time.value.sec = remaining_ns / 1_000_000_000;
                    remaining_time.value.nsec = remaining_ns % 1_000_000_000;
                }
                
                debug!("TimerFD {}: elapsed={}ns, remaining={}ns", fd, elapsed_ns, remaining_ns);
            }
        }

        *curr_value_ptr.get_mut() = remaining_time;
        debug!("TimerFD {} gettime: remaining={}.{}s, interval={}.{}s", 
               fd, 
               remaining_time.value.sec, remaining_time.value.nsec,
               remaining_time.interval.sec, remaining_time.interval.nsec);
        Ok(0)
    }

    /// TimerFD Close 系统调用
    /// int close(int fd);
    pub async fn sys_timerfd_close(&self, fd: usize) -> SysResult {
        debug!(
            "[task {}] sys_timerfd_close @ fd: {}",
            self.tid, fd
        );

        // 验证文件描述符
        if fd == 0 {
            return Err(Errno::EINVAL);
        }

        let mut manager = TIMER_MANAGER.lock();
        
        // 获取TimerFD文件信息
        let timerfd_file = manager.get_timerfd(fd).ok_or(Errno::EBADF)?;
        
        // 检查权限
        if timerfd_file.owner_pid != self.tid {
            return Err(Errno::EPERM);
        }
        
        // 删除TimerFD文件
        manager.remove_timerfd(fd);
        
        debug!("TimerFD {} closed successfully", fd);
        Ok(0)
    }
}

// 用于等待指定纳秒数的Future
pub struct WaitUntilNsec(pub usize);

impl Future for WaitUntilNsec {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ns = current_nsec();
        
        if ns >= self.0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}
