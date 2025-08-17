use core::{cmp::Ordering, ops::Add};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TimeVal {
    /// 秒
    pub sec: usize,
    /// 微秒, 范围在0~999999
    pub usec: usize,
}

impl Add for TimeVal {
    type Output = TimeVal;

    fn add(self, rhs: Self) -> Self::Output {
        let nsec = self.usec + rhs.usec;
        Self {
            sec: self.sec + rhs.sec + nsec / 1_000_000_000,
            usec: nsec % 1_000_000_000,
        }
    }
}

impl PartialOrd for TimeVal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        if self.sec > other.sec {
            Some(Ordering::Greater)
        } else if self.sec < other.sec {
            Some(Ordering::Less)
        } else {
            if self.usec > other.usec {
                Some(Ordering::Greater)
            } else if self.usec < other.usec {
                Some(Ordering::Less)
            } else {
                Some(Ordering::Equal)
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug, Default, Copy)]
pub struct ITimerVal {
    pub interval: TimeVal,
    pub value: TimeVal,
}

/// 程序运行的时间
#[allow(dead_code)]
#[derive(Default, Clone, Copy)]
pub struct TMS {
    /// 进程执行用户代码的时间
    pub utime: u64,
    /// 进程执行内核代码的时间
    pub stime: u64,
    /// 子进程执行用户代码的时间
    pub cutime: u64,
    /// 子进程执行内核代码的时间
    pub cstime: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessTimer {
    pub timer: ITimerVal,
    pub next: TimeVal,
    pub last: TimeVal,
}

// 导入TimeSpec
use fs::TimeSpec;

// POSIX Timer 相关数据结构
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ITimerSpec {
    pub interval: TimeSpec,
    pub value: TimeSpec,
}

/// POSIX Timer 标识符类型
pub type TimerT = usize;

/// 信号事件结构体
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SigEvent {
    pub sigev_value: isize,      // 信号值
    pub sigev_signo: i32,        // 信号编号
    pub sigev_notify: i32,       // 通知类型
    pub sigev_notify_function: usize, // 通知函数指针
    pub sigev_notify_attributes: usize, // 通知属性指针
}

/// POSIX Timer 结构体
#[derive(Debug, Clone)]
pub struct PosixTimer {
    pub id: TimerT,                    // Timer ID
    pub clock_id: usize,               // 时钟ID
    pub itimer: ITimerSpec,            // Timer 间隔和值
    pub overrun_count: usize,          // 超限计数
    pub is_active: bool,               // 是否激活
    pub owner_pid: usize,              // 拥有者进程ID
    pub notification: SigEvent,        // 通知设置
    pub start_time: usize,             // Timer启动时间（纳秒）
    pub next_fire_time: usize,         // 下次触发时间（纳秒）
}

impl Default for PosixTimer {
    fn default() -> Self {
        Self {
            id: 0,
            clock_id: 0,
            itimer: ITimerSpec::default(),
            overrun_count: 0,
            is_active: false,
            owner_pid: 0,
            notification: SigEvent::default(),
            start_time: 0,
            next_fire_time: 0,
        }
    }
}

// Timer相关常量
pub const TIMER_ABSTIME: usize = 0x01;

// 时钟ID常量
pub const CLOCK_REALTIME: usize = 0;
pub const CLOCK_MONOTONIC: usize = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: usize = 2;
pub const CLOCK_THREAD_CPUTIME_ID: usize = 3;
pub const CLOCK_MONOTONIC_RAW: usize = 4;

// 通知类型常量
pub const SIGEV_SIGNAL: i32 = 0;
pub const SIGEV_NONE: i32 = 1;
pub const SIGEV_THREAD: i32 = 2;

// TimerFD 相关常量
pub const TFD_CLOEXEC: usize = 0x00080000;
pub const TFD_NONBLOCK: usize = 0x00000800;
pub const TFD_TIMER_ABSTIME: usize = 0x00000001;

/// TimerFD 文件类型标识
pub const TIMERFD_FILE_TYPE: u8 = 0xFE; // 使用一个特殊的文件类型标识

/// TimerFD 文件信息结构体
#[derive(Debug, Clone)]
pub struct TimerFDFile {
    pub timer_id: TimerT,               // 关联的Timer ID
    pub clock_id: usize,                // 时钟ID
    pub flags: usize,                   // 创建时的标志
    pub owner_pid: usize,               // 拥有者进程ID
}
