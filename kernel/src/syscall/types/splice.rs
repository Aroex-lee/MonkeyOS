use bitflags::bitflags;

bitflags! {
    /// Flags for splice system call
    #[derive(Debug, Clone, Copy)]
    pub struct SpliceFlags: u32 {
        /// Attempt to move pages instead of copying
        const SPLICE_F_MOVE = 1;
        /// Do not block on I/O
        const SPLICE_F_NONBLOCK = 2;
        /// More data will be coming in a subsequent splice
        const SPLICE_F_MORE = 4;
        /// Unused for splice(); see vmsplice(2)
        const SPLICE_F_GIFT = 8;
    }
}

impl Default for SpliceFlags {
    fn default() -> Self {
        SpliceFlags::empty()
    }
}

/// vmsplice 相关的数据结构
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IoVec {
    pub iov_base: usize,  // 指向数据的指针
    pub iov_len: usize,   // 数据的长度
}

impl Default for IoVec {
    fn default() -> Self {
        Self {
            iov_base: 0,
            iov_len: 0,
        }
    }
}

/// vmsplice 标志位
pub const VMSPLICE_F_GIFT: usize = 0x01;  // 将页面作为"礼物"传递给内核
