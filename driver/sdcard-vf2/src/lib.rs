#![no_std]
#![feature(used_with_arg)]

extern crate alloc;

use alloc::sync::Arc;
use devices::{
    device::{BlkDriver, DeviceType, Driver},
    driver_define,
    VIRT_ADDR_START,
};
use log::{info,error};
use sync::Mutex;
use visionfive2_sd::{SDIo, SleepOps, Vf2SdDriver};

// SD 卡控制器基地址
pub const SDIO_BASE: usize = 0x16020000;
pub const KERNEL_SDIO_BASE: usize = SDIO_BASE + VIRT_ADDR_START;

// 时钟频率常量 (假设为 1GHz)
const CLOCK_FREQ: usize = 1_000_000_000;

/// SD IO 实现
pub struct SdIoImpl;

impl SDIo for SdIoImpl {
    fn read_reg_at(&self, offset: usize) -> u32 {
        let addr = (KERNEL_SDIO_BASE + offset) as *mut u32;
        unsafe { addr.read_volatile() }
    }

    fn write_reg_at(&mut self, offset: usize, val: u32) {
        let addr = (KERNEL_SDIO_BASE + offset) as *mut u32;
        unsafe { addr.write_volatile(val) }
    }

    fn read_data_at(&self, offset: usize) -> u64 {
        let addr = (KERNEL_SDIO_BASE + offset) as *mut u64;
        unsafe { addr.read_volatile() }
    }

    fn write_data_at(&mut self, offset: usize, val: u64) {
        let addr = (KERNEL_SDIO_BASE + offset) as *mut u64;
        unsafe { addr.write_volatile(val) }
    }
}

/// 睡眠操作实现
pub struct SleepOpsImpl;

impl SleepOps for SleepOpsImpl {
    fn sleep_ms(ms: usize) {
        sleep_ms(ms)
    }

    fn sleep_ms_until(ms: usize, f: impl FnMut() -> bool) {
        sleep_ms_until(ms, f)
    }
}

/// 毫秒级睡眠函数
fn sleep_ms(ms: usize) {
    let start = polyhal::time::Time::now().raw();
    while polyhal::time::Time::now().raw() - start < ms * CLOCK_FREQ / 1000 {
        core::hint::spin_loop();
    }
}

/// 带条件的毫秒级睡眠函数
fn sleep_ms_until(ms: usize, mut f: impl FnMut() -> bool) {
    let start = polyhal::time::Time::now().raw();
    while polyhal::time::Time::now().raw() - start < ms * CLOCK_FREQ / 1000 {
        if f() {
            return;
        }
        core::hint::spin_loop();
    }
}

/// VisionFive2 SD 卡块设备驱动
pub struct Vf2SdCardDriver {
    inner: Mutex<Vf2SdDriver<SdIoImpl, SleepOpsImpl>>,
}

impl Vf2SdCardDriver {
    /// 创建新的 SD 卡设备实例
    pub fn new() -> Self {
        let mut vf2_driver = Vf2SdDriver::new(SdIoImpl);
        vf2_driver.init();
        
        // 读取前三个块并16进制输出
        error!("Reading first 3 blocks from SD card:");
        for block_id in 0..3 {
            let mut buf = [0u8; 512];
            vf2_driver.read_block(block_id, &mut buf);
            
            error!("Block {}: ", block_id);
            // 输出前64字节的16进制数据
            for chunk in buf[..64].chunks(16) {
                let hex_str = chunk.iter()
                    .map(|b| alloc::format!("{:02x}", b))
                    .collect::<alloc::vec::Vec<_>>()
                    .join(" ");
                error!("  {}", hex_str);
            }
        }
        
        Self {
            inner: Mutex::new(vf2_driver),
        }
    }
}

impl Driver for Vf2SdCardDriver {
    fn get_id(&self) -> &str {
        "vf2-sdcard"
    }

    fn get_device_wrapper(self: Arc<Self>) -> DeviceType {
        DeviceType::BLOCK(self.clone())
    }
}

impl BlkDriver for Vf2SdCardDriver {
    fn read_blocks(&self, block_id: usize, buf: &mut [u8]) {
        let mut driver = self.inner.lock();
        
        // 确保缓冲区大小是 512 字节的倍数
        assert_eq!(buf.len() % 512, 0, "Buffer size must be multiple of 512 bytes");
        
        let block_count = buf.len() / 512;
        for i in 0..block_count {
            let start_offset = i * 512;
            let end_offset = start_offset + 512;
            driver.read_block(block_id + i, &mut buf[start_offset..end_offset]);
        }
    }

    fn write_blocks(&self, block_id: usize, buf: &[u8]) {
        let mut driver = self.inner.lock();
        
        // 确保缓冲区大小是 512 字节的倍数
        assert_eq!(buf.len() % 512, 0, "Buffer size must be multiple of 512 bytes");
        
        let block_count = buf.len() / 512;
        for i in 0..block_count {
            let start_offset = i * 512;
            let end_offset = start_offset + 512;
            driver.write_block(block_id + i, &buf[start_offset..end_offset]);
        }
    }

    fn capacity(&self) -> usize {
        // 返回 SD 卡容量，这里返回一个默认值
        // 实际实现中应该从 SD 卡的 CSD 寄存器读取容量信息
        64 * 1024 * 1024 * 1024
    }
}

// 驱动定义宏，用于自动注册驱动
driver_define!({
    info!("Initializing VisionFive2 SD card driver");
    Some(Arc::new(Vf2SdCardDriver::new()))
});