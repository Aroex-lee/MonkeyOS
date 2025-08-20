#![no_main]
#![no_std]
#![feature(extract_if)]
#![feature(async_closure)]
#![feature(let_chains)]

// include modules drivers
// mod drivers;
include!(concat!(env!("OUT_DIR"), "/drivers.rs"));

#[macro_use]
extern crate alloc;
#[macro_use]
extern crate bitflags;
#[macro_use]
extern crate log;
#[macro_use]
extern crate polyhal;
#[macro_use]
extern crate cfg_if;

extern crate polyhal_boot;
extern crate polyhal_trap;

#[macro_use]
mod logging;

mod consts;
mod panic;
mod socket;
mod syscall;
mod tasks;
mod user;
mod utils;

use crate::tasks::current_user_task;
use crate::user::task_ilegal;
// use alloc::sync::Arc;
use core::hint::spin_loop;
use devices::{self, get_int_device, PAGE_SIZE, VIRT_ADDR_START};
use executor::current_task;
use fs::file::File;
use fs::FileType;
use polyhal::common::PageAlloc;
use polyhal::irq::IRQ;
use polyhal::mem::{get_fdt, get_mem_areas};
use polyhal::{va, PhysAddr};
use polyhal_trap::trap::TrapType;
use polyhal_trap::trapframe::{TrapFrame, TrapFrameArgs};
use runtime::frame::{frame_alloc_persist, frame_unalloc};
use tasks::UserTask;
use user::user_cow_int;
use vfscore::OpenFlags;

pub struct PageAllocImpl;

impl PageAlloc for PageAllocImpl {
    #[inline]
    fn alloc(&self) -> PhysAddr {
        unsafe { frame_alloc_persist().expect("can't alloc frame") }
    }

    #[inline]
    fn dealloc(&self, paddr: PhysAddr) {
        unsafe {
            frame_unalloc(paddr);
            paddr.clear_len(PAGE_SIZE);
        }
    }
}

#[export_name = "_interrupt_for_arch"]
/// Handle kernel interrupt
fn kernel_interrupt(cx_ref: &mut TrapFrame, trap_type: TrapType) {
    match trap_type {
        TrapType::StorePageFault(addr)
        | TrapType::InstructionPageFault(addr)
        | TrapType::LoadPageFault(addr) => {
            if addr > VIRT_ADDR_START {
                panic!(
                    "kernel page error: {:#x} sepc: {:#x}",
                    addr,
                    cx_ref[TrapFrameArgs::SEPC]
                );
            }
            // judge whether it is trigger by a user_task handler.
            if let Some(task) = current_task().downcast_arc::<UserTask>().ok() {
                let cx_ref = task.force_cx_ref();
                if task.pcb.is_locked() {
                    // task.pcb.force_unlock();
                    unsafe {
                        task.pcb.force_unlock();
                    }
                }
                user_cow_int(task, cx_ref, va!(addr));
            } else {
                panic!("page fault: {:#x?}", trap_type);
            }
        }
        TrapType::IllegalInstruction(addr) => {
            if addr > VIRT_ADDR_START {
                return;
            }
            let task = current_user_task();
            warn!(
                "illegal instruction fault @ {:#x} paddr: {:?}",
                addr,
                task.page_table.translate(addr.into()),
            );
            warn!("the fault occurs @ {:#x}", cx_ref[TrapFrameArgs::SEPC]);
            // warn!("user_task map: {:#x?}", task.pcb.lock().memset);
            warn!(
                "mapped ppn addr: {:#x} @ {:?}",
                cx_ref[TrapFrameArgs::SEPC],
                task.page_table
                    .translate(cx_ref[TrapFrameArgs::SEPC].into())
            );
            task_ilegal(&task, va!(cx_ref[TrapFrameArgs::SEPC]), cx_ref);
            // panic!("illegal Instruction")
            // let signal = task.tcb.read().signal.clone();
            // if signal.has_sig(SignalFlags::SIGSEGV) {
            //     task.exit_with_signal(SignalFlags::SIGSEGV.num());
            // } else {
            //     return UserTaskControlFlow::Break
            // }
            // current_user_task()
            //     .tcb
            //     .write()
            //     .signal
            //     .add_signal(SignalFlags::SIGSEGV);
            // return UserTaskControlFlow::Break;
        }
        TrapType::SupervisorExternal => {
            get_int_device().try_handle_interrupt(u32::MAX);
        }
        _ => {
            // warn!("trap_type: {:?}  context: {:#x?}", trap_type, cx);
            // debug!("kernel_interrupt");
        }
    };
}

/// The kernel entry
fn main(hart_id: usize) {
    IRQ::int_disable();
    //println!("猴子1号，你好！");
    // Ensure this is the first core
    runtime::init();
    //println!("猴子1号，你好！");

    let str = include_str!("banner.txt");
    println!("{}", str);
    //println!("猴子1号，你好！");

    polyhal::common::init(&PageAllocImpl);
    get_mem_areas().cloned().for_each(|(start, size)| {
        info!("memory area: {:#x} - {:#x}", start, start + size);
        runtime::frame::add_frame_map(start, start + size);
    });

    println!("run kernel @ hart {}", hart_id);
    //println!("猴子1号，你好！");
    extern "C" {
        fn _start();
        fn _end();
    }
    info!(
        "program size: {}KB",
        (_start as usize - _end as usize) / 1024
    );

    // Boot all application core.
    // polyhal::multicore::MultiCore::boot_all();
    //println!("猴子1号，你好！");
    devices::prepare_drivers();

    if let Ok(fdt) = get_fdt() {
        for node in fdt.all_nodes() {
            devices::try_to_add_device(&node);
        }
    }
        println!("猴子3号，你好！");
    {
        use devices::device::Driver as _;
        let devs = devices::ALL_DEVICES.lock();
        println!("当前已注册设备：");
        println!("  RTC: {} 个", devs.rtc.len());
        for (i, d) in devs.rtc.iter().enumerate() {
            println!("    [{}] {}", i, d.get_id());
        }
        println!("  Block: {} 个", devs.blk.len());
        for (i, d) in devs.blk.iter().enumerate() {
            println!("    [{}] {}", i, d.get_id());
        }
        println!("  Net: {} 个", devs.net.len());
        for (i, d) in devs.net.iter().enumerate() {
            println!("    [{}] {}", i, d.get_id());
        }
        println!("  UART: {} 个", devs.uart.len());
        for (i, d) in devs.uart.iter().enumerate() {
            println!("    [{}] {}", i, d.get_id());
        }
        println!("  Input: {} 个", devs.input.len());
        for (i, d) in devs.input.iter().enumerate() {
            println!("    [{}] {}", i, d.get_id());
        }
    }

    //println!("猴子1号，你好！");
    // get devices and init
    devices::regist_devices_irq();
    
    // TODO: test ebreak
    // Instruction::ebreak();
    //println!("猴子1号，你好！");

    // initialize filesystem
    fs::init();
    
    // 尝试读取动态链接库文件并输出内容
    println!("尝试读取动态链接库文件...");
    
    // 尝试读取 /usr/lib/libncursesw.so.6
    match File::open("/usr/lib/libncursesw.so.6".into(), OpenFlags::O_RDONLY) {
        Ok(mut file) => {
            println!("成功打开 /usr/lib/libncursesw.so.6");
            let file_size = file.file_size().unwrap_or(0);
            println!("文件大小: {} 字节", file_size);
            
            // 读取文件前1024字节作为头部信息
            let mut buffer = vec![0u8; 1024.min(file_size as usize)];
            match file.readat(0, &mut buffer) {
                Ok(read_size) => {
                    println!("成功读取 {} 字节", read_size);
                    println!("文件头部内容 (前64字节):");
                    for (i, &byte) in buffer.iter().take(64).enumerate() {
                        if i % 16 == 0 {
                            print!("\n{:04x}: ", i);
                        }
                        print!("{:02x} ", byte);
                    }
                    println!();
                    
                    // 尝试解析ELF头
                    if buffer.len() >= 4 && buffer[0..4] == [0x7f, 0x45, 0x4c, 0x46] {
                        println!("这是一个有效的ELF文件");
                        if buffer[4] == 1 {
                            println!("架构: 32位");
                        } else if buffer[4] == 2 {
                            println!("架构: 64位");
                        }
                        if buffer[5] == 1 {
                            println!("字节序: 小端");
                        } else if buffer[5] == 2 {
                            println!("字节序: 大端");
                        }
                        if buffer[6] == 1 {
                            println!("ELF版本: 1");
                        }
                    } else {
                        println!("不是有效的ELF文件");
                    }
                }
                Err(e) => println!("读取文件内容失败: {:?}", e),
            }
        }
        Err(e) => {
            println!("无法打开 /usr/lib/libncursesw.so.6: {:?}", e);
            
            // 检查 /usr/lib 目录是否存在
            match File::open("/usr/lib".into(), OpenFlags::O_DIRECTORY) {
                Ok(dir) => {
                    println!("/usr/lib 目录存在");
                    match dir.read_dir() {
                        Ok(entries) => {
                            println!("/usr/lib 目录内容:");
                            for entry in entries {
                                println!("  {} ({})", entry.filename, 
                                    match entry.file_type {
                                        FileType::File => "文件",
                                        FileType::Directory => "目录",
                                        FileType::Device => "设备",
                                        FileType::Socket => "套接字",
                                        FileType::Link => "链接",
                                    }
                                );
                            }
                        }
                        Err(e) => println!("读取 /usr/lib 目录失败: {:?}", e),
                    }
                }
                Err(e) => println!("/usr/lib 目录不存在: {:?}", e),
            }
        }
    }
    
    // 尝试读取其他可能的库文件路径
    let possible_paths = [
        "/lib/libncursesw.so.6",
        "/usr/lib/libncursesw.so.6",
        "/musl/lib/libncursesw.so.6",
        "/glibc/lib/libncursesw.so.6",
    ];
    
    println!("\n检查其他可能的库文件路径:");
    for path in &possible_paths {
        match File::open((*path).into(), OpenFlags::O_RDONLY) {
            Ok(mut file) => {
                let file_size = file.file_size().unwrap_or(0);
                println!("找到 {} (大小: {} 字节)", path, file_size);
                
                // 读取文件头部
                let mut buffer = vec![0u8; 64.min(file_size as usize)];
                if let Ok(read_size) = file.readat(0, &mut buffer) {
                    println!("  头部内容: {:02x?}", &buffer[..read_size]);
                }
            }
            Err(e) => {
                println!("  {}: {:?}", path, e);
            }
        }
    }
    
    // 进一步诊断文件系统问题
    println!("\n=== 文件系统深度诊断 ===");
    
    // 检查根目录挂载状态
    println!("检查根目录挂载状态:");
    match File::open("/".into(), OpenFlags::O_DIRECTORY) {
        Ok(root_dir) => {
            println!("根目录可以打开");
            match root_dir.read_dir() {
                Ok(entries) => {
                    println!("根目录内容 (前20项):");
                    for (i, entry) in entries.into_iter().enumerate().take(20) {
                        println!("  {}: {} ({})", i, entry.filename, 
                            match entry.file_type {
                                FileType::File => "文件",
                                FileType::Directory => "目录",
                                FileType::Device => "设备",
                                FileType::Socket => "套接字",
                                FileType::Link => "链接",
                            }
                        );
                    }
                }
                Err(e) => println!("读取根目录失败: {:?}", e),
            }
        }
        Err(e) => println!("无法打开根目录: {:?}", e),
    }
    
    // 尝试创建和删除测试文件
    println!("\n测试文件系统写操作:");
    let test_file_path = "/test_write.txt";
    match File::open(test_file_path.into(), OpenFlags::O_CREAT | OpenFlags::O_WRONLY) {
        Ok(mut test_file) => {
            println!("成功创建测试文件 {}", test_file_path);
            match test_file.writeat(0, b"Hello MonkeyOS!") {
                Ok(written) => println!("成功写入 {} 字节", written),
                Err(e) => println!("写入失败: {:?}", e),
            }
        }
        Err(e) => println!("创建测试文件失败: {:?}", e),
    }
    
    // 检查文件系统统计信息
    println!("\n检查文件系统统计信息:");
    match File::open("/".into(), OpenFlags::O_DIRECTORY) {
        Ok(root_dir) => {
            // 尝试获取文件系统信息
            println!("根目录文件描述符: 已获取");
            // 尝试获取文件大小信息
            match root_dir.file_size() {
                Ok(size) => println!("根目录大小: {} 字节", size),
                Err(e) => println!("无法获取根目录大小: {:?}", e),
            }
        }
        Err(e) => println!("无法获取根目录信息: {:?}", e),
    }
    
    // 检查 /usr/lib 目录的详细信息
    println!("\n检查 /usr/lib 目录详细信息:");
    match File::open("/usr/lib".into(), OpenFlags::O_DIRECTORY) {
        Ok(usr_lib_dir) => {
            println!("/usr/lib 目录可以打开");
            // 尝试获取目录的inode信息
            println!("目录描述符: 已获取");
            match usr_lib_dir.file_size() {
                Ok(size) => println!("/usr/lib 目录大小: {} 字节", size),
                Err(e) => println!("无法获取 /usr/lib 目录大小: {:?}", e),
            }
        }
        Err(e) => println!("/usr/lib 目录无法打开: {:?}", e),
    }
    
    // 尝试以不同权限打开文件
    println!("\n尝试以不同权限打开 libncursesw.so.6:");
    let test_permissions = [
        (OpenFlags::O_RDONLY, "只读"),
        (OpenFlags::O_RDWR, "读写"),
        (OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK, "只读非阻塞"),
    ];
    
    for (flags, desc) in test_permissions {
        match File::open("/usr/lib/libncursesw.so.6".into(), flags) {
            Ok(file) => {
                println!("  {}: 成功", desc);
                let file_size = file.file_size().unwrap_or(0);
                println!("    文件大小: {} 字节", file_size);
            }
            Err(e) => println!("  {}: 失败 - {:?}", desc, e),
        }
    }
    
    // Note: /var/tmp is already mounted as RamFs in fs::init(), no need to create it manually
    // 输出根目录下的文件
    /*  println!("根目录下的文件列表：");
    let root_dir = File::open("/".into(), OpenFlags::O_DIRECTORY).expect("无法打开根目录");
    match root_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取目录失败: {:?}", e),
    }
    // println!("猴子1号，你好！");
    // enable interrupts
    IRQ::int_enable();
    // println!("猴子2号，你好！");

    println!("musl目录内容：");
    let musl_dir = File::open("/musl".into(), OpenFlags::O_DIRECTORY).expect("无法打开musl目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取musl目录失败: {:?}", e),
    }
    println!("glibc目录内容：");
    let musl_dir = File::open("/glibc".into(), OpenFlags::O_DIRECTORY).expect("无法打开glibc目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取glibc目录失败: {:?}", e),
    }

    println!("musl basic目录内容：");
    let musl_dir =
        File::open("/musl/basic".into(), OpenFlags::O_DIRECTORY).expect("无法打开musl/basic目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取musl/basic目录失败: {:?}", e),
    }

    println!("musl lib目录内容：");
    let musl_dir =
        File::open("/musl/lib".into(), OpenFlags::O_DIRECTORY).expect("无法打开musl/lib目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取musl/lib目录失败: {:?}", e),
    }

    println!("musl/ltp目录内容：");
    let musl_dir =
        File::open("/musl/ltp".into(), OpenFlags::O_DIRECTORY).expect("无法打开musl/ltp目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取musl/ltp目录失败: {:?}", e),
    }*/
    //println!("bin目录内容：");
    /*  let musl_dir = File::open("/bin".into(), OpenFlags::O_DIRECTORY).expect("无法打开bin目录");
    match musl_dir.read_dir() {
        Ok(entries) => {
            for entry in entries {
                println!(
                    "{} ({})",
                    entry.filename,
                    match entry.file_type {
                        FileType::File => "文件",
                        FileType::Directory => "目录",
                        FileType::Device => "设备",
                        FileType::Socket => "套接字",
                        FileType::Link => "链接",
                    }
                );
            }
        }
        Err(e) => println!("读取bin目录失败: {:?}", e),
    }*/
    // cache task with task templates
    //tasks::exec::cache_task_template("/musl/busybox".into()).expect("can't cache task");
    // tasks::exec::cache_task_template("/runtest.exe".into()).expect("can't cache task");
    //  tasks::exec::cache_task_template("/entry-static.exe".into()).expect("can't cache task");
    //tasks::exec::cache_task_template("/musl/lib/libc.so".into()).expect("can't cache task");
    // tasks::exec::cache_task_template("/lua".into()).expect("can't cache task");tasks::exec::cache_task_template("/lmbench_all").expect("can't cache task");

    // init kernel threads and async executor
    //tasks::init();
    //log::info!("run tasks");
    // loop { arch::wfi() }
    tasks::init();
    log::info!("run tasks");
    //println!("猴子1000号，你好！");
    //let current_task = current_user_task();
    // Open the /musl directory
    //let musl_dir = File::open("/musl".into(), OpenFlags::O_DIRECTORY).expect("无法打开/musl目录");
    // Change the current directory to /musl
    //current_task.pcb.lock().curr_dir = Arc::new(musl_dir);
    tasks::run_tasks();

    println!("Task All Finished!");
}

fn secondary(hart_id: usize) {
    println!("run kernel @ hart {}", hart_id);
    // loop { arch::wfi() }
    // tasks::run_tasks();
    loop {
        spin_loop();
    }
}

polyhal_boot::define_entry!(main, secondary);
