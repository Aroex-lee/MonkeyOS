use std::io::Result;
use std::{env, fs, path::PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[allow(unused_macros)]
macro_rules! display {
    ($fmt:expr) => (println!("cargo:warning={}", format!($fmt)));
    ($fmt:expr, $($arg:tt)*) => (println!(concat!("cargo:warning=", $fmt), $($arg)*));
}

// 添加调试输出函数
fn debug_output(message: &str) {
    
    // 同时写入到文件
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("build_debug.log") {
        use std::io::Write;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let _ = writeln!(file, "[{}] {}", timestamp, message);
    }
}

// write module config to file.
fn write_module_config(driver_list: Vec<String>) {
    let manifest_path = PathBuf::from(env::var("OUT_DIR").expect("can't find manifest dir"));
    let mut module_file_content = String::new();
    
    debug_output(&format!("Writing module config for drivers: {:?}", driver_list));
    
    driver_list.into_iter().for_each(|module| {
        if module == "" {
            return;
        };
        module_file_content.push_str(&format!("extern crate {};\n", module.replace("-", "_")))
    });
    
    let drivers_file = manifest_path.join("drivers.rs");
    fs::write(&drivers_file, module_file_content)
        .expect("can't write file to manifest dir");
    
    debug_output(&format!("Generated drivers.rs at: {:?}", drivers_file));
}

fn main() {
    debug_output("=== Build script started ===");
    
    // 输出所有相关环境变量
    debug_output(&format!("BOARD: {}", env::var("BOARD").unwrap_or("NOT_SET".to_string())));
    debug_output(&format!("CARGO_CFG_TARGET_ARCH: {}", env::var("CARGO_CFG_TARGET_ARCH").unwrap_or("NOT_SET".to_string())));
    debug_output(&format!("CARGO_CFG_DRIVER: {}", env::var("CARGO_CFG_DRIVER").unwrap_or("NOT_SET".to_string())));
    debug_output(&format!("RUSTFLAGS: {}", env::var("RUSTFLAGS").unwrap_or("NOT_SET".to_string())));
    
    let drivers = std::env::var("CARGO_CFG_DRIVER")
        .unwrap_or(String::from(""))
        .split(",")
        .map(|x| x.trim().to_owned())
        .filter(|x| !x.is_empty())
        .collect();

    debug_output(&format!("Parsed drivers: {:?}", drivers));

    // write module configuration to OUT_PATH, then it will be included in the main.rs
    write_module_config(drivers);
    
    let board = env::var("BOARD").expect("can't find board");
    debug_output(&format!("Generating linker script for board: {}", board));
    
    gen_linker_script(&board)
        .expect("can't generate linker script");
    
    debug_output("=== Build script completed ===");
    
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_KERNEL_BASE");
    println!("cargo:rerun-if-env-changed=BOARD");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_DRIVER");
    println!("cargo:rerun-if-env-changed=build.rs");
    println!("cargo:rerun-if-env-changed=linker.lds.S");
}

fn gen_linker_script(platform: &str) -> Result<()> {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("can't find target");
    let board = env::var("BOARD").unwrap_or("qemu".to_string());
    let fname = format!("linker_{}_{}.lds", arch, platform);
    
    debug_output(&format!("Architecture: {}", arch));
    debug_output(&format!("Platform: {}", platform));
    debug_output(&format!("Linker script filename: {}", fname));
    
    let (output_arch, kernel_base) = if arch == "x86_64" {
        ("i386:x86-64", "0xffff800000200000")
    } else if arch.contains("riscv64") {
        ("riscv", "0xffffffc080200000") // OUTPUT_ARCH of both riscv32/riscv64 is "riscv"
    } else if arch.contains("aarch64") {
        // ("aarch64", "0x40080000")
        // ("aarch64", "0xffff000040080000")
        ("aarch64", "0xffff000040080000")
    } else if arch.contains("loongarch64") {
        match board.as_str() {
            "2k1000" => ("loongarch64", "0x9000000098000000"),
            _ => ("loongarch64", "0x9000000080000000"),
        }
    } else {
        (arch.as_str(), "0")
    };
    
    debug_output(&format!("Output arch: {}", output_arch));
    debug_output(&format!("Kernel base: {}", kernel_base));
    
    let ld_content = std::fs::read_to_string("linker.lds.S")?;
    let ld_content = ld_content.replace("%ARCH%", output_arch);
    let ld_content = ld_content.replace("%KERNEL_BASE%", kernel_base);
    let ld_content = ld_content.replace("%SMP%", "4");

    std::fs::write(&fname, ld_content)?;
    debug_output(&format!("Generated linker script: {}", fname));
    
    println!("cargo:rustc-link-arg=-Tkernel/{}", fname);
    println!("cargo:rerun-if-env-changed=CARGO_CFG_KERNEL_BASE");
    Ok(())
}
