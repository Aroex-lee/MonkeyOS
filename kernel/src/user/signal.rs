use core::mem::size_of;

use executor::AsyncTask;
use log::debug;
use polyhal_trap::trapframe::TrapFrameArgs;
use signal::SignalFlags;

use crate::syscall::types::signal::{SignalUserContext, SigInfo};
use crate::tasks::{current_user_task, UserTaskControlFlow};
use crate::utils::useref::UserRef;
use polyhal::VirtAddr;

use super::UserTaskContainer;

impl UserTaskContainer {
    pub async fn handle_signal(&self, signal: SignalFlags) {
        // 添加详细的信号处理调试信息  
        warn!("SIGNAL_DEBUG: Handling signal {:?} for task_id={}, process_id={}",   
            signal, self.task.get_task_id(), self.task.process_id);  
        warn!("SIGNAL_DEBUG: Signal {:?} source analysis for task {}", signal, self.task.get_task_id());  
        warn!("SIGNAL_DEBUG: Current PC: {:#x}", self.task.force_cx_ref()[TrapFrameArgs::SEPC]);  

        // 让SIGCHLD信号按照正常流程处理，不做特殊干预
        if signal == SignalFlags::SIGCHLD {
            warn!("SIGCHLD_DEBUG: SIGCHLD signal received for task {}, processing normally", self.task.get_task_id());

            // 获取信号动作进行调试
            let sigaction = self.task.pcb.lock().sigaction[signal.num()].clone();
            warn!("SIGCHLD_DEBUG: SIGCHLD handler: {:#x}, flags: {:#x}", sigaction.handler, sigaction.flags);
        }

        // ... 其余代码保持不变
        debug!(
            "handle signal: {:?} task_id: {}",
            signal,
            self.task.get_task_id()
        );

        // if the signal is SIGKILL, then exit the task immediately.
        // the SIGKILL can't be catched and be ignored.
        if signal == SignalFlags::SIGKILL {
            self.task.exit_with_signal(signal.num());
        }

        // get the signal action for the signal.
        let sigaction = self.task.pcb.lock().sigaction[signal.num()].clone();

        // if there doesn't have signal handler.
        // Then use default handler. Exit or do nothing.
        // SIG_ERR = -1, SIG_DEF(default) = 0, SIG_IGN = 1(ignore)
        if sigaction.handler == 0 {
            match signal {
                // 这些信号的默认行为是终止进程
                SignalFlags::SIGCANCEL | SignalFlags::SIGSEGV | SignalFlags::SIGILL | 
                SignalFlags::SIGABRT | SignalFlags::SIGIOT | SignalFlags::SIGQUIT | SignalFlags::SIGTERM |
                SignalFlags::SIGHUP | SignalFlags::SIGINT | SignalFlags::SIGPIPE |
                SignalFlags::SIGALRM | SignalFlags::SIGFPE | SignalFlags::SIGBUS |
                SignalFlags::SIGTRAP | SignalFlags::SIGXCPU | SignalFlags::SIGXFSZ |
                SignalFlags::SIGVTALRM | SignalFlags::SIGPROF | SignalFlags::SIGUSR1 |
                SignalFlags::SIGUSR2 => {
                    if signal == SignalFlags::SIGSEGV {  
                        warn!("SIGNAL_DEBUG: SIGSEGV default exit - this indicates memory access failure");  
                        warn!("SIGNAL_DEBUG: Check if gap region allocation was successful but mapping failed");  
                    } else if signal == SignalFlags::SIGABRT || signal == SignalFlags::SIGIOT {
                        debug!("SIGABRT/SIGIOT received, terminating process as expected for abort()");
                    }
                    current_user_task().exit_with_signal(signal.num());
                }
                // 这些信号的默认行为是忽略
                SignalFlags::SIGTIMER | SignalFlags::SIGCHLD | SignalFlags::SIGURG |
                SignalFlags::SIGWINCH | SignalFlags::SIGIO | SignalFlags::SIGPWR => {
                    debug!("Signal {:?} ignored by default handler", signal);
                    return;
                }
                // SIGSTOP和SIGTSTP的默认行为是暂停进程，但我们暂时不支持进程暂停
                SignalFlags::SIGSTOP | SignalFlags::SIGTSTP | SignalFlags::SIGTTIN | SignalFlags::SIGTTOU => {
                    debug!("Stop signal {:?} received, but process suspension not implemented, ignoring", signal);
                    return;
                }
                // SIGCONT的默认行为是继续执行暂停的进程
                SignalFlags::SIGCONT => {
                    debug!("SIGCONT received, continuing process execution");
                    return;
                }
                _ => {
                    warn!("Unknown signal {:?} with default handler, ignoring", signal);
                }
            }
            return;
        }
        // ignore signal if the handler of is SIG_IGN(1)
        if sigaction.handler == 1 {
            return;
        }

        // 强化的信号处理器地址验证
        if sigaction.handler < 0x10000 || sigaction.handler >= 0x800000000000 {
            warn!("Invalid signal handler address: {:#x} for signal {:?} in task {}", 
                sigaction.handler, signal, self.task.get_task_id());
            // 对于无效处理器，强制退出
            self.task.exit_with_signal(signal.num());
            return;
        }

        // 验证处理器地址是否在可执行内存区域中
        let handler_valid = {
            let pcb = self.task.pcb.lock();
            pcb.memset.iter().any(|area| {
                let in_area = area.contains(sigaction.handler);
                let is_executable = matches!(area.mtype, 
                    crate::tasks::MemType::Mmap |  // 现在统一使用Mmap，包括代码段
                    crate::tasks::MemType::Stack |
                    crate::tasks::MemType::CodeSection  // 保持向后兼容
                );
                
                if in_area {
                    warn!("Signal handler {:#x} found in area: start={:#x}, len={:#x}, type={:?}, executable={}",
                        sigaction.handler, area.start, area.len, area.mtype, is_executable);
                }
                
                in_area && is_executable
            })
        };

        if !handler_valid {
            warn!("Signal handler address {:#x} is not in executable memory for signal {:?} in task {}", 
                sigaction.handler, signal, self.task.get_task_id());
            // 对于定位在无效内存的处理器，强制退出
            self.task.exit_with_signal(signal.num());
            return;
        }

        // 暂时屏蔽 SIGTIMER 的处理，直到我们确认其他问题解决
        if signal == SignalFlags::SIGTIMER {
            warn!("Temporarily blocking SIGTIMER signal processing for stability in task {}", self.task.get_task_id());
            return;
        }

        // 对于SIGSYNCCALL信号也要小心处理，因为它与多线程TLS相关
        if signal == SignalFlags::SIGSYNCCALL {
            warn!("Processing SIGSYNCCALL signal for task {}, handler: {:#x}", 
                  self.task.get_task_id(), sigaction.handler);
        }
        
        // 临时保护措施：对于SIGCHLD信号，如果出现崩溃问题，直接使用默认行为

        // SIGCHLD处理已经在函数开始处处理了，这里不需要重复处理

        info!(
            "handle signal: {:?} task: {}",
            signal,
            self.task.get_task_id()
        );

        // let cx_ref = unsafe { task.get_cx_ptr().as_mut().unwrap() };
        let cx_ref = self.task.force_cx_ref();
        // store task_mask and context.
        let task_mask = self.task.tcb.read().sigmask;
        let store_cx = cx_ref.clone();
        self.task.tcb.write().sigmask = sigaction.mask;

        // alloc space for SigInfo + SignalUserContext at stack and align with 16 bytes.
        let current_sp = cx_ref[TrapFrameArgs::SP];
        
        // 计算 signal frame 大小：trampoline + siginfo_t + ucontext
        let trampoline_size = 16; // 4 * 4 bytes
        let frame_size = trampoline_size + size_of::<SigInfo>() + size_of::<SignalUserContext>();
        // 额外预留 128 字节，再按 16 字节对齐
        let sp = (current_sp - 128 - frame_size) & !0xf;
        
        // trampoline、siginfo 和 ucontext 的地址
        let tramp_sp = sp;
        let siginfo_sp = tramp_sp + trampoline_size;
        let uctx_sp = siginfo_sp + size_of::<SigInfo>();

        // 修复栈指针验证逻辑：使用更灵活的验证策略
        // 确保新的栈指针在合理的范围内（不能太远离当前栈指针）
        let max_stack_allocation = 64 * 1024; // 64KB的最大栈分配
        
        warn!("SIGNAL_DEBUG: Current SP: {:#x}, Tramp: {:#x}, Siginfo: {:#x}, UCTX: {:#x}, Difference: {:#x}", 
              current_sp, tramp_sp, siginfo_sp, uctx_sp, current_sp - sp);
        
        // 基于当前栈指针的相对验证，而不是硬编码的地址范围
        if sp >= current_sp || (current_sp - sp) > max_stack_allocation {
            warn!("Invalid signal stack pointer: {:#x}, current SP: {:#x}, max allocation: {:#x}", 
                  sp, current_sp, max_stack_allocation);
            return;
        }
        
        // 基础的地址合理性检查：避免明显无效的地址
        if sp < 0x1000 || sp >= 0x800000000000 {
            warn!("Signal stack pointer {:#x} is clearly invalid", sp);
            return;
        }

        // 验证栈指针是否在有效的内存区域内
        let sp_valid = {
            let pcb = self.task.pcb.lock();
            pcb.memset.iter().any(|area| {
                let in_area = area.contains(siginfo_sp) && area.contains(uctx_sp + size_of::<SignalUserContext>());
                let is_stack = matches!(area.mtype, 
                    crate::tasks::MemType::Stack | 
                    crate::tasks::MemType::Mmap
                );
                in_area && is_stack
            })
        };

        if !sp_valid {
            warn!("Signal stack pointer {:#x} is not in valid memory area for task {}", 
                siginfo_sp, self.task.get_task_id());
            return;
        }

        // 写入 siginfo_t
        {
            if let Some(_) = self.task.page_table.translate(VirtAddr::from(siginfo_sp)) {
                let siginfo_ref = UserRef::<SigInfo>::from(siginfo_sp).get_mut();
                *siginfo_ref = SigInfo::default();
                siginfo_ref.si_signo = signal.num() as i32;
                siginfo_ref.si_errno = 0;
                siginfo_ref.si_code = 0;
            } else {
                warn!("Cannot map siginfo page at {:#x}", siginfo_sp);
                return;
            }
        }

        // 直接访问SignalUserContext，但增强错误处理
        let cx: &mut SignalUserContext = {
            // 首先检查内存页是否可访问
            if let None = self.task.page_table.translate(VirtAddr::from(uctx_sp)) {
                warn!("Signal stack page at {:#x} is not mapped for task {}", 
                    uctx_sp, self.task.get_task_id());
                // 输出当前内存布局以便调试
                let pcb = self.task.pcb.lock();
                warn!("Current memory areas for task {}:", self.task.get_task_id());
                for (i, area) in pcb.memset.iter().enumerate() {
                    warn!("  Area {}: {:#x}-{:#x} (type: {:?})", 
                        i, area.start, area.start + area.len, area.mtype);
                }
                return;
            }
            
            // 添加内存屏障确保之前的内存操作完成
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            
            UserRef::<SignalUserContext>::from(uctx_sp).get_mut()
        };
        // change task context to do the signal.
        let mut tcb = self.task.tcb.write();
        
        // 保存原始PC，用于没有restorer时的返回地址
        let original_pc = tcb.cx[TrapFrameArgs::SEPC];
        
        // 保存当前上下文到SignalUserContext
        cx.store_ctx(&cx_ref);
        cx.set_pc(original_pc);  // 保存原始PC，而不是已经修改的PC
        cx.sig_mask = sigaction.mask;
        
        // 设置新的执行上下文
        tcb.cx[TrapFrameArgs::SP] = tramp_sp;
        tcb.cx[TrapFrameArgs::SEPC] = sigaction.handler;
        
        // 添加详细的restorer调试信息
        warn!("SIGNAL_DEBUG: restorer address for {:?}: {:#x}", signal, sigaction.restorer);
        
        // 在restorer地址验证部分，当检测到无效的restorer地址时，
        // 强制使用trampoline作为返回地址，而不是直接返回或终止进程
        
        // 验证restorer地址是否在有效的内存区域中（仅当restorer不为0时）
        let restorer_check_passed = if sigaction.restorer != 0 {
        let restorer_valid = {
        let pcb = self.task.pcb.lock();
        pcb.memset.iter().any(|area| {
        let in_area = area.contains(sigaction.restorer);
        let is_executable = matches!(area.mtype, 
        crate::tasks::MemType::Mmap |
        crate::tasks::MemType::Stack |
        crate::tasks::MemType::CodeSection
        );
        
        if in_area {
        warn!("SIGNAL_DEBUG: restorer {:#x} found in area: start={:#x}, len={:#x}, type={:?}, executable={}",
        sigaction.restorer, area.start, area.len, area.mtype, is_executable);
        }
        
        in_area && is_executable
        })
        };
        
        if !restorer_valid {
        warn!("Invalid restorer address {:#x} for signal {:?}", 
        sigaction.restorer, signal);
        
        // 对于所有信号，当restorer无效时，强制使用trampoline
        warn!("Signal {:?} has invalid restorer, will use trampoline instead", signal);
        false  // 标记为需要使用trampoline
        } else {
        true  // restorer有效，继续处理
        }
        } else {
        false  // 没有restorer，需要使用trampoline
        };
        
        // 智能设置返回地址
        if !restorer_check_passed || sigaction.restorer == 0 || sigaction.restorer < 0x1000 {
        // 对于没有restorer或restorer无效的情况，强制创建trampoline
        #[cfg(target_arch = "riscv64")]
        {
        // RISC-V64: 创建signal trampoline
        let trampoline_code: [u32; 4] = [
        0x08b00893, // li a7, 139 (rt_sigreturn syscall number)
        0x00000073, // ecall
        0x00000013, // nop (padding)
        0x00000013, // nop (padding)
        ];
        
        let tramp_ref = UserRef::<[u32; 4]>::from(tramp_sp);
        let tramp_slice = tramp_ref.get_mut();
        *tramp_slice = trampoline_code;
        
        // 设置返回地址指向trampoline
        tcb.cx[TrapFrameArgs::RA] = tramp_sp;
        warn!("SIGNAL_DEBUG: Setting RA to trampoline: {:#x}", tramp_sp);
        }
        } else {
        // 使用有效的restorer地址
        tcb.cx[TrapFrameArgs::RA] = sigaction.restorer;
        warn!("SIGNAL_DEBUG: Setting RA to restorer: {:#x}", sigaction.restorer);
        }
        tcb.cx[TrapFrameArgs::ARG0] = signal.num();
        tcb.cx[TrapFrameArgs::ARG1] = siginfo_sp;
        tcb.cx[TrapFrameArgs::ARG2] = uctx_sp;
        drop(tcb);

        // 改进的信号处理循环，添加更好的退出条件
        let mut loop_counter = 0;
        let is_sigchld = signal == SignalFlags::SIGCHLD;

        loop {
            // 增加循环计数器，防止无限循环
            loop_counter += 1;

            // 对于SIGCHLD信号，使用更短的超时时间
            let max_iterations = if is_sigchld { 100 } else { 1000 };

            if loop_counter > max_iterations {
                warn!("Signal handling loop exceeded {} iterations for signal {:?}, forcing exit",
                      max_iterations, signal);
                break;
            }

            if let Some(exit_code) = self.task.exit_code() {
                debug!(
                    "program exit with code: {}  task_id: {}",
                    exit_code,
                    self.task.get_task_id()
                );
                break;
            }

            // 通用的退出条件检查（适用于所有架构）
            {
                // 检查任务是否已经被标记为退出
                if let Some(thread_exit_code) = self.task.tcb.read().thread_exit_code {
                    warn!("Thread exit detected with code: {}, breaking signal loop", thread_exit_code);
                    break;
                }

                // 检查进程是否被信号终止
                let pcb = self.task.pcb.lock();
                if pcb.exit_signal.is_some() {
                    warn!("Process terminated by signal, breaking signal loop");
                    drop(pcb);
                    break;
                }
                drop(pcb);

                // 对于SIGCHLD信号，添加额外的退出条件检查
                if is_sigchld && loop_counter > 10 {
                    // 检查是否有子进程需要等待
                    let pcb = self.task.pcb.lock();
                    let has_children = !pcb.children.is_empty();
                    drop(pcb);

                    if !has_children {
                        warn!("SIGCHLD: No children to wait for, exiting signal loop early");
                        break;
                    }
                }
            }

            let cx_ref = self.task.force_cx_ref();

            debug!(
                "[task {}]task sepc: {:#x}",
                self.task.get_task_id(),
                cx_ref[TrapFrameArgs::SEPC]
            );

            // 添加适度的yield调用，避免CPU占用过高，但不要过于频繁
            if loop_counter % 10 == 0 {
                use executor::yield_now;
                yield_now().await;
            }

            if let UserTaskControlFlow::Break = self.handle_syscall(cx_ref).await {
                break;
            }
        }
        info!(
            "handle signal: {:?} task: {} ended",
            signal,
            self.task.get_task_id()
        );

        // 特别调试SIGCHLD信号处理结束
        if signal == SignalFlags::SIGCHLD {
            warn!("SIGCHLD_DEBUG: SIGCHLD signal handling completed for task {}", self.task.get_task_id());
        }
        // restore sigmask to the mask before doing the signal.
        self.task.tcb.write().sigmask = task_mask;
        *cx_ref = store_cx;
        
        // 在访问SignalUserContext前再次验证内存可访问性
        if let None = self.task.page_table.translate(VirtAddr::from(uctx_sp)) {
            warn!("Signal context page at {:#x} is no longer mapped for task {}, skipping context restore", 
                uctx_sp, self.task.get_task_id());
            // 不尝试从信号上下文恢复，直接使用存储的上下文
            info!("Signal handling completed for task {}, returning to PC: {:#x}",
                  self.task.get_task_id(), cx_ref[TrapFrameArgs::SEPC]);

            // 特别调试SIGCHLD信号处理返回
            if signal == SignalFlags::SIGCHLD {
                warn!("SIGCHLD_DEBUG: SIGCHLD signal handling returning early for task {}, PC: {:#x}",
                      self.task.get_task_id(), cx_ref[TrapFrameArgs::SEPC]);
            }
            return;
        }
        
        // 添加安全检查，防止无效的PC值
        let new_pc = cx.pc();
        if new_pc < 0x10000 || new_pc >= 0x800000000000 {
            warn!("Invalid signal return PC: {:#x}, using stored PC instead", new_pc);
            // 使用存储的上下文中的PC，不从信号上下文恢复
        } else {
            // copy pc from new_pc
            cx_ref[TrapFrameArgs::SEPC] = new_pc;
            cx.restore_ctx(cx_ref);
        }
        
        info!("Signal handling completed for task {}, returning to PC: {:#x}",
              self.task.get_task_id(), cx_ref[TrapFrameArgs::SEPC]);

        // 特别调试SIGCHLD信号处理返回
        if signal == SignalFlags::SIGCHLD {
            warn!("SIGCHLD_DEBUG: SIGCHLD signal handling returning normally for task {}, PC: {:#x}",
                  self.task.get_task_id(), cx_ref[TrapFrameArgs::SEPC]);
        }
    }
}