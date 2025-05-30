use core::mem::size_of;

use super::UserTaskContainer;
use crate::syscall::types::signal::SignalUserContext;
use crate::tasks::{current_user_task, UserTaskControlFlow};
use crate::user::{validate_memory_access, verify_stack_integrity};
use crate::utils::useref::UserRef;
use alloc::sync::Arc;
use executor::AsyncTask;
use log::{debug, info};
use polyhal_trap::trapframe::TrapFrameArgs;
use signal::SignalFlags;

impl UserTaskContainer {
    pub async fn handle_signal(&self, signal: SignalFlags) {
        info!(
            "handle signal: {:?} task_id: {} exit_code: {:?} thread_exit_code: {:?}",
            signal,
            self.task.get_task_id(),
            self.task.exit_code(),
            self.task.tcb.read().thread_exit_code
        );

        // 检查任务状态
        let task_state = format!(
            "pcb_refs: {}, tcb_locked: {}",
            Arc::strong_count(&self.task.pcb),
            self.task.pcb.is_locked()
        );
        info!("Task state before signal handling: {}", task_state);
        info!(
            "handle signal: {:?} task_id: {}",
            signal,
            self.task.get_task_id()
        );

        // if the signal is SIGKILL, then exit the task immediately.
        // the SIGKILL can't be catched and be ignored.
        // Check if task is already exiting
        if self.task.exit_code().is_some() || self.task.tcb.read().thread_exit_code.is_some() {
            info!(
                "Task {} already exiting, ignoring signal {:?}",
                self.task.get_task_id(),
                signal
            );
            return;
        }

        // if the signal is SIGKILL, then exit the task immediately.
        if signal == SignalFlags::SIGKILL {
            self.task.exit_with_signal(signal.num());
            return;
        }

        // get the signal action for the signal.
        let sigaction = self.task.pcb.lock().sigaction[signal.num()].clone();

        // if there doesn't have signal handler.
        // Then use default handler. Exit or do nothing.
        // SIG_ERR = -1, SIG_DEF(default) = 0, SIG_IGN = 1(ignore)
        if sigaction.handler == 0 {
            match signal {
                SignalFlags::SIGCANCEL | SignalFlags::SIGSEGV | SignalFlags::SIGILL => {
                    current_user_task().exit_with_signal(signal.num());
                }
                _ => {}
            }
            return;
        }
        // ignore signal if the handler of is SIG_IGN(1)
        if sigaction.handler == 1 {
            return;
        }

        info!(
            "handle signal: {:?} task: {}",
            signal,
            self.task.get_task_id()
        );

        // let cx_ref = unsafe { task.get_cx_ptr().as_mut().unwrap() };
        let cx_ref = self.task.force_cx_ref();
        verify_stack_integrity(&self.task, "signal_start");
        info!(
            "Original SP: {:#x}, SEPC: {:#x}",
            cx_ref[TrapFrameArgs::SP],
            cx_ref[TrapFrameArgs::SEPC]
        );
        // store task_mask and context.
        let task_mask = self.task.tcb.read().sigmask;
        let store_cx = cx_ref.clone();
        self.task.tcb.write().sigmask = sigaction.mask;

        // alloc space for SignalUserContext at stack and align with 16 bytes.
        let sp = (cx_ref[TrapFrameArgs::SP] - 128 - size_of::<SignalUserContext>()) / 16 * 16;
        #[cfg(target_arch = "loongarch64")]
        {
            // Check if this is a pthread cancellation scenario
            let is_pthread_cancel = signal == SignalFlags::SIGCANCEL
                || signal == SignalFlags::SIGUSR1
                || signal == SignalFlags::SIGUSR2;

            if is_pthread_cancel {
                // More permissive bounds for pthread cancellation
                if sp < 0x1000 || sp >= 0x8000_0000_0000 || sp >= cx_ref[TrapFrameArgs::SP] {
                    warn!("Invalid pthread signal stack pointer: {:#x}", sp);
                    return;
                }
            } else {
                // Strict bounds for regular signals to prevent corruption
                if sp < 0x2_0000_0000 || sp >= cx_ref[TrapFrameArgs::SP] {
                    warn!("Invalid signal stack pointer: {:#x}", sp);
                    return;
                }
            }
        }

        /*  if sp < 0x1000 || sp > 0x7fff_ffff_f000 {
            error!("Invalid stack pointer calculated: {:#x}", sp);
            return;
        }
        }*/
        info!("New SP: {:#x}, handler: {:#x}", sp, sigaction.handler);
        // 验证栈指针有效性
        if sp < 0x1000 || sp > 0x7fff_ffff_f000 {
            error!("Invalid stack pointer calculated: {:#x}", sp);
            return;
        }
        let sp = (cx_ref[TrapFrameArgs::SP] - 128 - size_of::<SignalUserContext>()) / 16 * 16;
        if !validate_memory_access(sp, size_of::<SignalUserContext>()) {
            error!("Invalid stack allocation in signal handling");
            return;
        }
        let cx: &mut SignalUserContext = UserRef::<SignalUserContext>::from(sp).get_mut();
        // change task context to do the signal.
        let mut tcb = self.task.tcb.write();
        cx.store_ctx(&cx_ref);
        cx.set_pc(tcb.cx[TrapFrameArgs::SEPC]);
        cx.sig_mask = sigaction.mask;
        tcb.cx[TrapFrameArgs::SP] = sp;
        tcb.cx[TrapFrameArgs::SEPC] = sigaction.handler;
        tcb.cx[TrapFrameArgs::RA] = if sigaction.restorer == 0 {
            // SIG_RETURN_ADDR
            // TODO: add sigreturn addr.
            0
        } else {
            sigaction.restorer
        };
        tcb.cx[TrapFrameArgs::ARG0] = signal.num();
        tcb.cx[TrapFrameArgs::ARG1] = 0;
        tcb.cx[TrapFrameArgs::ARG2] = cx as *mut SignalUserContext as usize;
        drop(tcb);

        loop {
            if let Some(exit_code) = self.task.exit_code() {
                debug!(
                    "program exit with code: {}  task_id: {}",
                    exit_code,
                    self.task.get_task_id()
                );
                break;
            }

            let cx_ref = self.task.force_cx_ref();

            info!(
                "[task {}]task sepc: {:#x}",
                self.task.get_task_id(),
                cx_ref[TrapFrameArgs::SEPC]
            );

            if let UserTaskControlFlow::Break = self.handle_syscall(cx_ref).await {
                break;
            }
        }
        info!(
            "handle signal: {:?} task: {} ended",
            signal,
            self.task.get_task_id()
        );
        // restore sigmask to the mask before doing the signal.
        self.task.tcb.write().sigmask = task_mask;
        *cx_ref = store_cx;
        // copy pc from new_pc
        // 替换 kernel/src/user/signal.rs 第114-115行
        let pc = cx.pc();
        if pc < 0x1000 || pc > 0x7fff_ffff_f000 {
            error!("Invalid PC in signal context: {:#x}", pc);
            self.task.exit_with_signal(SignalFlags::SIGSEGV.num());
            return;
        }

        info!("Restoring context: PC={:#x}", pc);
        cx_ref[TrapFrameArgs::SEPC] = pc;
        cx.restore_ctx(cx_ref);
        verify_stack_integrity(&self.task, "signal_end");
    }
    // 在信号处理前后验证栈状态
}
