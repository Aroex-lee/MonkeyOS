mod fd;
mod mm;
mod shm;
mod signal;
mod socket;
mod sys;
mod task;
mod time;
mod timer;
pub mod types;

use fs::OpenFlags;
use crate::syscall::types::fd::AT_CWD;
use crate::syscall::socket::MsgHdr; // for recvmmsg shim
pub use socket::NET_SERVER;
use syscalls::{Errno, Sysno};

use log::warn;
// use types::fd::AT_CWD;

use crate::user::UserTaskContainer;

type SysResult = Result<usize, Errno>;

impl UserTaskContainer {
    pub async fn syscall(&self, call_id: usize, args: [usize; 6]) -> Result<usize, Errno> {
        let sysno = Sysno::new(call_id).ok_or(Errno::EINVAL)?;
        // seccomp STRICT 模式：仅允许 read/write/exit/exit_group/rt_sigreturn
        {
            let seccomp_mode = self.task.tcb.read().seccomp_mode;
            if seccomp_mode == 1 {
                match sysno {
                    Sysno::read | Sysno::write | Sysno::exit | Sysno::exit_group | Sysno::rt_sigreturn => {}
                    _ => return Err(Errno::EPERM),
                }
            }
        }
        match sysno {
            Sysno::getcwd => self.sys_getcwd(args[0].into(), args[1] as _).await,
            Sysno::chdir => self.sys_chdir(args[0].into()).await,
            Sysno::chroot => self.sys_chroot(args[0].into()).await,
            Sysno::openat => {
                self.sys_openat(args[0] as _, args[1].into(), args[2] as _, args[3] as _)
                    .await
            }
            Sysno::dup => self.sys_dup(args[0]).await,
            Sysno::dup3 => self.sys_dup3(args[0], args[1]).await,
            Sysno::close => self.sys_close(args[0] as _).await,
            Sysno::close_range => self.sys_close_range(args[0] as _, args[1] as _, args[2] as _).await,
            Sysno::mkdirat => {
                self.sys_mkdir_at(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::umask => self.sys_umask(args[0]).await,
            Sysno::fchmodat => {
                self.sys_fchmodat(args[0] as _, args[1].into(), args[2] as _, args[3] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "mips", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc", target_arch = "sparc64", target_arch = "s390x", target_arch = "arm"))]
            Sysno::chown => {
                self.sys_chown(args[0].into(), args[1] as _, args[2] as _)
                    .await
            }
            Sysno::fchown => {
                self.sys_fchown(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "mips", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc", target_arch = "sparc64", target_arch = "s390x", target_arch = "arm"))]
            Sysno::lchown => {
                self.sys_lchown(args[0].into(), args[1] as _, args[2] as _)
                    .await
            }
            Sysno::fchownat => {
                self.sys_fchownat(args[0] as _, args[1].into(), args[2] as _, args[3] as _, args[4] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::chown32 => {
                self.sys_chown(args[0].into(), args[1] as _, args[2] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::fchown32 => {
                self.sys_fchown(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::lchown32 => {
                self.sys_lchown(args[0].into(), args[1] as _, args[2] as _)
                    .await
            }
            Sysno::read => {
                self.sys_read(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::write => {
                self.sys_write(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::execve => {
                self.sys_execve(args[0].into(), args[1].into(), args[2].into())
                    .await
            }
            Sysno::exit => self.sys_exit(args[0] as _).await,
            Sysno::brk => self.sys_brk(args[0] as _),
            Sysno::getpid => self.sys_getpid().await,
            Sysno::pipe2 => self.sys_pipe2(args[0].into(), args[1] as _).await,
            Sysno::set_robust_list => self.sys_set_robust_list(args[0] as _, args[1] as _).await,
            Sysno::tgkill => {
                self.sys_tgkill(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::gettimeofday => self.sys_gettimeofday(args[0].into(), args[1] as _).await,
            Sysno::settimeofday => self.sys_settimeofday(args[0].into(), args[1] as _).await,
            Sysno::nanosleep => self.sys_nanosleep(args[0].into(), args[1].into()).await,
            Sysno::uname => self.sys_uname(args[0].into()).await,
            Sysno::sethostname => self.sys_sethostname(args[0].into(), args[1] as _).await,
            Sysno::setdomainname => self.sys_setdomainname(args[0].into(), args[1] as _).await,
            Sysno::unlinkat => {
                self.sys_unlinkat(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::symlinkat => {
                self.sys_symlinkat(args[0].into(), args[1] as _, args[2].into())
                    .await
            }
            Sysno::linkat => {
                self.sys_linkat(args[0] as _, args[1].into(), args[2] as _, args[3].into(), args[4] as _)
                    .await
            }
            Sysno::fstat => self.sys_fstat(args[0] as _, args[1].into()).await,
            Sysno::wait4 => {
                self.sys_wait4(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::waitid => {
                self.sys_waitid(args[0] as _, args[1] as _, args[2].into(), args[3] as _)
                    .await
            }
            Sysno::sched_yield => self.sys_sched_yield().await,
            Sysno::getppid => self.sys_getppid().await,
            Sysno::mount => {
                self.sys_mount(
                    args[0].into(),
                    args[1].into(),
                    args[2].into(),
                    args[3] as _,
                    args[4] as _,
                )
                .await
            }
            Sysno::umount2 => self.sys_umount2(args[0].into(), args[1] as _).await,
            Sysno::mmap => {
                self.sys_mmap(
                    args[0] as _,
                    args[1] as _,
                    args[2] as _,
                    args[3] as _,
                    args[4] as _,
                    args[5] as _,
                )
            }
            Sysno::munmap => self.sys_munmap(args[0] as _, args[1] as _),
            Sysno::times => self.sys_times(args[0].into()).await,
            Sysno::getdents64 => {
                self.sys_getdents64(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::set_tid_address => self.sys_set_tid_address(args[0] as _).await,
            Sysno::gettid => self.sys_gettid().await,
            Sysno::lseek => self.sys_lseek(args[0] as _, args[1] as _, args[2] as _),
            Sysno::clock_gettime => self.sys_clock_gettime(args[0] as _, args[1].into()).await,
            Sysno::clock_settime => self.sys_clock_settime(args[0] as _, args[1].into()).await,
            Sysno::rt_sigtimedwait => {
                // int rt_sigtimedwait(const sigset_t *set, siginfo_t *info, const struct timespec *timeout, size_t sigsetsize);
                self.sys_sigtimedwait(args[0].into(), args[1].into(), args[2].into(), args[3]).await
            }
            Sysno::rt_sigsuspend => self.sys_sigsuspend(args[0].into()).await,
            Sysno::rt_sigqueueinfo => {
                // int rt_sigqueueinfo(pid_t tgid, int sig, siginfo_t *uinfo)
                self.sys_rt_sigqueueinfo(args[0] as _, args[1] as _, args[2].into()).await
            }
            Sysno::rt_sigpending => {
                // int rt_sigpending(sigset_t *set, size_t sigsetsize)
                self.sys_sigpending(args[0].into(), args[1] as _).await
            }
            Sysno::prlimit64 => {
                self.sys_prlimit64(args[0] as _, args[1] as _, args[2].into(), args[3].into())
                    .await
            }
            Sysno::readv => {
                self.sys_readv(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::writev => {
                self.sys_writev(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::statfs => self.sys_statfs(args[0].into(), args[1].into()).await,
            Sysno::fstatfs => self.sys_fstatfs(args[0] as _, args[1].into()).await,
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc", target_arch = "s390x"))]
            Sysno::statfs64 => {
                self.sys_statfs(args[0].into(), args[1].into()).await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc", target_arch = "s390x"))]
            Sysno::fstatfs64 => {
                self.sys_fstatfs(args[0] as _, args[1].into()).await
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc", target_arch = "s390x", target_arch = "mips", target_arch = "mips64"))]
            Sysno::ustat => {
                // ustat 系统调用已过时，返回 ENOSYS
                Err(Errno::ENOSYS)
            }
            Sysno::pread64 => {
                self.sys_pread(args[0] as _, args[1].into(), args[2] as _, args[3] as _)
                    .await
            }
            Sysno::preadv => {
                self
                    .sys_preadv(
                        args[0] as _,                // fd
                        args[1].into(),              // iov
                        args[2] as _,                // iovcnt
                        args[3] as _,                // offset
                    )
                    .await
            }
            Sysno::preadv2 => {
                self
                    .sys_preadv2(
                        args[0] as _,                // fd
                        args[1].into(),              // iov
                        args[2] as _,                // iovcnt
                        args[3] as _,                // offset
                        args[4] as u32,              // flags
                    )
                    .await
            }
            Sysno::readahead => {
                self
                    .sys_readahead(
                        args[0] as _,                // fd
                        args[1] as _,                // offset
                        args[2] as _,                // count
                    )
                    .await
            }
            Sysno::pwrite64 => {
                self.sys_pwrite(args[0] as _, args[1].into(), args[2] as _, args[3] as _)
                    .await
            }
            Sysno::pwritev => {
                self
                    .sys_pwritev(
                        args[0] as _,               // fd
                        args[1].into(),             // iov
                        args[2] as _,               // iovcnt
                        args[3] as _,               // offset
                    )
                    .await
            }
            Sysno::pwritev2 => {
                self
                    .sys_pwritev2(
                        args[0] as _,               // fd
                        args[1].into(),             // iov
                        args[2] as _,               // iovcnt
                        args[3] as _,               // offset
                        args[4] as u32,             // flags
                    )
                    .await
            }
            Sysno::fadvise64 => {
                // long fadvise64(int fd, loff_t offset, loff_t len, int advice);
                self.sys_fadvise64(args[0] as _, args[1] as _, args[2] as _, args[3] as _)
                    .await
            }
            #[cfg(not(target_arch = "x86_64"))]
            Sysno::fstatat => {
                self.sys_fstatat(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::newfstatat => {
                self.sys_fstatat(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::fstatat64 => {
                self.sys_fstatat(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::stat64 => {
                self.sys_stat(args[1].into(), args[2].into()).await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::lstat64 => {
                self.sys_lstat(args[1].into(), args[2].into()).await
            }
            #[cfg(any(target_arch = "x86", target_arch = "arm", target_arch = "powerpc", target_arch = "sparc"))]
            Sysno::fstat64 => {
                self.sys_fstat(args[0] as _, args[1] as _).await
            }
            Sysno::statx => {
                self.sys_statx(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                    args[4].into(),
                )
                .await
            }
            Sysno::geteuid => self.sys_geteuid().await,
            Sysno::getegid => self.sys_getegid().await,
            Sysno::getgid => self.sys_getgid().await,
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "sparc", target_arch = "sparc64", target_arch = "mips", target_arch = "mips64"))]
            Sysno::getresuid => {
                let ruid_ref: crate::utils::useref::UserRef<u32> = args[0].into();
                let euid_ref: crate::utils::useref::UserRef<u32> = args[1].into();
                let suid_ref: crate::utils::useref::UserRef<u32> = args[2].into();
                if args[0] != 0 { *ruid_ref.get_mut() = self.task.pcb.lock().real_uid; }
                if args[1] != 0 { *euid_ref.get_mut() = self.task.pcb.lock().effective_uid; }
                if args[2] != 0 { *suid_ref.get_mut() = self.task.pcb.lock().saved_uid; }
                Ok(0)
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "sparc", target_arch = "sparc64", target_arch = "mips", target_arch = "mips64"))]
            Sysno::getresgid => {
                // getresgid(&rgid, &egid, &sgid)
                let rgid_ref: crate::utils::useref::UserRef<u32> = args[0].into();
                let egid_ref: crate::utils::useref::UserRef<u32> = args[1].into();
                let sgid_ref: crate::utils::useref::UserRef<u32> = args[2].into();
                if args[0] != 0 { *rgid_ref.get_mut() = self.task.pcb.lock().real_gid; }
                if args[1] != 0 { *egid_ref.get_mut() = self.task.pcb.lock().effective_gid; }
                if args[2] != 0 { *sgid_ref.get_mut() = self.task.pcb.lock().saved_gid; }
                Ok(0)
            }
            Sysno::getuid => self.sys_getuid().await,
            Sysno::personality => self.sys_personality(args[0]).await,
            Sysno::getpgid => self.sys_getpgid().await,
            Sysno::getsid => self.sys_getsid(args[0] as _).await,
            Sysno::prctl => self.sys_prctl(args[0] as _, args[1] as _, args[2] as _, args[3] as _, args[4] as _).await,
            Sysno::mknodat => self.sys_mknodat(args[0] as _, args[1].into(), args[2] as _, args[3] as _).await,
            Sysno::ioctl => {
                self.sys_ioctl(
                    args[0] as _,
                    args[1] as _,
                    args[2] as _,
                    args[3] as _,
                    args[4] as _,
                )
                .await
            }
            Sysno::fcntl => {
                self.sys_fcntl(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::utimensat => {
                self.sys_utimensat(args[0] as _, args[1].into(), args[2].into(), args[3] as _)
                    .await
            }
            Sysno::rt_sigprocmask => {
                self.sys_sigprocmask(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            Sysno::rt_sigaction => {
                self.sys_sigaction(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            // legacy signal(2) for some archs
            #[cfg(any(target_arch = "x86", target_arch = "mips", target_arch = "powerpc", target_arch = "s390x", target_arch = "sparc"))]
            Sysno::signal => {
                // long signal(int signum, void (*handler)(int))
                // 参数: signum, handler
                use crate::utils::useref::UserRef;
                // 组装简版 sigaction: flags=0, restorer保留
                let sig = args[0] as usize;
                let mut act = signal::SigAction::new();
                act.handler = args[1];
                let old = UserRef::<signal::SigAction>::from(0usize);
                self.sys_sigaction(sig, UserRef::from(&act as *const _ as usize), old).await
            }
            Sysno::mprotect => {
                self.sys_mprotect(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::futex => {
                self.sys_futex(
                    args[0].into(),
                    args[1] as _,
                    args[2] as _,
                    args[3] as _,
                    args[4] as _,
                    args[5] as _,
                )
                .await
            }
            Sysno::readlinkat => {
                self.sys_readlinkat(args[0] as _, args[1].into(), args[2].into(), args[3] as _)
                    .await
            }
            Sysno::sendfile => {
                self.sys_sendfile(args[0] as _, args[1] as _, args[2].into(), args[3] as _)
                    .await
            }
            Sysno::splice => {
                self.sys_splice(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3].into(),
                    args[4] as _,
                    args[5] as _,
                )
                .await
            }
            Sysno::vmsplice => {
                self.sys_vmsplice(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                )
                .await
            }
            Sysno::tkill => self.sys_tkill(args[0] as _, args[1] as _).await,
            Sysno::rt_sigreturn => self.sys_sigreturn().await,
            Sysno::ptrace => {
                self
                    .sys_ptrace(
                        args[0] as _, // request
                        args[1] as _, // pid
                        args[2] as _, // addr
                        args[3] as _, // data
                    )
                    .await
            }
            Sysno::get_robust_list => {
                self.sys_get_robust_list(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::ppoll => {
                self.sys_ppoll(args[0].into(), args[1] as _, args[2].into(), args[3] as _)
                    .await
            }
            Sysno::getrusage => self.sys_getrusage(args[0] as _, args[1].into()).await,
            Sysno::setpgid => self.sys_setpgid(args[0] as _, args[1] as _).await,
            Sysno::pselect6 => {
                self.sys_pselect(
                    args[0] as _,
                    args[1].into(),
                    args[2].into(),
                    args[3].into(),
                    args[4].into(),
                    args[5] as _,
                )
                .await
            }
            Sysno::kill => self.sys_kill(args[0] as _, args[1] as _).await,
            Sysno::fsync => self.sys_fsync(args[0] as _).await,
            Sysno::fdatasync => self.sys_fdatasync(args[0] as _).await,
            Sysno::flock => self.sys_flock(args[0] as _, args[1] as _).await,
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "mips", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc", target_arch = "sparc64", target_arch = "s390x"))]
            Sysno::access => {
                self.sys_access(args[0].into(), args[1] as _).await
            }
            Sysno::faccessat => {
                self.sys_faccess_at(args[0] as _, args[1].into(), args[2], args[3])
                    .await
            }
            Sysno::faccessat2 => Ok(0),
            Sysno::socket => {
                self.sys_socket(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::socketpair => {
                self.sys_socket_pair(args[0] as _, args[1] as _, args[2] as _, args[3].into())
                    .await
            }
            Sysno::bind => {
                self.sys_bind(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::listen => self.sys_listen(args[0] as _, args[1] as _).await,
            Sysno::accept => {
                self.sys_accept(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::accept4 => {
                self.sys_accept4(args[0] as _, args[1].into(), args[2] as _, args[3] as _)
                    .await
            }
            Sysno::connect => {
                self.sys_connect(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::recvfrom => {
                self.sys_recvfrom(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                    args[4].into(),
                    args[5].into(),
                )
                .await
            }
            // Some arch expose recv(2) as separate number; implement as recvfrom with addr=NULL
            #[cfg(any(target_arch = "arm", target_arch = "mips", target_arch = "powerpc", target_arch = "powerpc64"))]
            Sysno::recv => {
                let null_addr: UserRef<usize> = 0usize.into();
                let null_len: UserRef<usize> = 0usize.into();
                self.sys_recvfrom(args[0] as _, args[1].into(), args[2] as _, args[3] as _, null_addr.into(), null_len.into()).await
            }
            Sysno::sendmsg => {
                self.sys_sendmsg(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            #[cfg(any(target_arch = "arm", target_arch = "mips", target_arch = "powerpc", target_arch = "powerpc64"))]
            Sysno::send => {
                // Implement send(fd, buf, len, flags) as sendto with addr=NULL
                let null_addr: UserRef<usize> = 0usize.into();
                self.sys_sendto(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                    null_addr.into(),
                    0,
                )
                .await
            }
            Sysno::recvmsg => {
                self.sys_recvmsg(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "arm", target_arch = "mips", target_arch = "powerpc", target_arch = "powerpc64"))]
            Sysno::recvmmsg => {
                // recvmmsg: 这里只做单条 recvmsg 的最小实现，支持 LTP recvmmsg01 基线
                // int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags, struct timespec *timeout);
                let sockfd = args[0] as usize;
                let msgvec = args[1] as usize; // pointer
                let vlen = args[2] as usize;
                let flags = args[3] as usize;
                if vlen == 0 { return Ok(0); }
                // 结构体布局：mmsghdr{ msghdr msg_hdr; unsigned int msg_len; }
                // 这里仅读取第一个元素
                use core::mem::size_of;
                // msg_hdr 位于起始处；msg_len 紧随其后
                let mh_addr = msgvec; // offset 0
                let mh_ref = crate::utils::useref::UserRef::<MsgHdr>::from(mh_addr);
                let n = self.sys_recvmsg(sockfd, mh_ref, flags).await?;
                let len_ref = crate::utils::useref::UserRef::<u32>::from(msgvec + size_of::<MsgHdr>());
                *len_ref.get_mut() = n as u32;
                Ok(1)
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "arm", target_arch = "mips", target_arch = "powerpc", target_arch = "powerpc64"))]
            Sysno::sendmmsg => {
                // 最小实现：处理第一个元素，通过 sendmsg 发送
                let sockfd = args[0] as usize;
                let msgvec = args[1] as usize; // pointer
                let vlen = args[2] as usize;
                let flags = args[3] as usize;
                if vlen == 0 { return Ok(0); }
                let mh_addr = msgvec; // 结构起始就是 msghdr
                let mh_ref = crate::utils::useref::UserRef::<MsgHdr>::from(mh_addr);
                // 复用 sendmsg 实现
                let n = self.sys_sendmsg(sockfd, mh_ref, flags).await?;
                // mmsghdr 的 msg_len 紧随 msghdr 之后
                use core::mem::size_of;
                let len_ref = crate::utils::useref::UserRef::<u32>::from(msgvec + size_of::<MsgHdr>());
                *len_ref.get_mut() = n as u32;
                Ok(1)
            }
            Sysno::setns => self.sys_setns(args[0] as _, args[1] as u32).await,
            Sysno::setreuid => self.sys_setreuid(args[0] as isize, args[1] as isize).await,
            Sysno::sendto => {
                self.sys_sendto(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                    args[4].into(),
                    args[5].into(),
                )
                .await
            }
            Sysno::syslog => {
                self.sys_klogctl(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            // key management minimal support
            Sysno::add_key => {
                self.sys_add_key(args[0].into(), args[1].into(), args[2].into(), args[3] as _, args[4] as isize)
                    .await
            }
            Sysno::request_key => {
                self.sys_request_key(args[0].into(), args[1].into(), args[2].into(), args[3] as _)
                    .await
            }
            Sysno::keyctl => Ok(0),
            Sysno::sysinfo => self.sys_info(args[0].into()).await,
            Sysno::msync => self.sys_msync(args[0], args[1], args[2] as _).await,
            Sysno::process_vm_readv => {
                self.sys_process_vm_readv(
                    args[0] as _,                // pid
                    args[1].into(),              // lvec
                    args[2] as _,                // liovcnt
                    args[3].into(),              // rvec
                    args[4] as _,                // riovcnt
                    args[5] as _,                // flags
                )
                .await
            }
            Sysno::process_vm_writev => {
                self.sys_process_vm_writev(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3].into(),
                    args[4] as _,
                    args[5] as _,
                )
                .await
            }
            Sysno::exit_group => self.sys_exit_group(args[0]),
            Sysno::truncate => self.sys_truncate(args[0].into(), args[1] as _).await,
            Sysno::setuid => self.sys_setuid(args[0] as _).await,
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "sparc", target_arch = "sparc64", target_arch = "mips", target_arch = "mips64"))]
            Sysno::setresuid => self.sys_setresuid(args[0] as isize, args[1] as isize, args[2] as isize).await,
            Sysno::setgid => self.sys_setgid(args[0] as _).await,
            #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "sparc", target_arch = "sparc64", target_arch = "mips", target_arch = "mips64"))]
            Sysno::setresgid => self.sys_setresgid(args[0] as isize, args[1] as isize, args[2] as isize).await,
            Sysno::setregid => self.sys_setregid(args[0] as isize, args[1] as isize).await,
            Sysno::ftruncate => self.sys_ftruncate(args[0], args[1]).await,
            Sysno::shmget => {
                self.sys_shmget(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::shmat => {
                self.sys_shmat(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::shmctl => {
                self.sys_shmctl(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::msgget => {
                self.sys_msgget(args[0] as _, args[1] as _)
                    .await
            }
            Sysno::msgctl => {
                self.sys_msgctl(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::msgrcv => {
                self.sys_msgrcv(args[0] as _, args[1] as _, args[2] as _, args[3] as i64, args[4] as _)
                    .await
            }
            Sysno::msgsnd => {
                self.sys_msgsnd(args[0] as _, args[1] as _, args[2] as _, args[3] as _)
                    .await
            }
            Sysno::semget => {
                self.sys_semget(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::semctl => {
                self.sys_semctl(args[0] as _, args[1] as _, args[2] as _, args[3] as _)
                    .await
            }
            Sysno::semop => {
                self.sys_semop(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::setitimer => {
                self.sys_setitimer(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            Sysno::timer_create => {
                self.sys_timer_create(args[0] as _, args[1].into(), args[2].into())
                    .await
            }
            Sysno::timer_settime => {
                self.sys_timer_settime(args[0] as _, args[1] as _, args[2].into(), args[3].into())
                    .await
            }
            Sysno::timer_delete => {
                self.sys_timer_delete(args[0] as _).await
            }
            Sysno::timer_gettime => {
                self.sys_timer_gettime(args[0] as _, args[1].into()).await
            }
            Sysno::timer_getoverrun => {
                self.sys_timer_getoverrun(args[0] as _).await
            }
            Sysno::timerfd_create => {
                self.sys_timerfd_create(args[0] as _, args[1] as _).await
            }
            Sysno::timerfd_settime => {
                self.sys_timerfd_settime(args[0] as _, args[1] as _, args[2].into(), args[3].into())
                    .await
            }
            Sysno::timerfd_gettime => {
                self.sys_timerfd_gettime(args[0] as _, args[1].into()).await
            }
            Sysno::setsockopt => {
                self.sys_setsockopt(
                    args[0] as _,
                    args[1] as _,
                    args[2] as _,
                    args[3] as _,
                    args[4] as _,
                )
                .await
            }
            Sysno::getsockopt => {
                self.sys_getsockopt(
                    args[0] as _,
                    args[1] as _,
                    args[2] as _,
                    args[3].into(),
                    args[4].into(),
                )
                .await
            }
            Sysno::getsockname => {
                self.sys_getsockname(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::getpeername => {
                self.sys_getpeername(args[0] as _, args[1].into(), args[2] as _)
                    .await
            }
            Sysno::setsid => self.sys_setsid().await,
            Sysno::shutdown => self.sys_shutdown(args[0] as _, args[1] as _).await,
            Sysno::sched_getparam => self.sys_sched_getparam(args[0] as _, args[1] as _).await,
            Sysno::sched_setparam => self.sys_sched_setparam(args[0] as _, args[1] as _).await,
            Sysno::sched_setscheduler => {
                self.sys_sched_setscheduler(args[0] as _, args[1] as _, args[2] as _)
                    .await
            }
            Sysno::clock_getres => self.sys_clock_getres(args[0] as _, args[1].into()).await,
            Sysno::clock_nanosleep => {
                self.sys_clock_nanosleep(args[0] as _, args[1] as _, args[2].into(), args[3].into())
                    .await
            }
            Sysno::epoll_create1 => self.sys_epoll_create1(args[0] as _).await,
            Sysno::epoll_ctl => {
                self.sys_epoll_ctl(args[0] as _, args[1] as _, args[2] as _, args[3].into())
                    .await
            }
            Sysno::epoll_pwait => {
                self.sys_epoll_wait(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3] as _,
                    args[4] as _,
                )
                .await
            }
            Sysno::copy_file_range => {
                self.sys_copy_file_range(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3].into(),
                    args[4],
                    args[5] as _,
                )
                .await
            }
            Sysno::getrandom => {
                self.sys_getrandom(args[0].into(), args[1] as _, args[2] as _)
                    .await
            }
            Sysno::sched_rr_get_interval => {
                self.sys_sched_rr_get_interval(args[0] as _, args[1].into()).await
            }
            Sysno::sched_get_priority_max => {
                self.sys_sched_get_priority_max(args[0] as _).await
            }
            Sysno::sched_get_priority_min => {
                self.sys_sched_get_priority_min(args[0] as _).await
            }
            Sysno::getpriority => {
                self.sys_getpriority(args[0] as _, args[1] as isize).await
            }
            Sysno::setpriority => {
                self.sys_setpriority(args[0] as _, args[1] as isize, args[2] as isize).await
            }
            Sysno::sched_setaffinity => {
                log::debug!("sys_setaffinity() ");
                Ok(0)
            }
            Sysno::sched_getscheduler => self.sys_sched_getscheduler(args[0] as _).await,
            Sysno::sched_getaffinity => {
                self.sys_sched_getaffinity(args[0], args[1], args[2].into())
                    .await
            }
            Sysno::setgroups => Ok(0),
            Sysno::renameat2 => {
                self.sys_renameat2(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3].into(),
                    args[4],
                )
                .await
            }
            Sysno::renameat => {
                self.sys_renameat2(
                    args[0] as _,
                    args[1].into(),
                    args[2] as _,
                    args[3].into(),
                    OpenFlags::O_RDWR.bits(),
                )
                .await
            }
            #[cfg(not(any(target_arch = "x86_64")))]
            Sysno::clone => {
                self.sys_clone(
                    args[0] as _,
                    args[1] as _,
                    args[2].into(),
                    args[3] as _,
                    args[4].into(),
                )
                .await
            }
            #[cfg(any(target_arch = "x86_64"))]
            Sysno::clone => {
                self.sys_clone(
                    args[0] as _,
                    args[1] as _,
                    args[2].into(),
                    args[4] as _,
                    args[3].into(),
                )
                .await
            }
            Sysno::clone3 => {
                self.sys_clone3(args[0].into(), args[1] as _).await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::rename => {
                self.sys_renameat2(
                    AT_CWD,
                    args[0].into(),
                    AT_CWD,
                    args[1].into(),
                    OpenFlags::O_RDWR.bits(),
                )
                .await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::select => {
                self.sys_select(
                    args[0] as _,
                    args[1].into(),
                    args[2].into(),
                    args[3].into(),
                    args[4].into(),
                )
                .await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::mkdir => self.sys_mkdir(args[0].into(), args[1]).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::readlink => {
                self.sys_readlink(args[0].into(), args[1].into(), args[2])
                    .await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::symlink => {
                self.sys_symlinkat(args[0].into(), AT_CWD, args[1].into())
                    .await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::arch_prctl => self.sys_arch_prctl(args[0], args[1]).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::open => self.sys_open(args[0].into(), args[1], args[2]).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::fork => self.sys_fork().await,
            #[cfg(target_arch = "x86_64")]
            Sysno::pipe => self.sys_pipe2(args[0].into(), 0).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::unlink => self.sys_unlink(args[0].into()).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::rmdir => {
                // rmdir maps to unlinkat(AT_FDCWD, path, AT_REMOVEDIR)
                self.sys_unlinkat(AT_CWD as isize, args[0].into(), 0x200).await
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::poll => self.sys_poll(args[0].into(), args[1], args[2] as _).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::stat => self.sys_stat(args[0].into(), args[1].into()).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::lstat => self.sys_lstat(args[0].into(), args[1].into()).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::dup2 => self.sys_dup2(args[0], args[1]).await,
            #[cfg(target_arch = "x86_64")]
            Sysno::sync => self.sys_sync().await,

            Sysno::membarrier => {
                self.sys_membarrier(args[0] as _, args[1] as _, args[2] as _)
                                          .await
              }
            Sysno::bpf => {
                self.sys_bpf(args[0] as _, args[1].into(), args[2] as _).await
            }
            Sysno::capget => {
                self.sys_capget(args[0].into(), args[1].into()).await
            }
            Sysno::capset => {
                self.sys_capset(args[0].into(), args[1].into()).await
            }
            Sysno::delete_module => {
                self.sys_delete_module(args[0].into(), args[1]).await
            }
            Sysno::fallocate => {
                self.sys_fallocate(
                    args[0],
                    args[1] as i32,
                    args[2] as i64,
                    args[3] as i64,
                ).await
            }
            _ => {
                warn!("unsupported syscall: {}", call_id);
                Err(Errno::EPERM)
            }
        }
    }
}
