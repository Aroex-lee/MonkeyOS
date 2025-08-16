use super::SysResult;
use super::types::fd::IoVec;
use crate::syscall::types::mm::{MSyncFlags, MapFlags, MmapProt, ProtFlags};
use crate::tasks::{MemArea, MemType};
use crate::user::UserTaskContainer;
use crate::utils::useref::UserRef;
use devices::PAGE_SIZE;
use log::{debug, warn};
use polyhal::VirtAddr;
use runtime::frame::alignup;
use syscalls::Errno;
use executor::tid2task;
use alloc::sync::Arc;
use crate::tasks::UserTask;

// The high 25bits in sv39 should be the same as bit 38.
const MAP_AREA_START: usize = 0x2_0000_0000;

impl UserTaskContainer {
    pub fn sys_brk(&self, addr: usize) -> SysResult {
        let heap = self.task.pcb.lock().heap;
        debug!("sys_brk @ new: {:#x} old: {:#x}", addr, heap);
        match addr {
            0 => Ok(heap),
            _ => Ok(self.task.sbrk(addr)),
        }
    }

    pub fn sys_mmap(
        &self,
        start: usize,
        mut len: usize,
        prot: usize,
        flags: usize,
        fd: usize,
        off: usize,
    ) -> SysResult {
        let flags = MapFlags::from_bits_truncate(flags as _);
        let prot = MmapProt::from_bits_truncate(prot as _);
        len = alignup(len, PAGE_SIZE);
        debug!(
            "[task {}] sys_mmap @ start: {:#x}, len: {:#x}, prot: {:?}, flags: {:?}, fd: {}, offset: {}",
            self.tid, start, len, prot, flags, fd as isize, off
        );
        // 对 MAP_ANONYMOUS 忽略 fd
        let is_anon = flags.contains(MapFlags::MAP_ANONYMOUS);
        let file = if is_anon { None } else { self.task.get_fd(fd) };

        let addr = self.task.get_last_free_addr();

        let addr = if start == 0 {
            if usize::from(addr) >= MAP_AREA_START {
                addr
            } else {
                VirtAddr::from(MAP_AREA_START)
            }
        } else {
            VirtAddr::new(start)
        };

        if len == 0 {
            return Ok(addr.into());
        }

        if flags.contains(MapFlags::MAP_FIXED) {
            let overlaped = self
                .task
                .pcb
                .lock()
                .memset
                .overlapping(addr.raw(), addr.raw() + len);
            if overlaped {
                self.task.pcb.lock().memset.sub_area(
                    addr.raw(),
                    addr.raw() + len,
                    &self.task.page_table,
                );
            }
        } else if self
            .task
            .pcb
            .lock()
            .memset
            .overlapping(addr.raw(), addr.raw() + len)
        {
            return Err(Errno::EINVAL);
        }

        if flags.contains(MapFlags::MAP_SHARED) {
            match &file {
                Some(file) => self
                    .task
                    .map_frames(
                        addr,
                        MemType::ShareFile,
                        (len + PAGE_SIZE - 1) / PAGE_SIZE,
                        Some(file.get_bare_file()),
                        off,
                        usize::from(addr),
                        len,
                        prot.into(),
                    )
                    .ok_or(Errno::EFAULT)?,
                None => {
                    let paddr = self
                        .task
                        .frame_alloc(addr, MemType::Shared, len.div_ceil(PAGE_SIZE))
                        .ok_or(Errno::EFAULT)?;

                    for i in 0..(len + PAGE_SIZE - 1) / PAGE_SIZE {
                        self.task.map(
                            paddr + i * PAGE_SIZE,
                            addr + i * PAGE_SIZE,
                            prot.into(),
                        );
                    }
                    paddr
                }
            };
        } else {
            self.task
                .frame_alloc(addr, MemType::Mmap, len.div_ceil(PAGE_SIZE))
                .ok_or(Errno::EFAULT)?;
        };

        // 仅在非匿名映射时预读底层文件内容；匿名映射应为零页
        if !is_anon {
            if let Some(file) = file {
                // 当 PROT_NONE 时跳过写入用户页以避免权限冲突
                if !prot.is_empty() {
                    let buffer = UserRef::<u8>::from(addr).slice_mut_with_len(len);
                    file.readat(off, buffer)?;
                }
            }
        }
        Ok(addr.into())
    }

    pub fn sys_munmap(&self, start: usize, len: usize) -> SysResult {
        debug!("sys_munmap @ start: {:#x}, len: {:#x}", start, len);
        self.task.inner_map(|pcb| {
            pcb.memset
                .sub_area(start, start + len, &self.task.page_table);
        });
        Ok(0)
    }

    pub async fn sys_mprotect(&self, start: usize, len: usize, prot: u32) -> SysResult {
        let prot = ProtFlags::from_bits_truncate(prot);
        debug!(
            "sys_mprotect @ start: {:#x}, len: {:#x}, prot: {:?}",
            start, len, prot
        );
        // Err(LinuxError::EPERM)
        Ok(0)
    }

    pub async fn sys_msync(&self, addr: usize, len: usize, flags: u32) -> SysResult {
        let flags = MSyncFlags::from_bits_truncate(flags);
        debug!(
            "sys_msync @ addr: {:#x} len: {:#x} flags: {:?}",
            addr, len, flags
        );
        // use it temporarily
        Ok(0)
    }

    // ---------------------------------------------------------------------
    // process_vm_{readv,writev}
    // ---------------------------------------------------------------------
    pub async fn sys_process_vm_readv(
        &self,
        pid: isize,
        lvec: UserRef<IoVec>,
        liovcnt: usize,
        rvec: UserRef<IoVec>,
        riovcnt: usize,
        flags: usize,
    ) -> SysResult {
        self.process_vm_rw(pid, lvec, liovcnt, rvec, riovcnt, flags, true).await
    }

    pub async fn sys_process_vm_writev(
        &self,
        pid: isize,
        lvec: UserRef<IoVec>,
        liovcnt: usize,
        rvec: UserRef<IoVec>,
        riovcnt: usize,
        flags: usize,
    ) -> SysResult {
        self.process_vm_rw(pid, lvec, liovcnt, rvec, riovcnt, flags, false).await
    }

    async fn process_vm_rw(
        &self,
        pid: isize,
        lvec: UserRef<IoVec>,
        liovcnt: usize,
        rvec: UserRef<IoVec>,
        riovcnt: usize,
        flags: usize,
        is_read: bool, // true: read remote->local; false: write local->remote
    ) -> SysResult {
        debug!(
            "process_vm_{} @ pid: {} lvec:{:#x} liovcnt:{} rvec:{:#x} riovcnt:{} flags:{}",
            if is_read { "readv" } else { "writev" },
            pid, lvec.addr(), liovcnt, rvec.addr(), riovcnt, flags
        );

        // flags 必须为 0
        if flags != 0 { return Err(Errno::EINVAL); }

        // 计数检查
        const IOV_MAX: usize = 1024;
        if liovcnt == 0 || riovcnt == 0 { return Err(Errno::EINVAL); }
        if liovcnt > IOV_MAX || riovcnt > IOV_MAX { return Err(Errno::EINVAL); }

        // 目标进程查找
        let remote = match tid2task(pid as usize) {
            Some(t) => t.downcast_arc::<UserTask>().map_err(|_| Errno::ESRCH)?,
            None => return Err(Errno::ESRCH),
        };

        // iovec 数组指针有效性
        let iovec_size = core::mem::size_of::<IoVec>();
        let lvec_total = liovcnt.checked_mul(iovec_size).ok_or(Errno::EINVAL)?;
        let rvec_total = riovcnt.checked_mul(iovec_size).ok_or(Errno::EINVAL)?;

        if !self.is_user_range_mapped(self.task.clone(), lvec.addr(), lvec_total) { return Err(Errno::EFAULT); }
        if !self.is_user_range_mapped(self.task.clone(), rvec.addr(), rvec_total) { return Err(Errno::EFAULT); }

        // 读取本地的 iovec 数组
        let local_iovs = lvec.slice_mut_with_len(liovcnt);
        let remote_iovs = rvec.slice_mut_with_len(riovcnt);

        // 基本参数校验：长度求和不溢出，且不超过 isize::MAX
        let mut local_total: usize = 0;
        for v in local_iovs.iter() {
            if v.len == 0 { continue; }
            // 负数传入会变为 usize::MAX → 直接判定 EINVAL
            if v.len > isize::MAX as usize { return Err(Errno::EINVAL); }
            local_total = local_total.checked_add(v.len).ok_or(Errno::EINVAL)?;
            if v.base == 0 || v.base == usize::MAX { return Err(Errno::EFAULT); }
        }
        let mut remote_total: usize = 0;
        for v in remote_iovs.iter() {
            if v.len == 0 { continue; }
            if v.len > isize::MAX as usize { return Err(Errno::EINVAL); }
            remote_total = remote_total.checked_add(v.len).ok_or(Errno::EINVAL)?;
            if v.base == 0 || v.base == usize::MAX { return Err(Errno::EFAULT); }
        }
        if local_total == 0 || remote_total == 0 { return Err(Errno::EINVAL); }

        // 预校验所有涉及的地址区间是否映射
        // read:  远程可读, 本地可写
        // write: 本地可读, 远程可写
        for v in local_iovs.iter() {
            if v.len == 0 { continue; }
            if is_read {
                if !self.is_user_range_mapped(self.task.clone(), v.base, v.len) { return Err(Errno::EFAULT); }
            } else {
                if !self.is_user_range_mapped(self.task.clone(), v.base, v.len) { return Err(Errno::EFAULT); }
            }
        }
        for v in remote_iovs.iter() {
            if v.len == 0 { continue; }
            if !self.is_user_range_mapped(remote.clone(), v.base, v.len) { return Err(Errno::EFAULT); }
        }

        // 执行拷贝：按顺序在两个 iovec 列表之间搬运
        let mut l_idx = 0usize;
        let mut r_idx = 0usize;
        let mut l_off = 0usize;
        let mut r_off = 0usize;
        let mut done = 0usize;

        while l_idx < liovcnt && r_idx < riovcnt {
            let l_curr = &local_iovs[l_idx];
            let r_curr = &remote_iovs[r_idx];
            let l_addr = l_curr.base + l_off;
            let r_addr = r_curr.base + r_off;
            let l_left = l_curr.len - l_off;
            let r_left = r_curr.len - r_off;
            let want = core::cmp::min(l_left, r_left);
            if want == 0 { break; }

            let copied = if is_read {
                // remote -> local
                self.copy_between_tasks(self.task.clone(), l_addr, remote.clone(), r_addr, want)?
            } else {
                // local -> remote
                self.copy_between_tasks(remote.clone(), r_addr, self.task.clone(), l_addr, want)?
            };

            done = done.saturating_add(copied);
            l_off += copied;
            r_off += copied;
            if l_off >= l_curr.len { l_idx += 1; l_off = 0; }
            if r_off >= r_curr.len { r_idx += 1; r_off = 0; }
        }

        Ok(done)
    }

    fn is_user_range_mapped(&self, task: Arc<UserTask>, addr: usize, len: usize) -> bool {
        if len == 0 { return true; }
        let start = addr;
        let end = match addr.checked_add(len) { Some(v) => v, None => return false };
        let mut cur = start & !(PAGE_SIZE - 1);
        while cur < end {
            if task.page_table.translate(VirtAddr::from(cur)).is_none() { return false; }
            cur = cur.saturating_add(PAGE_SIZE);
        }
        true
    }

    fn copy_between_tasks(
        &self,
        dst_task: Arc<UserTask>, dst_addr: usize,
        src_task: Arc<UserTask>, src_addr: usize,
        mut len: usize,
    ) -> Result<usize, Errno> {
        let mut total = 0usize;
        let mut s = src_addr;
        let mut d = dst_addr;
        while len > 0 {
            let s_page_off = s & (PAGE_SIZE - 1);
            let d_page_off = d & (PAGE_SIZE - 1);
            let s_pp = src_task.page_table.translate(VirtAddr::from(s & !(PAGE_SIZE - 1)))
                .ok_or(Errno::EFAULT)?.0;
            let d_pp = dst_task.page_table.translate(VirtAddr::from(d & !(PAGE_SIZE - 1)))
                .ok_or(Errno::EFAULT)?.0;
            let s_chunk = PAGE_SIZE - s_page_off;
            let d_chunk = PAGE_SIZE - d_page_off;
            let chunk = core::cmp::min(len, core::cmp::min(s_chunk, d_chunk));
            unsafe {
                let src_ptr = s_pp.get_ptr::<u8>().add(s_page_off);
                let dst_ptr = d_pp.get_mut_ptr::<u8>().add(d_page_off);
                dst_ptr.copy_from_nonoverlapping(src_ptr, chunk);
            }
            s += chunk; d += chunk; len -= chunk; total += chunk;
        }
        Ok(total)
    }

    pub async fn sys_set_robust_list(&self, head: usize, len: usize) -> SysResult {
        // 根据 Linux 标准，robust_list_head 结构体的大小应该是 24 字节（在 64 位系统上）
        const ROBUST_LIST_HEAD_SIZE: usize = 24;
        
        // 验证长度参数
        if len != ROBUST_LIST_HEAD_SIZE {
            warn!("SYS_SET_ROBUST_LIST: Invalid size. Expected: {}, Got: {}", ROBUST_LIST_HEAD_SIZE, len);
            return Err(Errno::EINVAL);
        }

        // 如果 head 不为 0，验证地址有效性
        if head != 0 {
            // 检查地址是否在用户空间范围内
            if head >= 0x8000_0000_0000_0000 {
                warn!("SYS_SET_ROBUST_LIST: Invalid head address: {:#x}", head);
                return Err(Errno::EFAULT);
            }

            // 验证地址是否可访问（通过页表转换）
            let head_addr = VirtAddr::from(head);
            if self.task.page_table.translate(head_addr).is_none() {
                warn!("SYS_SET_ROBUST_LIST: Address {:#x} is not mapped", head);
                return Err(Errno::EFAULT);
            }
        }

        // 设置当前线程的 robust list
        {
            let mut tcb = self.task.tcb.write();
            tcb.robust_list_head = head;
            tcb.robust_list_len = len;
        }

        debug!("SYS_SET_ROBUST_LIST: Set robust list head={:#x}, len={}", head, len);
        Ok(0)
    }

    pub async fn sys_get_robust_list(  
        &self,  
        pid: i32,  
        head_ptr: usize,  
        len_ptr: usize,  
    ) -> SysResult {  
        warn!("SYS_GET_ROBUST_LIST pid: {}, head_ptr: {:#x}, len_ptr: {:#x}", pid, head_ptr, len_ptr);  
        
        // 验证地址是否在合理范围内  
        if head_ptr != 0 {  
            // 检查地址是否在用户空间范围内  
            if head_ptr >= 0x8000_0000_0000_0000 {  
                warn!("Invalid head_ptr address: {:#x}", head_ptr);  
                return Err(Errno::EFAULT);  
            }  
            
            let head_addr = VirtAddr::from(head_ptr);  
            if let Some((paddr, _)) = self.task.page_table.translate(head_addr) {  
                unsafe {  
                    paddr.get_mut_ptr::<usize>().write(0);  
                }  
            } else {  
                warn!("Failed to translate head_ptr address: {:#x}", head_ptr);  
                return Err(Errno::EFAULT);  
            }  
        }  
        
        // 验证长度指针地址  
        if len_ptr != 0 {  
            if len_ptr >= 0x8000_0000_0000_0000 {  
                warn!("Invalid len_ptr address: {:#x}", len_ptr);  
                return Err(Errno::EFAULT);  
            }  
            
            let len_addr = VirtAddr::from(len_ptr);  
            if let Some((paddr, _)) = self.task.page_table.translate(len_addr) {  
                unsafe {  
                    paddr.get_mut_ptr::<usize>().write(0);  
                }  
            } else {  
                warn!("Failed to translate len_ptr address: {:#x}", len_ptr);  
                return Err(Errno::EFAULT);  
            }  
        }  
        
        Ok(0)  
    }
}
