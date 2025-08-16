use crate::{dentry::get_mounted, pathbuf::PathBuf, WaitBlockingRead, WaitBlockingWrite};
use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use sync::Mutex;
use syscalls::Errno;
use vfscore::{
    DirEntry, Dirent64, FileType, INodeInterface, OpenFlags, PollEvent, SeekFrom, Stat, StatFS,
    TimeSpec, VfsResult,
};
use sync::{Lazy, RwLock};
use crate::alloc::string::ToString;

pub struct File {
    pub inner: Arc<dyn INodeInterface>,
    path_buf: PathBuf,
    pub offset: Mutex<usize>,
    pub flags: Mutex<OpenFlags>,
}

// 简易权限注册表：记录按路径创建的权限位（仅 0o777 部分）
static PATH_MODE_REGISTRY: Lazy<RwLock<BTreeMap<String, u32>>> = Lazy::new(|| RwLock::new(BTreeMap::new()));
// 记录路径的拥有者(uid, gid)与权限位（0o777）。用于简单权限与属主覆盖
static PATH_ATTR_REGISTRY: Lazy<RwLock<BTreeMap<String, (u32, u32, u32)>>> = Lazy::new(|| RwLock::new(BTreeMap::new()));

/// 记录某个绝对路径的权限（仅 0o777）
pub fn record_mode_for_path(path: &str, perm_0o777: u32) {
    let mut map = PATH_MODE_REGISTRY.write();
    map.insert(path.to_string(), perm_0o777 & 0o777);
}

fn lookup_mode_for_path(path: &str) -> Option<u32> {
    PATH_MODE_REGISTRY.read().get(path).copied()
}

/// 记录路径的拥有者(uid, gid)与权限（0o777）
pub fn record_attrs_for_path(path: &str, uid: u32, gid: u32, perm_0o777: u32) {
    let mut map = PATH_ATTR_REGISTRY.write();
    map.insert(path.to_string(), (uid, gid, perm_0o777 & 0o777));
}

fn lookup_attrs_for_path(path: &str) -> Option<(u32, u32, u32)> {
    PATH_ATTR_REGISTRY.read().get(path).copied()
}

impl<'a> File {
    pub fn open(path_buf: PathBuf, flags: OpenFlags) -> VfsResult<File> {
        let (de, path) = get_mounted(&path_buf);
        let mut file = de.node().clone();

        if path.levels() > 0 {
            for name in path.dir().iter() {
                file = file.lookup(name)?;
            }

            if flags.contains(OpenFlags::O_CREAT) {
                file.create(
                    &path.filename(),
                    if flags.contains(OpenFlags::O_DIRECTORY) {
                        FileType::Directory
                    } else {
                        FileType::File
                    },
                )?;
            }
            file = file.lookup(&path.filename())?;
        }

        Ok(Self {
            inner: file,
            path_buf,
            offset: Mutex::new(0),
            flags: Mutex::new(flags),
        })
    }

    pub fn new_dev(inner: Arc<dyn INodeInterface>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            offset: Mutex::new(0),
            path_buf: PathBuf::new(),
            flags: Mutex::new(OpenFlags::O_RDWR),
        })
    }

    pub fn remove_self(&self) -> VfsResult<()> {
        let dir = Self::open(self.path_buf.dir(), OpenFlags::O_DIRECTORY)?;
        dir.remove(&self.path_buf.filename())
    }

    pub fn get_bare_file(&self) -> Arc<dyn INodeInterface> {
        self.inner.clone()
    }

    #[inline(always)]
    fn check_writeable(&self) -> Result<(), Errno> {
        let flags = self.flags.lock().clone();
        if flags.contains(OpenFlags::O_RDWR) | flags.contains(OpenFlags::O_WRONLY) {
            Ok(())
        } else {
            // Linux 语义：对只读打开的 fd 执行写操作应返回 EBADF
            Err(Errno::EBADF)
        }
    }

    #[inline]
    pub fn path(&self) -> String {
        self.path_buf.path()
    }

    pub fn path_buf(&self) -> PathBuf {
        self.path_buf.clone()
    }

    pub fn file_size(&self) -> VfsResult<usize> {
        let mut stat = Stat::default();
        self.inner.stat(&mut stat)?;
        Ok(stat.size as _)
    }

    pub fn file_type(&self) -> VfsResult<FileType> {
        let mut stat = Stat::default();
        self.inner.stat(&mut stat)?;
        Ok(stat.mode.into())
    }

    pub fn getdents(&self, buffer: &mut [u8]) -> Result<usize, Errno> {
        // 最小头部检查；放不下任何记录时直接返回 0，避免用户态对 EINVAL 处理不一致
        if buffer.len() < 24 {
            return Ok(0);
        }

        let buf_ptr = buffer.as_mut_ptr() as usize;
        let buf_len = buffer.len();
        let mut write_ptr: usize = buf_ptr;
        let mut produced_bytes: usize = 0;

        let dir_entries = self.read_dir()?;

        // 目录已空或已读完（考虑虚拟项 '.' '..'）
        let mut start_index = *self.offset.lock();
        let total_virtual = 2 + dir_entries.len();
        if start_index >= total_virtual {
            return Ok(0);
        }

        // 最多填充直到缓冲耗尽；顺序为 '.'、'..' 再真实项
        let mut i_global = start_index;
        while i_global < total_virtual {
            let (name_str, ftype) = if i_global == 0 {
                (".", FileType::Directory)
            } else if i_global == 1 {
                ("..", FileType::Directory)
            } else {
                let real_index = i_global - 2;
                let x = &dir_entries[real_index];
                (x.filename.as_str(), x.file_type)
            };

            let file_bytes = name_str.as_bytes();
            let header_len = core::mem::size_of::<u64>()
                + core::mem::size_of::<i64>()
                + core::mem::size_of::<u16>()
                + core::mem::size_of::<u8>();
            let needed = header_len + file_bytes.len() + 1; // name + NUL
            let reclen = (needed + 7) & !7; // 8-byte aligned

            // 缓冲不够放下一个完整条目，则若尚未写入任何内容，返回 EINVAL；否则停止并返回已写字节
            let remaining = buf_len - (write_ptr - buf_ptr);
            if remaining < reclen {
                // 如果一条也放不下，返回 0，避免某些用户态崩溃
                if produced_bytes == 0 { return Ok(0); }
                break;
            }

            unsafe {
                // d_ino：尽可能查询真实 inode
                let mut ino: u64 = 1;
                if let Ok(node) = self.lookup(name_str) {
                    let mut st = Stat::default();
                    if node.stat(&mut st).is_ok() { ino = st.ino as u64; }
                }
                core::ptr::write_unaligned((write_ptr as *mut u64).add(0), ino);
                // d_off: 使用“下一个全局索引”作为逻辑偏移
                core::ptr::write_unaligned((write_ptr as *mut i64).add(1), (i_global as i64) + 1);
                // d_reclen
                core::ptr::write_unaligned((write_ptr as *mut u16).add(8), reclen as u16);
                // d_type
                let dtype: u8 = match ftype {
                    FileType::Directory => 4,
                    FileType::File => 8,
                    FileType::Link => 10,
                    FileType::Socket => 12,
                    FileType::Device => 6,
                };
                core::ptr::write_unaligned((write_ptr as *mut u8).add(18), dtype);

                // d_name + NUL，从 header_len 开始
                let name_ptr = (write_ptr as *mut u8).add(header_len);
                let name_buf = core::slice::from_raw_parts_mut(name_ptr, file_bytes.len() + 1);
                name_buf[..file_bytes.len()].copy_from_slice(file_bytes);
                name_buf[file_bytes.len()] = 0;

                // 将对齐填充部分也清零，提升兼容性
                let pad_start = header_len + file_bytes.len() + 1;
                let pad_len = reclen - pad_start;
                if pad_len > 0 {
                    let pad_ptr = (write_ptr as *mut u8).add(pad_start);
                    let pad_buf = core::slice::from_raw_parts_mut(pad_ptr, pad_len);
                    for b in pad_buf.iter_mut() { *b = 0; }
                }
            }

            write_ptr += reclen;
            produced_bytes += reclen;
            i_global += 1; // 下次从下一个索引继续
        }

        // 仅当有消费条目时推进偏移
        if produced_bytes > 0 {
            *self.offset.lock() = i_global;
        }

        log::info!("getdents completed with {} bytes processed", produced_bytes);
        Ok(produced_bytes)
    }
}

impl File {
    pub fn mkdir(&self, name: &str) -> Result<(), Errno> {
        self.inner.mkdir(name)
    }

    pub fn rmdir(&self, name: &str) -> Result<(), Errno> {
        self.inner.rmdir(name)
    }

    pub fn remove(&self, name: &str) -> Result<(), Errno> {
        self.inner.remove(name)
    }

    pub fn moveto(&self, _path: &str) -> Result<Self, Errno> {
        todo!("Move the file? to other location")
    }

    pub fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        self.inner.read_dir()
    }

    pub fn lookup(&self, name: &str) -> Result<Arc<dyn INodeInterface>, Errno> {
        self.inner.lookup(name)
    }

    pub fn ioctl(&self, command: usize, arg: usize) -> Result<usize, Errno> {
        self.inner.ioctl(command, arg)
    }

    pub fn truncate(&self, size: usize) -> Result<(), Errno> {
        self.inner.truncate(size)
    }

    pub fn flush(&self) -> Result<(), Errno> {
        self.inner.flush()
    }

    pub fn resolve_link(&self) -> Result<String, Errno> {
        self.inner.resolve_link()
    }

    pub fn link(&self, name: &str, src: Arc<dyn INodeInterface>) -> Result<(), Errno> {
        self.inner.link(name, src)
    }

    pub fn unlink(&self, name: &str) -> Result<(), Errno> {
        self.inner.unlink(name)
    }

    pub fn stat(&self, stat: &mut Stat) -> Result<(), Errno> {
        self.inner.stat(stat)?;
        stat.dev = 0;
        // 若注册表中存在该路径的权限记录，则覆盖 stat.mode 的权限位
        if let Some(perm) = lookup_mode_for_path(&self.path()) {
            use vfscore::StatMode;
            // 保留类型与SUID/SGID位
            let type_bits = stat.mode.intersection(StatMode::TYPE_MASK | StatMode::SET_UID | StatMode::SET_GID);
            let mut perm_bits = StatMode::NULL;
            // owner
            if (perm & 0o400) != 0 { perm_bits |= StatMode::OWNER_READ; }
            if (perm & 0o200) != 0 { perm_bits |= StatMode::OWNER_WRITE; }
            if (perm & 0o100) != 0 { perm_bits |= StatMode::OWNER_EXEC; }
            // group
            if (perm & 0o040) != 0 { perm_bits |= StatMode::GROUP_READ; }
            if (perm & 0o020) != 0 { perm_bits |= StatMode::GROUP_WRITE; }
            if (perm & 0o010) != 0 { perm_bits |= StatMode::GROUP_EXEC; }
            // other
            if (perm & 0o004) != 0 { perm_bits |= StatMode::OTHER_READ; }
            if (perm & 0o002) != 0 { perm_bits |= StatMode::OTHER_WRITE; }
            if (perm & 0o001) != 0 { perm_bits |= StatMode::OTHER_EXEC; }
            stat.mode = type_bits | perm_bits;
        }
        // 覆盖 uid/gid（若有记录）
        if let Some((uid, gid, _)) = lookup_attrs_for_path(&self.path()) {
            stat.uid = uid;
            stat.gid = gid;
        }
        Ok(())
    }

    #[inline]
    pub fn symlink(&self, name: &str, target: &str) -> Result<(), Errno> {
        self.inner.symlink(name, target)
    }

    pub fn mount(&self, path: &str) -> Result<(), Errno> {
        self.inner.mount(path)
    }

    pub fn umount(&self) -> Result<(), Errno> {
        self.inner.umount()
    }

    pub fn statfs(&self, statfs: &mut StatFS) -> Result<(), Errno> {
        self.inner.statfs(statfs)
    }

    pub fn utimes(&self, times: &mut [TimeSpec]) -> Result<(), Errno> {
        self.inner.utimes(times)
    }

    pub fn poll(&self, events: PollEvent) -> Result<PollEvent, Errno> {
        let requested = events.clone();
        match self.inner.poll(events) {
            Ok(ev) => Ok(ev),
            Err(Errno::EPERM) => {
                // Fallback: for regular files (and simple nodes without poll), consider them always ready
                // Return only the requested readiness bits
                let mut ready = PollEvent::NONE;
                if requested.contains(PollEvent::POLLIN) { ready |= PollEvent::POLLIN; }
                if requested.contains(PollEvent::POLLOUT) { ready |= PollEvent::POLLOUT; }
                Ok(ready)
            }
            Err(e) => Err(e),
        }
    }
}

impl File {
    pub fn readat(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, Errno> {
        self.inner.readat(offset, buffer)
    }

    pub fn writeat(&self, offset: usize, buffer: &[u8]) -> Result<usize, Errno> {
        self.check_writeable()?;
        if buffer.len() == 0 {
            return Ok(0);
        }
        self.inner.writeat(offset, buffer)
    }

    pub fn read(&self, buffer: &mut [u8]) -> Result<usize, Errno> {
        let offset = *self.offset.lock();
        // 读取前先刷新，避免读取到旧缓存
        let _ = self.inner.flush();
        self.inner.readat(offset, buffer).map(|x| {
            *self.offset.lock() += x;
            x
        })
    }

    pub fn write(&self, buffer: &[u8]) -> Result<usize, Errno> {
        self.check_writeable()?;
        if buffer.len() == 0 {
            return Ok(0);
        }
        let offset = *self.offset.lock();
        let n = self.inner.writeat(offset, buffer)?;
        // 写后刷新，保证随后的读取可见
        let _ = self.inner.flush();
        Ok(n).map(|x| {
            *self.offset.lock() += x;
            x
        })
    }

    pub async fn async_read(&self, buffer: &mut [u8]) -> Result<usize, Errno> {
        let offset = *self.offset.lock();
        if self.flags.lock().contains(OpenFlags::O_NONBLOCK) {
            // 非阻塞直接读前也刷新一次
            let _ = self.inner.flush();
            self.inner.readat(offset, buffer)
        } else {
            // 阻塞读前刷新，确保底层缓存一致
            let _ = self.inner.flush();
            WaitBlockingRead::new(self.inner.clone(), buffer, offset).await
        }
        .map(|x| {
            *self.offset.lock() += x;
            x
        })
    }

    pub async fn async_write(&self, buffer: &[u8]) -> Result<usize, Errno> {
        // self.check_writeable()?;
        if buffer.len() == 0 {
            return Ok(0);
        }
        let offset = *self.offset.lock();
        let n = WaitBlockingWrite::new(self.inner.clone(), &buffer, offset).await?;
        let _ = self.inner.flush();
        *self.offset.lock() += n;
        Ok(n)
    }

    pub fn seek(&self, seek_from: SeekFrom) -> Result<usize, Errno> {
        let offset = *self.offset.lock();
        let mut stat = Stat::default();
        self.inner.stat(&mut stat)?;
        let mut new_off = match seek_from {
            SeekFrom::SET(off) => off as isize,
            SeekFrom::CURRENT(off) => offset as isize + off,
            SeekFrom::END(off) => stat.size as isize + off,
        };
        if new_off < 0 {
            new_off = 0;
        }
        // assert!(new_off >= 0);
        *self.offset.lock() = new_off as _;
        Ok(new_off as _)
    }
}
