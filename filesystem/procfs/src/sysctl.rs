use alloc::{collections::BTreeMap, string::ToString, sync::Arc, vec::Vec};
use vfscore::{DirEntry, FileType, INodeInterface, StatMode, VfsResult};
use syscalls::Errno;

pub struct SysCtlRoot {
    map: BTreeMap<&'static str, Arc<dyn INodeInterface>>,
}

impl SysCtlRoot {
    pub fn new() -> Self {
        let mut map: BTreeMap<&str, Arc<dyn INodeInterface>> = BTreeMap::new();
        map.insert("kernel", Arc::new(KernelDir::new()));
        Self { map }
    }
}

impl INodeInterface for SysCtlRoot {
    fn lookup(&self, name: &str) -> VfsResult<Arc<dyn INodeInterface>> {
        self.map.get(name).cloned().ok_or(Errno::ENOENT)
    }

    fn read_dir(&self) -> VfsResult<Vec<DirEntry>> {
        Ok(self
            .map
            .iter()
            .map(|(name, _)| DirEntry { filename: name.to_string(), len: 0, file_type: FileType::Device })
            .collect())
    }

    fn stat(&self, stat: &mut vfscore::Stat) -> VfsResult<()> {
        stat.dev = 0; stat.ino = 1; stat.mode = StatMode::DIR; stat.nlink = 1; stat.uid = 0; stat.gid = 0;
        stat.size = 0; stat.blksize = 512; stat.blocks = 0; stat.rdev = 0; Ok(())
    }
}

struct KernelDir {
    map: BTreeMap<&'static str, Arc<dyn INodeInterface>>,
}

impl KernelDir {
    fn new() -> Self {
        let mut map: BTreeMap<&str, Arc<dyn INodeInterface>> = BTreeMap::new();
        map.insert("pid_max", Arc::new(PidMax::new()));
        Self { map }
    }
}

impl INodeInterface for KernelDir {
    fn lookup(&self, name: &str) -> VfsResult<Arc<dyn INodeInterface>> {
        self.map.get(name).cloned().ok_or(Errno::ENOENT)
    }

    fn read_dir(&self) -> VfsResult<Vec<DirEntry>> {
        Ok(self
            .map
            .iter()
            .map(|(name, _)| DirEntry { filename: name.to_string(), len: 0, file_type: FileType::Device })
            .collect())
    }

    fn stat(&self, stat: &mut vfscore::Stat) -> VfsResult<()> {
        stat.dev = 0; stat.ino = 2; stat.mode = StatMode::DIR; stat.nlink = 1; stat.uid = 0; stat.gid = 0;
        stat.size = 0; stat.blksize = 512; stat.blocks = 0; stat.rdev = 0; Ok(())
    }
}

struct PidMax;

impl PidMax { fn new() -> Self { Self } }

impl INodeInterface for PidMax {
    fn readat(&self, offset: usize, buffer: &mut [u8]) -> VfsResult<usize> {
        // 常见 Linux 默认 pid_max 为 32768 或更大；LTP 只需要文件存在并可读
        let content = b"32768\n";
        if offset >= content.len() { return Ok(0); }
        let end = core::cmp::min(offset + buffer.len(), content.len());
        let n = end - offset;
        buffer[..n].copy_from_slice(&content[offset..end]);
        Ok(n)
    }

    fn stat(&self, stat: &mut vfscore::Stat) -> VfsResult<()> {
        stat.dev = 0; stat.ino = 3; stat.mode = StatMode::CHAR; stat.nlink = 1; stat.uid = 0; stat.gid = 0;
        stat.size = 7; stat.blksize = 512; stat.blocks = 1; stat.rdev = 0; Ok(())
    }
}


