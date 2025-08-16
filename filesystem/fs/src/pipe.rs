use core::cmp;

use alloc::{
    collections::VecDeque,
    sync::Arc,
};
use sync::Mutex;
use syscalls::Errno;
use vfscore::{INodeInterface, PollEvent, StatMode, VfsResult};

// 管道缓冲区大小限制，适中的大小既能处理lmbench又不会影响其他测试
const PIPE_BUFFER_SIZE: usize = 0x10000; // 64KB

struct PipeInner {
    queue: VecDeque<u8>,
    reader_open: bool,
    writer_open: bool,
    capacity: usize,
}

// pipe sender, just can write.
pub struct PipeSender(Arc<Mutex<PipeInner>>);

impl PipeSender {
    pub fn get_capacity(&self) -> usize {
        self.0.lock().capacity
    }
    pub fn set_capacity(&self, size: usize) -> usize {
        let mut inner = self.0.lock();
        let min_needed = inner.queue.len();
        inner.capacity = core::cmp::max(size, min_needed);
        inner.capacity
    }
}

impl INodeInterface for PipeSender {
    fn writeat(&self, _offset: usize, buffer: &[u8]) -> VfsResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        
        log::debug!("write pipe: {} bytes", buffer.len());
        let mut inner = self.0.lock();
        if !inner.reader_open {
            // No readers: EPIPE
            return Err(Errno::EPIPE);
        }
        let cap = inner.capacity.saturating_sub(inner.queue.len());
        if cap == 0 {
            // 缓冲区已满
            log::debug!("pipe buffer full, returning EWOULDBLOCK");
            return Err(Errno::EWOULDBLOCK);
        }
        let wlen = core::cmp::min(buffer.len(), cap);
        inner.queue.extend(buffer[..wlen].iter());
        log::debug!("wrote {} bytes to pipe, queue len: {}", wlen, inner.queue.len());
        Ok(wlen)
    }

    fn poll(&self, events: PollEvent) -> VfsResult<PollEvent> {
        let mut res = PollEvent::NONE;
        let inner = self.0.lock();
        if !inner.reader_open {
            // 对写端，读端关闭：报告挂起/错误
            res |= PollEvent::POLLHUP | PollEvent::POLLERR;
        } else if events.contains(PollEvent::POLLOUT) {
            if inner.queue.len() < inner.capacity {
                res |= PollEvent::POLLOUT;
            }
        }
        Ok(res)
    }

    fn stat(&self, stat: &mut vfscore::Stat) -> VfsResult<()> {
        stat.mode = StatMode::FIFO;
        Ok(())
    }
}

// pipe reader, just can read.
pub struct PipeReceiver(Arc<Mutex<PipeInner>>);

impl PipeReceiver {
    pub fn get_capacity(&self) -> usize {
        self.0.lock().capacity
    }
}

impl INodeInterface for PipeReceiver {
    fn readat(&self, _offset: usize, buffer: &mut [u8]) -> VfsResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        
        let mut inner = self.0.lock();
        let available = inner.queue.len();
        let requested = buffer.len();
        
        if available > 0 {
            // 有数据可读
            let rlen = cmp::min(available, requested);
            inner.queue
                .drain(..rlen)
                .enumerate()
                .into_iter()
                .for_each(|(i, x)| {
                    buffer[i] = x;
                });
            
            log::debug!("pipe read successful: {} bytes, remaining in queue: {}", 
                       rlen, inner.queue.len());
            Ok(rlen)
        } else {
            // 没有数据可读
            if inner.writer_open {
                // 发送端仍然存在，返回EWOULDBLOCK等待数据
                log::debug!("pipe empty but sender exists, returning EWOULDBLOCK");
                Err(Errno::EWOULDBLOCK)
            } else {
                // 发送端已关闭，返回EOF
                log::debug!("pipe empty and sender closed, returning EOF");
                Ok(0)
            }
        }
    }

    fn poll(&self, events: PollEvent) -> VfsResult<PollEvent> {
        let mut res = PollEvent::NONE;
        let inner = self.0.lock();
        let queue_len = inner.queue.len();
        let sender_alive = inner.writer_open;
        
        if events.contains(PollEvent::POLLIN) {
            if queue_len > 0 {
                res |= PollEvent::POLLIN;
            } else if !sender_alive {
                // 写端已关闭且队列为空，返回挂起（可读到EOF）
                res |= PollEvent::POLLIN | PollEvent::POLLHUP;
            }
        }
        // 对于管道，写端关闭不是错误，不设置 POLLERR
        Ok(res)
    }

    fn stat(&self, stat: &mut vfscore::Stat) -> VfsResult<()> {
        stat.mode = StatMode::FIFO;
        Ok(())
    }
}

pub fn create_pipe() -> (Arc<PipeReceiver>, Arc<PipeSender>) {
    let inner = Arc::new(Mutex::new(PipeInner {
        queue: VecDeque::new(),
        reader_open: true,
        writer_open: true,
        capacity: PIPE_BUFFER_SIZE,
    }));
    let receiver = Arc::new(PipeReceiver(inner.clone()));
    let sender = Arc::new(PipeSender(inner.clone()));
    log::debug!("created new pipe pair");
    (receiver, sender)
}

impl Drop for PipeReceiver {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.reader_open = false;
    }
}

impl Drop for PipeSender {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.writer_open = false;
    }
}
