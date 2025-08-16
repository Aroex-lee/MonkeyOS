use alloc::{sync::Arc, vec::Vec};
use sync::Mutex;
use vfscore::{INodeInterface, PollEvent, VfsResult};
use syscalls::Errno;

pub const AF_NETLINK: u16 = 16;
pub const NETLINK_CONNECTOR: usize = 11;

// Connector IDs for process events
const CN_IDX_PROC: u32 = 0x1;
const CN_VAL_PROC: u32 = 0x1;

// enum proc_cn_mcast_op
const PROC_CN_MCAST_IGNORE: u32 = 0;
const PROC_CN_MCAST_LISTEN: u32 = 1;

pub struct NetlinkSocket {
    pub nl_pid: Mutex<u32>,
    pub nl_groups: Mutex<u32>,
    pub subscribed: Mutex<bool>,
    buf: Mutex<Vec<u8>>, // receive queue (single-buffer minimal)
}

impl NetlinkSocket {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            nl_pid: Mutex::new(0),
            nl_groups: Mutex::new(0),
            subscribed: Mutex::new(false),
            buf: Mutex::new(Vec::new()),
        })
    }

    pub fn bind_raw(&self, raw: &[u8]) -> Result<(), Errno> {
        // struct sockaddr_nl { u16 family; u16 pad; u32 pid; u32 groups; }
        if raw.len() < 12 {
            return Err(Errno::EINVAL);
        }
        let family = u16::from_ne_bytes([raw[0], raw[1]]);
        if family != AF_NETLINK {
            return Err(Errno::EAFNOSUPPORT);
        }
        // let _pad = u16::from_ne_bytes([raw[2], raw[3]]);
        let pid = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let groups = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        *self.nl_pid.lock() = pid;
        *self.nl_groups.lock() = groups;
        Ok(())
    }

    pub fn handle_send(&self, data: &[u8]) -> Result<usize, Errno> {
        // Expect a netlink message containing a connector message with PROC_CN_MCAST_LISTEN/IGNORE
        // Minimal parsing: scan for cn_msg header and a u32 op value
        // struct nlmsghdr (ignored most fields), followed by struct cn_msg:
        //   struct cb_id { u32 idx; u32 val; } ; u16 seq; u16 ack; u32 len; u8 data[len];
        if data.len() < 20 {
            // too short to contain cn_msg header
            return Err(Errno::EINVAL);
        }
        // Heuristic: search for CN_IDX_PROC/CN_VAL_PROC consecutive u32s
        let mut found = false;
        let mut op_listen = false;
        for i in (0..=data.len().saturating_sub(12)).step_by(4) {
            let idx = u32::from_ne_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let val = u32::from_ne_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
            if idx == CN_IDX_PROC && val == CN_VAL_PROC {
                // len at i+12? cn_msg layout: idx(4) val(4) seq(2) ack(2) len(4) data...
                if i + 16 < data.len() {
                    let len = u32::from_ne_bytes([
                        data[i + 12],
                        data[i + 13],
                        data[i + 14],
                        data[i + 15],
                    ]) as usize;
                    let data_start = i + 16;
                    if data_start + len <= data.len() && len >= 4 {
                        let op = u32::from_ne_bytes([
                            data[data_start],
                            data[data_start + 1],
                            data[data_start + 2],
                            data[data_start + 3],
                        ]);
                        if op == PROC_CN_MCAST_LISTEN {
                            *self.subscribed.lock() = true;
                            op_listen = true;
                        } else if op == PROC_CN_MCAST_IGNORE {
                            *self.subscribed.lock() = false;
                        }
                        found = true;
                        break;
                    }
                }
            }
        }

        // Optionally enqueue a minimal notification once subscribed.
        // To keep compatibility lenient, only enqueue after LISTEN and if queue empty.
        if op_listen {
            let mut q = self.buf.lock();
            if q.is_empty() {
                // Minimal fake connector message with zero-length data; many listeners just drain
                // Build: nlmsghdr(16 bytes dummy) + cn_msg with id(proc), len=0
                let mut msg = Vec::new();
                // nlmsghdr: nlmsg_len(4) nlmsg_type(2) nlmsg_flags(2) nlmsg_seq(4) nlmsg_pid(4)
                // Fill minimal plausible header; lengths are not strictly validated by our stack
                let header_len: u32 = 16;
                let cn_len: u32 = 12; // id(8)+seq/ack(4) + len(4)=0, but keep 12 for alignment
                let nl_len = header_len + cn_len;
                msg.extend_from_slice(&nl_len.to_ne_bytes()); // nlmsg_len
                msg.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_type
                msg.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
                msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
                msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid (kernel=0)

                // cn_msg
                msg.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
                msg.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
                msg.extend_from_slice(&0u16.to_ne_bytes()); // seq
                msg.extend_from_slice(&0u16.to_ne_bytes()); // ack
                msg.extend_from_slice(&0u32.to_ne_bytes()); // len = 0 (no data)

                *q = msg;
            }
        }

        Ok(data.len())
    }
}

impl INodeInterface for NetlinkSocket {
    fn readat(&self, _offset: usize, buffer: &mut [u8]) -> VfsResult<usize> {
        let mut q = self.buf.lock();
        if q.is_empty() {
            return Err(Errno::EWOULDBLOCK);
        }
        let n = core::cmp::min(q.len(), buffer.len());
        buffer[..n].copy_from_slice(&q[..n]);
        if n < q.len() {
            let rest = q[n..].to_vec();
            *q = rest;
        } else {
            q.clear();
        }
        Ok(n)
    }

    fn writeat(&self, _offset: usize, buffer: &[u8]) -> VfsResult<usize> {
        self.handle_send(buffer)
            .map_err(|e| e)
            .map(|n| n)
    }

    fn poll(&self, events: PollEvent) -> VfsResult<PollEvent> {
        let mut res = PollEvent::NONE;
        if events.contains(PollEvent::POLLIN) && !self.buf.lock().is_empty() {
            res |= PollEvent::POLLIN;
        }
        // POLLOUT always ready for our minimal implementation
        if events.contains(PollEvent::POLLOUT) {
            res |= PollEvent::POLLOUT;
        }
        Ok(res)
    }
}


