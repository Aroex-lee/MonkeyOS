use super::SysResult;
use crate::socket::{self, NetType};
use crate::user::socket_pair::create_socket_pair;
use crate::user::UserTaskContainer;
use crate::utils::useref::UserRef;
use alloc::sync::Arc;
use core::cmp;
use polyhal::VirtAddr;
use core::net::{Ipv4Addr, SocketAddrV4};
use devices::get_net_device;
use executor::yield_now;
use fs::file::File;
use log::{debug, warn};
use lose_net_stack::connection::NetServer;
use lose_net_stack::net_trait::NetInterface;
use lose_net_stack::results::NetServerError;
use lose_net_stack::MacAddress;
use sync::Lazy;
use syscalls::Errno;
use vfscore::OpenFlags;
use crate::netlink::NetlinkSocket;
use fs::INodeInterface;

type Socket = socket::Socket;

#[derive(Debug)]
pub struct NetMod;

impl NetInterface for NetMod {
    fn send(data: &[u8]) {
        let _ = get_net_device(0).send(data);
    }

    fn local_mac_address() -> MacAddress {
        MacAddress::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
    }
}

pub static NET_SERVER: Lazy<Arc<NetServer<NetMod>>> = Lazy::new(|| {
    Arc::new(NetServer::new(
        MacAddress::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
        Ipv4Addr::new(10, 0, 2, 15),
    ))
});

#[derive(Debug)]
#[allow(dead_code)]
struct SocketAddr {
    sa_family: u16,
    sa_data: [u8; 14],
}

#[derive(Debug)]
#[repr(C)]
pub struct SocketAddrIn {
    family: u16,
    in_port: u16,
    addr: Ipv4Addr,
    sin_zero: [u8; 8],
}

#[repr(C)]
pub(super) struct IoVec {
    iov_base: usize,
    iov_len: usize,
}

#[repr(C)]
pub(super) struct MsgHdr {
    msg_name: usize,
    msg_namelen: usize,
    msg_iov: usize,
    msg_iovlen: usize,
    msg_control: usize,
    msg_controllen: usize,
    msg_flags: usize,
}

impl UserTaskContainer {
    pub async fn sys_socket(&self, domain: usize, net_type: usize, protocol: usize) -> SysResult {
        debug!(
            "[task {}] sys_socket @ domain: {:#x}, net_type: {:#x}, protocol: {:#x}",
            self.tid, domain, net_type, protocol
        );
        let fd = self.task.alloc_fd().ok_or(Errno::EMFILE)?;
        log::debug!(
            "net_type: {:?}",
            NetType::from_usize(net_type).ok_or(Errno::EINVAL)?
        );
        let net_type = NetType::from_usize(net_type).ok_or(Errno::EINVAL)?;
        let socket = Socket::new(domain, net_type);
        self.task.set_fd(fd, File::new_dev(socket));
        Ok(fd)
    }

    pub async fn sys_socket_pair(
        &self,
        domain: usize,
        net_type: usize,
        protocol: usize,
        socket_vector: UserRef<u32>,
    ) -> SysResult {
        debug!(
            "sys_socket_pair @ domain: {} net_type: {:#x} protocol: {} socket_vector: {:?}",
            domain, net_type, protocol, socket_vector
        );
        let fds = socket_vector.slice_mut_with_len(2);

        let socket = create_socket_pair();
        let rx_fd = self.task.alloc_fd().ok_or(Errno::ENFILE)?;
        self.task.set_fd(rx_fd, File::new_dev(socket.clone()));
        fds[0] = rx_fd as u32;

        let tx_fd = self.task.alloc_fd().ok_or(Errno::ENFILE)?;
        self.task.set_fd(tx_fd, File::new_dev(socket.clone()));
        fds[1] = tx_fd as u32;

        Ok(0)
    }

    pub async fn sys_bind(
        &self,
        socket_fd: usize,
        addr_ptr: UserRef<SocketAddrIn>,
        address_len: usize,
    ) -> SysResult {
        debug!(
            "[task {}] sys_bind @ socket: {:#x}, addr_ptr: {}, address_len: {:#x}",
            self.tid, socket_fd, addr_ptr, address_len
        );
        let socket_addr = addr_ptr.get_mut();
        debug!("try to bind {:?} to socket {}", socket_addr, socket_fd);
        let socket = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EBADF)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::ENOTSOCK)?;

        let net_server = NET_SERVER.clone();
        let port = socket_addr.in_port.to_be();
        debug!("read port {}", port);

        if socket_addr.family != 0x02 {
            // 最小支持 AF_UNIX 与 AF_INET6：对 AF_UNIX 直接成功；对 AF_INET6 返回 EAFNOSUPPORT
            if socket.domain == 1 /* AF_UNIX */ { return Ok(0); }
            if socket_addr.family == 10 /* AF_INET6 */ { return Err(Errno::EAFNOSUPPORT); }
            warn!("only support IPV4 now");
            return Err(Errno::EAFNOSUPPORT);
        }

        match socket.net_type {
            NetType::STEAM => {
                if net_server.tcp_is_used(port) {
                    let sock = socket.reuse(port);
                    self.task.set_fd(socket_fd, File::new_dev(Arc::new(sock)));
                    return Ok(0);
                }
            }
            NetType::DGRAME => {
                if net_server.udp_is_used(port) {
                    let sock = socket.reuse(port);
                    self.task.set_fd(socket_fd, File::new_dev(Arc::new(sock)));
                    return Ok(0);
                }
            }
            NetType::RAW => {}
        }

        let local = SocketAddrV4::new(socket_addr.addr, port);
        socket
            .inner
            .clone()
            .bind(local)
            .map_err(|_| Errno::EALREADY)?;
        debug!("socket_addr: {:#x?}", socket_addr);
        Ok(0)
    }

    pub async fn sys_listen(&self, socket_fd: usize, backlog: usize) -> SysResult {
        debug!(
            "[task {}] sys_listen @ socket_fd: {:#x}, backlog: {:#x}",
            self.tid, socket_fd, backlog
        );
        let _ = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EINVAL)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?
            .inner
            .clone()
            .listen();
        Ok(0)
    }

    pub async fn sys_accept(&self, socket_fd: usize, socket_addr: usize, len: usize) -> SysResult {
        debug!(
            "[task {}] sys_accept @ socket_fd: {:#x}, socket_addr: {:#x}, len: {:#x}",
            self.tid, socket_fd, socket_addr, len
        );
        let file = self.task.get_fd(socket_fd).ok_or(Errno::EINVAL)?;
        let socket = file
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?;
        debug!("flags: {:?}", file.flags.lock());
        let fd = self.task.alloc_fd().ok_or(Errno::EMFILE)?;
        loop {
            if let Ok(new_socket) = socket.inner.accept() {
                self.task.set_fd(
                    fd,
                    File::new_dev(Socket::new_with_inner(
                        socket.domain,
                        socket.net_type,
                        new_socket,
                    )),
                );
                break;
            }

            if self.task.tcb.read().signal.has_signal() {
                return Err(Errno::EINTR);
            }

            yield_now().await;
        }
        Ok(fd)
    }

    pub async fn sys_connect(
        &self,
        socket_fd: usize,
        socket_addr: UserRef<SocketAddrIn>,
        len: usize,
    ) -> SysResult {
        warn!(
            "[task {}] sys_connect @ socket_fd: {:#x}, socket_addr: {:#x?}, len: {:#x}",
            self.tid, socket_fd, socket_addr, len
        );
        let socket = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EINVAL)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?;

        let socket_addr = socket_addr.get_mut();
        let remote = SocketAddrV4::new(socket_addr.addr, socket_addr.in_port.to_be());
        loop {
            match socket.inner.clone().connect(remote) {
                Err(NetServerError::Blocking) => {}
                _ => break,
            }
            yield_now().await;
        }
        Ok(0)
    }

    pub async fn sys_recvfrom(
        &self,
        socket_fd: usize,
        buffer_ptr: UserRef<u8>,
        len: usize,
        flags: usize,
        addr: UserRef<SocketAddrIn>,
        addr_len: UserRef<usize>,
    ) -> SysResult {
        debug!(
            "[task {}] sys_recvfrom @ socket_fd: {:#x}, buffer_ptr: {}, len: {:#x}, flags: {:#x}, addr: {:#x?}, addr_len: {:#x?}", 
            self.tid, socket_fd, buffer_ptr, len, flags, addr, addr_len
        );
        // 参数校验
        if len > 0 {
            // 指针基本有效性
            if !buffer_ptr.is_valid() { return Err(Errno::EFAULT); }
            // 页级映射检查，防止 -1 等非法地址导致页错
            let start = buffer_ptr.addr();
            let end_inclusive = start.checked_add(len.saturating_sub(1)).ok_or(Errno::EFAULT)?;
            let page_size = devices::PAGE_SIZE;
            let start_page = start / page_size;
            let end_page = end_inclusive / page_size;
            for page in start_page..=end_page {
                if self.task.page_table.translate(VirtAddr::new(page * page_size)).is_none() {
                    return Err(Errno::EFAULT);
                }
            }
        }

        let file = self.task.get_fd(socket_fd).ok_or(Errno::EBADF)?;
        let socket = file
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::ENOTSOCK)?;

        let (data, remote) = loop {
            let res = socket.recv_from();

            match res {
                Ok(r) => break r,
                Err(_) => {
                    if file.flags.lock().contains(OpenFlags::O_NONBLOCK) {
                        return Err(Errno::EAGAIN);
                    }
                    yield_now().await
                }
            }
        };
        let rlen = cmp::min(data.len(), len);
        if rlen > 0 {
            let buffer = buffer_ptr.slice_mut_with_len(rlen);
            if buffer.is_empty() { return Err(Errno::EFAULT); }
            buffer.copy_from_slice(&data[..rlen]);
        }

        if addr.is_valid() {
            let socket_addr = addr.get_mut();
            socket_addr.in_port = remote.port().to_be();
            socket_addr.family = 2;
            socket_addr.addr = *remote.ip();
        }
        Ok(rlen)
    }

    pub async fn sys_recvmsg(
        &self,
        socket_fd: usize,
        msg_hdr: UserRef<MsgHdr>,
        flags: usize,
    ) -> SysResult {
        log::debug!(
            "[task {}] sys_recvmsg @ socket_fd: {:#x}, msg: {}, flags: {:#x}",
            self.tid, socket_fd, msg_hdr, flags
        );
        let file = self.task.get_fd(socket_fd).ok_or(Errno::EBADF)?;
        if let Ok(netlink) = file.get_bare_file().downcast_arc::<NetlinkSocket>() {
            let hdr = msg_hdr.get_mut();
            let iov_ptr = hdr.msg_iov as *mut IoVec;
            let iov_len = hdr.msg_iovlen as usize;
            if iov_ptr.is_null() || iov_len == 0 { return Err(Errno::EINVAL); }
            let iov = unsafe { core::slice::from_raw_parts_mut(iov_ptr, iov_len) };
            let mut total_len = 0usize;
            for v in iov.iter() { total_len = total_len.saturating_add(v.iov_len as usize); }
            if total_len == 0 { return Ok(0); }
            let mut tmp = alloc::vec![0u8; total_len];
            let n = netlink.readat(0, &mut tmp)?;
            let mut copied = 0usize;
            for v in iov.iter_mut() {
                if copied >= n { break; }
                if v.iov_base == 0 || v.iov_len == 0 { continue; }
                let chunk_len = core::cmp::min(v.iov_len as usize, n - copied);
                let dst_ref: UserRef<u8> = (v.iov_base as usize).into();
                let dst = dst_ref.slice_mut_with_len(chunk_len);
                if dst.is_empty() { break; }
                dst.copy_from_slice(&tmp[copied..copied + chunk_len]);
                copied += chunk_len;
            }
            return Ok(copied);
        }
        // Normal socket path (not netlink): return ENOTSOCK if not a socket
        let socket = file
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::ENOTSOCK)?;

        // Fill msghdr iovecs from one datagram/frame
        let hdr = msg_hdr.get_mut();
        let iov_ptr = hdr.msg_iov as *mut IoVec;
        let iov_len = hdr.msg_iovlen as usize;
        if iov_ptr.is_null() || iov_len == 0 { return Err(Errno::EINVAL); }
        let iov = unsafe { core::slice::from_raw_parts_mut(iov_ptr, iov_len) };
        let mut total_len = 0usize;
        for v in iov.iter() { total_len = total_len.saturating_add(v.iov_len as usize); }
        if total_len == 0 { return Ok(0); }

        let (data, _remote) = loop {
            match socket.recv_from() {
                Ok(r) => break r,
                Err(_) => {
                    if file.flags.lock().contains(OpenFlags::O_NONBLOCK) { return Err(Errno::EAGAIN); }
                    yield_now().await;
                }
            }
        };
        let mut copied = 0usize;
        for v in iov.iter_mut() {
            if copied >= data.len() { break; }
            if v.iov_base == 0 || v.iov_len == 0 { continue; }
            let chunk_len = core::cmp::min(v.iov_len as usize, data.len() - copied);
            let dst_ref: UserRef<u8> = (v.iov_base as usize).into();
            let dst = dst_ref.slice_mut_with_len(chunk_len);
            if dst.is_empty() { break; }
            dst.copy_from_slice(&data[copied..copied + chunk_len]);
            copied += chunk_len;
        }
        Ok(copied)
    }

    pub async fn sys_getsockname(
        &self,
        socket_fd: usize,
        addr_ptr: UserRef<SocketAddrIn>,
        len: usize,
    ) -> SysResult {
        debug!(
            "sys_getsockname @ socket_fd: {:#x}, addr_ptr: {}, len: {:#x}",
            socket_fd, addr_ptr, len
        );
        let socket = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EINVAL)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?;
        if addr_ptr.is_valid() {
            let socket_address = socket.inner.get_local().expect("can't get socket address");
            let socket_addr = addr_ptr.get_mut();
            socket_addr.family = 2;
            socket_addr.addr = *socket_address.ip();
            socket_addr.in_port = socket_address.port().to_be();
            debug!("socket address: {:?}", socket_address);
        }
        Ok(0)
    }

    pub async fn sys_getpeername(
        &self,
        socket_fd: usize,
        addr_ptr: UserRef<SocketAddrIn>,
        len: usize,
    ) -> SysResult {
        debug!(
            "[task {}] sys_getpeername @ socket_fd: {:#x}, addr_ptr: {}, len: {:#x}",
            self.tid, socket_fd, addr_ptr, len
        );
        let socket = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EINVAL)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?;
        if addr_ptr.is_valid() {
            let socket_address = socket.inner.get_remote().expect("can't get socket address");
            let socket_addr = addr_ptr.get_mut();
            socket_addr.family = 2;
            socket_addr.addr = *socket_address.ip();
            socket_addr.in_port = socket_address.port().to_be();
            debug!("[task {}] socket address: {:?}", self.tid, socket_address);
        }
        Ok(0)
    }

    pub async fn sys_setsockopt(
        &self,
        socket: usize,
        level: usize,
        optname: usize,
        optval: usize,
        optlen: usize,
    ) -> SysResult {
        log::debug!("[task {}] sys_setsockopt @ fd={}, level={}, optname={}, optval={:#x}, optlen={}", self.tid, socket, level, optname, optval, optlen);
        // 查找 socket 对象
        let file = self.task.get_fd(socket).ok_or(Errno::EBADF)?;
        let sock = file.get_bare_file().downcast_arc::<crate::socket::Socket>().map_err(|_| Errno::ENOTSOCK)?;

        // 仅支持 SOL_SOCKET 和 IPPROTO_TCP 的常见选项
        // SOL_SOCKET = 1, IPPROTO_TCP = 6
        match level {
            1 => { // SOL_SOCKET
                match optname {
                    2 => { // SO_REUSEADDR
                        let v: UserRef<i32> = optval.into();
                        let on = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() != 0 } else { false };
                        sock.options.lock().reuseaddr = on;
                        Ok(0)
                    }
                    15 => { // SO_REUSEPORT
                        let v: UserRef<i32> = optval.into();
                        let on = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() != 0 } else { false };
                        sock.options.lock().reuseport = on;
                        Ok(0)
                    }
                    6 => { // SO_BROADCAST
                        let v: UserRef<i32> = optval.into();
                        let on = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() != 0 } else { false };
                        sock.options.lock().broadcast = on;
                        Ok(0)
                    }
                    9 => { // SO_KEEPALIVE
                        let v: UserRef<i32> = optval.into();
                        let on = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() != 0 } else { false };
                        sock.options.lock().keepalive = on;
                        Ok(0)
                    }
                    7 => { // SO_SNDBUF
                        let v: UserRef<i32> = optval.into();
                        let size = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() as u32 } else { 0 };
                        sock.options.lock().sndbuf = size;
                        Ok(0)
                    }
                    8 => { // SO_RCVBUF
                        let v: UserRef<i32> = optval.into();
                        let size = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() as u32 } else { 0 };
                        sock.options.lock().rcvbuf = size;
                        Ok(0)
                    }
                    _ => Ok(0), // 其他选项先容忍
                }
            }
            6 => { // IPPROTO_TCP
                match optname as i32 {
                    1 => { // TCP_NODELAY
                        let v: UserRef<i32> = optval.into();
                        let on = if optlen >= core::mem::size_of::<i32>() { *v.get_mut() != 0 } else { false };
                        sock.options.lock().tcp_nodelay = on;
        Ok(0)
                    }
                    _ => Ok(0),
                }
            }
            _ => Ok(0),
        }
    }

    pub async fn sys_getsockopt(
        &self,
        socket: usize,
        level: usize,
        optname: usize,
        optval: UserRef<i32>,
        optlen: UserRef<u32>,
    ) -> SysResult {
        debug!("[task {}] sys_getsockopt @ fd={}, level={}, optname={}, optval={}, optlen={}", self.tid, socket, level, optname, optval, optlen);
        let file = self.task.get_fd(socket).ok_or(Errno::EBADF)?;
        let sock = file.get_bare_file().downcast_arc::<crate::socket::Socket>().map_err(|_| Errno::ENOTSOCK)?;
        let olen_ref = optlen.get_mut();
        match level {
            1 => { // SOL_SOCKET
        match optname {
                    2 => { // SO_REUSEADDR
                        let on = sock.options.lock().reuseaddr as i32;
                        *optval.get_mut() = on;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    15 => { // SO_REUSEPORT
                        let on = sock.options.lock().reuseport as i32;
                        *optval.get_mut() = on;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    6 => { // SO_BROADCAST
                        let on = sock.options.lock().broadcast as i32;
                        *optval.get_mut() = on;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    9 => { // SO_KEEPALIVE
                        let on = sock.options.lock().keepalive as i32;
                        *optval.get_mut() = on;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    7 => { // SO_SNDBUF
                        let v = sock.options.lock().sndbuf as i32;
                        *optval.get_mut() = v;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    8 => { // SO_RCVBUF
                        let v = sock.options.lock().rcvbuf as i32;
                        *optval.get_mut() = v;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    _ => Ok(0),
                }
            }
            6 => { // IPPROTO_TCP
                match optname as i32 {
                    1 => { // TCP_NODELAY
                        let on = sock.options.lock().tcp_nodelay as i32;
                        *optval.get_mut() = on;
                        *olen_ref = core::mem::size_of::<i32>() as u32;
                        Ok(0)
                    }
                    _ => Ok(0),
                }
            }
            _ => Ok(0),
        }
    }

    pub async fn sys_sendto(
        &self,
        socket_fd: usize,
        buffer_ptr: UserRef<u8>,
        len: usize,
        flags: usize,
        addr_ptr: UserRef<SocketAddrIn>,
        _address_len: usize,
    ) -> SysResult {
        debug!(
            "[task {}] sys_send @ socket_fd: {:#x}, buffer_ptr: {}, len: {:#x}, flags: {:#x}",
            self.tid, socket_fd, buffer_ptr, len, flags
        );
        // Validate buffer pointer
        if !buffer_ptr.is_valid() { return Err(Errno::EFAULT); }
        let buffer = buffer_ptr.slice_mut_with_len(len);
        // Lookup fd and ensure it is a socket
        let socket = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EBADF)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::ENOTSOCK)?;

        debug!("send");

        // Ensure the socket has a local bind; if not, bind to ephemeral 127.0.0.1:0
        let need_bind = match socket.inner.get_local() {
            Ok(local) => local.port() == 0,
            Err(_) => true,
        };
        if need_bind {
            socket
                .inner
                .clone()
                .bind(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0))
                .map_err(|_| Errno::EALREADY)?;
        }

        let remote = if addr_ptr.is_valid() {
            let socket_addr = addr_ptr.get_mut();
            Some(SocketAddrV4::new(
                socket_addr.addr,
                socket_addr.in_port.to_be(),
            ))
        } else {
            None
        };

        match socket.inner.sendto(buffer, remote) {
            Ok(n) => Ok(n),
            Err(_) => Err(Errno::EPIPE),
        }
    }

    pub async fn sys_sendmsg(
        &self,
        socket_fd: usize,
        msg_hdr: UserRef<MsgHdr>,
        flags: usize,
    ) -> SysResult {
        log::debug!(
            "[task {}] sys_sendmsg @ socket_fd: {:#x}, msg: {}, flags: {:#x}",
            self.tid, socket_fd, msg_hdr, flags
        );
        let file = self.task.get_fd(socket_fd).ok_or(Errno::EINVAL)?;
        if let Ok(netlink) = file.get_bare_file().downcast_arc::<NetlinkSocket>() {
            let hdr = msg_hdr.get_mut();
            let iov_ptr = hdr.msg_iov as *mut IoVec;
            let iov_len = hdr.msg_iovlen as usize;
            if iov_ptr.is_null() || iov_len == 0 {
                return Err(Errno::EINVAL);
            }
            let iov = unsafe { core::slice::from_raw_parts_mut(iov_ptr, iov_len) };
            let mut total_len = 0usize;
            for v in iov.iter() { total_len = total_len.saturating_add(v.iov_len as usize); }
            if total_len == 0 { return Ok(0); }
            let mut payload = alloc::vec![0u8; total_len];
            let mut cursor = 0usize;
            for v in iov.iter_mut() {
                if v.iov_base == 0 || v.iov_len == 0 { continue; }
                let copy_len = core::cmp::min(v.iov_len as usize, total_len - cursor);
                if copy_len == 0 { break; }
                let src_ref: UserRef<u8> = (v.iov_base as usize).into();
                let src = src_ref.slice_mut_with_len(copy_len);
                if src.is_empty() { break; }
                payload[cursor..cursor + copy_len].copy_from_slice(src);
                cursor += copy_len;
                if cursor >= total_len { break; }
            }
            let n = netlink.writeat(0, &payload)?;
            return Ok(n);
        }
        Err(Errno::EPERM)
    }

    pub async fn sys_shutdown(&self, socket_fd: usize, how: usize) -> SysResult {
        debug!(
            "[task {}] sys_shutdown socket_fd: {:#x}, how: {:#x}",
            self.tid, socket_fd, how
        );
        let _ = self
            .task
            .get_fd(socket_fd)
            .ok_or(Errno::EINVAL)?
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?
            .inner
            .close();
        Ok(0)
    }

    pub async fn sys_accept4(
        &self,
        socket_fd: usize,
        socket_addr: UserRef<SocketAddrIn>,
        len: usize,
        flags: usize,
    ) -> SysResult {
        let flags = OpenFlags::from_bits_truncate(flags);
        log::info!(
            "[task {}] sys_accept4 @ socket_fd: {:#x}, socket_addr: {:#x?}, len: {:#x}, flags: {:?}",
            self.tid,
            socket_fd,
            socket_addr,
            len,
            flags
        );
        let file = self.task.get_fd(socket_fd).ok_or(Errno::EINVAL)?;
        let socket = file
            .get_bare_file()
            .downcast_arc::<Socket>()
            .map_err(|_| Errno::EINVAL)?;
        let fd = self.task.alloc_fd().ok_or(Errno::EMFILE)?;
        loop {
            if let Ok(new_socket) = socket.inner.accept() {
                let sa = socket_addr.get_mut();
                sa.family = 2;
                if let Ok(remote) = new_socket.get_remote() {
                    sa.in_port = remote.port();
                    sa.addr = remote.ip().clone();
                } else {
                    sa.in_port = 0;
                    sa.addr = Ipv4Addr::new(0,0,0,0);
                }
                let new_file = File::new_dev(Socket::new_with_inner(
                    socket.domain,
                    socket.net_type,
                    new_socket,
                ));
                *new_file.flags.lock() = flags;
                self.task.set_fd(fd, new_file);
                break Ok(fd);
            } else if file.flags.lock().contains(OpenFlags::O_NONBLOCK) {
                break Err(Errno::EAGAIN);
            }
            yield_now().await;
        }
    }
}
