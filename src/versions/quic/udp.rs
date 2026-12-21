//! Sending and receiving UDP datagrams several at a time, where the platform
//! offers it.
//!
//! Linux can send a run of equal-sized datagrams to one address in a single
//! system call — Generic Segmentation Offload, the `UDP_SEGMENT` control
//! message — and hand a receiver several datagrams from one sender joined
//! into one buffer — Generic Receive Offload, `UDP_GRO`. A QUIC endpoint
//! sends and receives mostly full-sized packets, so both cut the system calls
//! it makes roughly by the number of packets in a run. Everywhere else, and
//! on a Linux kernel that refuses them, datagrams go one per call, exactly
//! as they would without this module.
//!
//! The socket is also set to never fragment what it sends (RFC 9000 §14:
//! QUIC packets must not be fragmented at the IP layer), which Linux
//! otherwise does for datagrams above the path MTU it has cached.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::UdpSocket;

/// What one socket can do beyond one datagram per system call.
#[derive(Debug)]
pub struct UDPBatching {
    /// Whether runs go out with `UDP_SEGMENT`. Turned off for good the
    /// first time the kernel refuses one.
    segmentation: AtomicBool,
    /// Whether arriving datagrams may come joined, with `UDP_GRO`.
    coalescing: bool,
}

impl UDPBatching {
    /// The most packets one run holds. Linux takes up to 64 segments in one
    /// call; ten full packets keep a connection's send buffer near 13 KiB.
    pub const MAX_SEGMENTS: usize = 10;

    /// Nothing beyond one datagram per call.
    pub fn none() -> Self {
        Self { segmentation: AtomicBool::new(false), coalescing: false }
    }

    /// Turns on what the platform offers for `socket`: on Linux,
    /// segmentation if the kernel has it, coalescing on arrival, and
    /// never fragmenting. Elsewhere this is [`UDPBatching::none`].
    ///
    /// Each option that cannot be set is left off; none is an error, since
    /// the socket works without all of them.
    pub fn enable(socket: &UdpSocket) -> Self {
        #[cfg(target_os = "linux")]
        {
            linux::Syscalls::enable(socket)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            Self::none()
        }
    }

    /// Whether runs of packets go out in one call.
    pub fn segmentation(&self) -> bool {
        self.segmentation.load(Ordering::Relaxed)
    }

    /// Whether datagrams may arrive joined.
    pub fn coalescing(&self) -> bool {
        self.coalescing
    }

    /// Sends `data` as datagrams of `segment` octets each — the last may be
    /// shorter — to `to`, or to the peer of a connected socket when `to` is
    /// `None`.
    ///
    /// One system call when segmentation is on; one per datagram otherwise.
    /// When the kernel refuses a segmented send, segmentation is turned off
    /// for this socket and the run goes out a datagram at a time. Any other
    /// failed segmented send is tried again a datagram at a time too: an
    /// error a connected socket reports late — an ICMP port unreachable for
    /// an earlier datagram — is reported once, and should cost one datagram,
    /// not the run.
    ///
    /// # Errors
    ///
    /// The first error a datagram met. Every datagram is tried, so one that
    /// fails does not keep those after it in.
    pub async fn send(&self, socket: &UdpSocket, data: &[u8], segment: usize, to: Option<SocketAddr>) -> std::io::Result<()> {
        let segment = segment.max(1);

        #[cfg(target_os = "linux")]
        if self.segmentation() && data.len() > segment {
            match linux::Syscalls::send_segmented(socket, data, segment, to).await {
                Ok(()) => return Ok(()),
                Err(error) if linux::Syscalls::refused(&error) => self.segmentation.store(false, Ordering::Relaxed),
                Err(_) => {}
            }
        }

        let mut failure = None;
        for datagram in data.chunks(segment) {
            let sent = match to {
                Some(to) => socket.send_to(datagram, to).await,
                None => socket.send(datagram).await,
            };
            if let Err(error) = sent {
                failure.get_or_insert(error);
            }
        }

        failure.map_or(Ok(()), Err)
    }

    /// Receives what has arrived without waiting, into `buffer`: how many
    /// octets, from where, and how long each datagram in them is — all but
    /// the last exactly that long, as `UDP_GRO` joins them. Without
    /// coalescing that is the whole length. What did not fit `buffer` is
    /// dropped whole: zero octets come back for it.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::WouldBlock`] when nothing has arrived, and the
    /// socket's own error otherwise.
    pub fn try_receive(&self, socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr, usize)> {
        #[cfg(target_os = "linux")]
        if self.coalescing {
            return linux::Syscalls::try_receive_coalesced(socket, buffer);
        }

        let (len, from) = socket.try_recv_from(buffer)?;
        Ok((len, from, len))
    }

    /// [`UDPBatching::try_receive`], waiting for something to arrive.
    ///
    /// # Errors
    ///
    /// As [`UDPBatching::try_receive`], but never `WouldBlock`.
    pub async fn receive(&self, socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr, usize)> {
        loop {
            socket.readable().await?;
            match self.try_receive(socket, buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                received => return received,
            }
        }
    }
}

/// Packets gathered, back to back in one buffer, to go out in one
/// [`UDPBatching::send`].
///
/// A run is what segmentation offload can send in one call: packets to one
/// address, all `segment` octets long but the last, which may be shorter,
/// and no more of them than `limit`. Only a run's lengths are kept here; the
/// octets are wherever the caller gathers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UDPRun {
    /// How many octets the run holds.
    pub len: usize,
    /// How long each of its packets is, but the last.
    pub segment: usize,
    /// Where it goes, once a packet is in it.
    pub to: Option<SocketAddr>,
    /// How many packets it holds.
    pub count: usize,
    /// The most packets it may hold.
    pub limit: usize,
}

impl UDPRun {
    /// An empty run that holds at most `limit` packets — one, where the
    /// socket does not segment.
    pub fn new(limit: usize) -> Self {
        Self { len: 0, segment: 0, to: None, count: 0, limit: limit.max(1) }
    }

    /// Whether it holds no packet.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether no packet can join it any more: it holds `limit` of them, or
    /// its last is shorter than the rest.
    pub fn full(&self) -> bool {
        self.count >= self.limit || self.len < self.count * self.segment
    }

    /// Adds a packet of `len` octets going to `to`, if it can join: the run
    /// is empty, or it is not [`full`](UDPRun::full), goes to `to`, and its
    /// packets are at least `len` long. Says whether it joined.
    pub fn try_push(&mut self, len: usize, to: SocketAddr) -> bool {
        if self.is_empty() {
            self.segment = len;
            self.to = Some(to);
        } else if self.full() || self.to != Some(to) || len > self.segment {
            return false;
        }

        self.len += len;
        self.count += 1;
        true
    }

    /// Empties it, keeping its limit.
    pub fn clear(&mut self) {
        *self = Self::new(self.limit);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    //! The `libc` calls behind [`UDPBatching`] on Linux.
    //!
    //! Every `unsafe` block here passes the kernel pointers into memory this
    //! function owns for the length of the call, sized as the kernel
    //! expects: control buffers are `cmsg`-aligned arrays at least
    //! `CMSG_SPACE` of their payload, and addresses are a whole
    //! `sockaddr_storage`.

    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::AtomicBool;

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::UDPBatching;

    /// Control buffer space, in `u64`s so it is aligned for `cmsghdr`: room
    /// for one control message carrying an `int`, with some to spare.
    const CONTROL_WORDS: usize = 8;

    /// The calls themselves, one associated function each.
    pub(super) struct Syscalls;

    impl Syscalls {
        /// Sets an integer socket option, saying whether the kernel took it.
        fn set(fd: i32, level: i32, name: i32, value: i32) -> bool {
            // SAFETY: `value` lives for the call, and its size is what is passed.
            unsafe { libc::setsockopt(fd, level, name, (&value as *const i32).cast(), std::mem::size_of::<i32>() as libc::socklen_t) == 0 }
        }

        pub(super) fn enable(socket: &UdpSocket) -> UDPBatching {
            let fd = socket.as_raw_fd();
            let v6 = socket.local_addr().is_ok_and(|address| address.is_ipv6());

            // RFC 9000 §14: never fragment. `PROBE` sets DF and ignores the
            // path MTU the kernel has cached, as other QUIC stacks do.
            if v6 {
                Self::set(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE);
            }
            Self::set(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE);

            // A kernel without UDP_SEGMENT (before 4.18) refuses to report it.
            let mut segment: i32 = 0;
            let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
            // SAFETY: `segment` and `length` live for the call, sized as passed.
            let segmentation = unsafe { libc::getsockopt(fd, libc::SOL_UDP, libc::UDP_SEGMENT, (&mut segment as *mut i32).cast(), &mut length) } == 0;

            let coalescing = Self::set(fd, libc::SOL_UDP, libc::UDP_GRO, 1);

            UDPBatching { segmentation: AtomicBool::new(segmentation), coalescing }
        }

        /// Whether a failed segmented send means the kernel or the device will
        /// not segment, rather than that the network failed: `EIO` when the
        /// device cannot offload the checksum, `EINVAL` or `EOPNOTSUPP` when
        /// segmentation is refused outright.
        pub(super) fn refused(error: &std::io::Error) -> bool {
            matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP))
        }

        pub(super) async fn send_segmented(socket: &UdpSocket, data: &[u8], segment: usize, to: Option<SocketAddr>) -> std::io::Result<()> {
            let segment = u16::try_from(segment).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "a segment is at most 65535 octets"))?;
            let fd = socket.as_raw_fd();
            let address = to.map(socket2::SockAddr::from);

            socket
                .async_io(Interest::WRITABLE, || {
                    let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
                    let mut control = [0u64; CONTROL_WORDS];

                    // SAFETY: a zeroed `msghdr` is a valid empty one.
                    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
                    if let Some(address) = &address {
                        message.msg_name = address.as_ptr().cast_mut().cast();
                        message.msg_namelen = address.len();
                    }
                    message.msg_iov = &mut iov;
                    message.msg_iovlen = 1;
                    message.msg_control = control.as_mut_ptr().cast();

                    // SAFETY: `control` is aligned for `cmsghdr` and holds
                    // `CMSG_SPACE` of a `u16`, which `CMSG_FIRSTHDR` then
                    // points into; `data`, `iov`, `address` and `control` all
                    // outlive `sendmsg`, which only reads them.
                    let sent = unsafe {
                        message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as _;
                        let header = libc::CMSG_FIRSTHDR(&message);
                        (*header).cmsg_level = libc::SOL_UDP;
                        (*header).cmsg_type = libc::UDP_SEGMENT;
                        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), segment);
                        libc::sendmsg(fd, &message, 0)
                    };

                    match sent {
                        sent if sent < 0 => Err(std::io::Error::last_os_error()),
                        sent if sent as usize != data.len() => Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "the kernel took part of a segmented send")),
                        _ => Ok(()),
                    }
                })
                .await
        }

        pub(super) fn try_receive_coalesced(socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr, usize)> {
            let fd = socket.as_raw_fd();

            socket.try_io(Interest::READABLE, || {
                let mut control = [0u64; CONTROL_WORDS];
                let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };

                // SAFETY: `try_init` hands over zeroed address storage and its
                // length, which `recvmsg` fills; every other buffer `message`
                // points into lives for the call and is as long as it says.
                let ((len, controlled), from) = unsafe {
                    socket2::SockAddr::try_init(|storage, length| {
                        let mut message: libc::msghdr = std::mem::zeroed();
                        message.msg_name = storage.cast();
                        message.msg_namelen = *length;
                        message.msg_iov = &mut iov;
                        message.msg_iovlen = 1;
                        message.msg_control = control.as_mut_ptr().cast();
                        message.msg_controllen = std::mem::size_of_val(&control) as _;

                        let received = libc::recvmsg(fd, &mut message, 0);
                        if received < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        *length = message.msg_namelen;

                        // A datagram cut to fit, or a segment size cut from the
                        // control message, cannot be split right.
                        let truncated = message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
                        Ok((if truncated { 0 } else { received as usize }, message.msg_controllen as usize))
                    })?
                };

                let mut segment = len;
                // A `msghdr` that describes only the control octets the kernel
                // wrote, for `CMSG_FIRSTHDR` and `CMSG_NXTHDR` to walk.
                // SAFETY: as above, a zeroed `msghdr` is a valid empty one, and
                // the walk stays within `controlled` octets of `control`; a
                // `UDP_GRO` message carries an `int`.
                unsafe {
                    let mut message: libc::msghdr = std::mem::zeroed();
                    message.msg_control = control.as_mut_ptr().cast();
                    message.msg_controllen = controlled as _;

                    let mut header = libc::CMSG_FIRSTHDR(&message);
                    while !header.is_null() {
                        if (*header).cmsg_level == libc::SOL_UDP && (*header).cmsg_type == libc::UDP_GRO {
                            let size = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>());
                            segment = usize::try_from(size).ok().filter(|size| *size > 0).unwrap_or(len);
                        }
                        header = libc::CMSG_NXTHDR(&message, header);
                    }
                }

                let from = from.as_socket().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "a datagram came from no IP address"))?;

                Ok((len, from, segment.min(len)))
            })
        }
    }
}
