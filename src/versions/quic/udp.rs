//! Sending and receiving UDP datagrams several at a time, where the platform
//! offers it, and from the address each one was sent to.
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
//! QUIC packets must not be fragmented at the IP layer).
//!
//! A socket bound to a wildcard address (`0.0.0.0`, `::`) receives for every
//! address of the host, and left alone the kernel answers from whichever its
//! routes prefer. A QUIC client discards a packet from an address it did not
//! send to (RFC 9000 §9), so such a socket is told to report where each
//! datagram was sent (`IP_PKTINFO`, `IPV6_PKTINFO`), and answers go out from
//! there ([`UDPBatching::send_from`]).

use std::net::{IpAddr, SocketAddr};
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
    /// Whether arriving datagrams say which address they were sent to.
    addressed: bool,
}

/// What one receive brought: see [`UDPBatching::receive_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UDPArrival {
    /// How many octets were received.
    pub len: usize,
    /// Where they came from.
    pub from: SocketAddr,
    /// The address of this host they were sent to, on a socket that reports
    /// it ([`UDPBatching::addressed`]).
    pub to: Option<IpAddr>,
    /// How long each datagram in them is, but the last, which may be shorter.
    pub segment: usize,
}

impl UDPBatching {
    /// The most packets one run holds. Linux takes up to 64 segments in one
    /// call; ten full packets keep a connection's send buffer near 13 KiB.
    pub const MAX_SEGMENTS: usize = 10;

    /// Nothing beyond one datagram per call.
    pub fn none() -> Self {
        Self { segmentation: AtomicBool::new(false), coalescing: false, addressed: false }
    }

    /// Turns on what the platform offers for `socket`: on Linux and Apple's
    /// systems never fragmenting, and reporting where datagrams were sent if
    /// it is bound to a wildcard address; on Linux also segmentation, if the
    /// kernel has it, and coalescing on arrival. Elsewhere this is
    /// [`UDPBatching::none`].
    ///
    /// Each option that cannot be set is left off; none is an error, since
    /// the socket works without all of them.
    pub fn enable(socket: &UdpSocket) -> Self {
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            system::Syscalls::enable(socket)
        }

        #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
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

    /// Whether arriving datagrams say which address they were sent to: the
    /// socket was bound to a wildcard address when it was enabled.
    pub fn addressed(&self) -> bool {
        self.addressed
    }

    /// The address of this host to send from as `local`, one end of a
    /// conversation: its own on a socket that reports where datagrams were
    /// sent ([`UDPBatching::addressed`]), and `None` on any other, which has
    /// one address to send from.
    pub fn source(&self, local: SocketAddr) -> Option<IpAddr> {
        Some(local.ip()).filter(|address| self.addressed && !address.is_unspecified())
    }

    /// Sends `data` as datagrams of `segment` octets each — the last may be
    /// shorter — to `to`, or to the peer of a connected socket when `to` is
    /// `None`.
    ///
    /// The kernel picks the address it is sent from; see
    /// [`UDPBatching::send_from`] for the rest.
    ///
    /// # Errors
    ///
    /// As [`UDPBatching::send_from`].
    pub async fn send(&self, socket: &UdpSocket, data: &[u8], segment: usize, to: Option<SocketAddr>) -> std::io::Result<()> {
        self.send_from(socket, data, segment, to, None).await
    }

    /// [`UDPBatching::send`], from the address `source` of this host, or
    /// from whichever the kernel picks when it is `None`.
    ///
    /// One system call when segmentation is on; one per datagram otherwise.
    /// A segmented send that fails is tried again a datagram at a time: an
    /// error a connected socket reports late — an ICMP port unreachable for
    /// an earlier datagram — is reported once, and should cost one datagram,
    /// not the run. Segmentation is turned off for this socket only when the
    /// kernel refused the segmented send and then took the same datagrams
    /// one by one: an address nothing can be sent to is refused with the same
    /// error, and one peer must not turn it off for the rest.
    ///
    /// # Errors
    ///
    /// The first error a datagram met. Every datagram is tried, so one that
    /// fails does not keep those after it in.
    pub async fn send_from(&self, socket: &UdpSocket, data: &[u8], segment: usize, to: Option<SocketAddr>, source: Option<IpAddr>) -> std::io::Result<()> {
        let segment = segment.max(1);
        #[cfg(target_os = "linux")]
        let mut refused = false;

        #[cfg(target_os = "linux")]
        if self.segmentation() && data.len() > segment {
            match system::Syscalls::send(socket, data, Some(segment), to, source).await {
                Ok(()) => return Ok(()),
                Err(error) => refused = system::Syscalls::refused(&error),
            }
        }

        let mut failure = None;
        for datagram in data.chunks(segment) {
            let sent = match (to, source) {
                #[cfg(any(target_os = "linux", target_vendor = "apple"))]
                (_, Some(_)) => system::Syscalls::send(socket, datagram, None, to, source).await,
                (Some(to), _) => socket.send_to(datagram, to).await.map(drop),
                (None, _) => socket.send(datagram).await.map(drop),
            };
            if let Err(error) = sent {
                failure.get_or_insert(error);
            }
        }

        #[cfg(target_os = "linux")]
        if refused && failure.is_none() {
            self.segmentation.store(false, Ordering::Relaxed);
        }

        failure.map_or(Ok(()), Err)
    }

    /// Sends one datagram without waiting, from the address `source` of this
    /// host, or from whichever the kernel picks when it is `None`.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::WouldBlock`] when the socket's buffer is full,
    /// and the socket's own error otherwise.
    pub fn try_send_from(&self, socket: &UdpSocket, datagram: &[u8], to: SocketAddr, source: Option<IpAddr>) -> std::io::Result<()> {
        match source {
            #[cfg(any(target_os = "linux", target_vendor = "apple"))]
            Some(_) => system::Syscalls::try_send(socket, datagram, None, Some(to), source),
            _ => socket.try_send_to(datagram, to).map(drop),
        }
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
        self.try_receive_to(socket, buffer).map(|arrival| (arrival.len, arrival.from, arrival.segment))
    }

    /// [`UDPBatching::try_receive`], with the address the datagrams were sent
    /// to. Datagrams joined into one were all sent to the same one.
    ///
    /// # Errors
    ///
    /// As [`UDPBatching::try_receive`].
    pub fn try_receive_to(&self, socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<UDPArrival> {
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        if self.coalescing || self.addressed {
            return system::Syscalls::try_receive(socket, buffer);
        }

        let (len, from) = socket.try_recv_from(buffer)?;
        Ok(UDPArrival { len, from, to: None, segment: len })
    }

    /// [`UDPBatching::try_receive`], waiting for something to arrive.
    ///
    /// # Errors
    ///
    /// As [`UDPBatching::try_receive`], but never `WouldBlock`.
    pub async fn receive(&self, socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr, usize)> {
        self.receive_to(socket, buffer).await.map(|arrival| (arrival.len, arrival.from, arrival.segment))
    }

    /// [`UDPBatching::try_receive_to`], waiting for something to arrive.
    ///
    /// # Errors
    ///
    /// As [`UDPBatching::receive`].
    pub async fn receive_to(&self, socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<UDPArrival> {
        loop {
            socket.readable().await?;
            match self.try_receive_to(socket, buffer) {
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

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod system {
    //! The `libc` calls behind [`UDPBatching`].
    //!
    //! Every `unsafe` block here passes the kernel pointers into memory this
    //! function owns for the length of the call, sized as the kernel
    //! expects: control buffers are `cmsg`-aligned arrays at least
    //! `CMSG_SPACE` of their payload, and addresses are a whole
    //! `sockaddr_storage`.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::AtomicBool;

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::{UDPArrival, UDPBatching};

    /// Control buffer space, in `u64`s so it is aligned for `cmsghdr`: room
    /// for an `in6_pktinfo` and an `int`, with some to spare.
    const CONTROL_WORDS: usize = 16;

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
            let local = socket.local_addr().ok().map(|address| address.ip());
            let v6 = local.is_some_and(|address| address.is_ipv6());

            // RFC 9000 §14: never fragment. Linux's `PROBE` sets DF and
            // ignores the path MTU the kernel has cached, as other QUIC
            // stacks do: finding the path's MTU is QUIC's own work.
            #[cfg(target_os = "linux")]
            let (v4_option, v6_option) = ((libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE), (libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE));
            #[cfg(target_vendor = "apple")]
            let (v4_option, v6_option) = ((libc::IP_DONTFRAG, 1), (libc::IPV6_DONTFRAG, 1));

            if v6 {
                Self::set(fd, libc::IPPROTO_IPV6, v6_option.0, v6_option.1);
            }
            // On an IPv6 socket too, for IPv4-mapped peers.
            Self::set(fd, libc::IPPROTO_IP, v4_option.0, v4_option.1);

            let addressed = local.is_some_and(|address| address.is_unspecified())
                && match v6 {
                    true => Self::set(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1),
                    false => Self::set(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1),
                };

            #[cfg(target_os = "linux")]
            let (segmentation, coalescing) = {
                // A kernel without UDP_SEGMENT (before 4.18) refuses to report it.
                let mut segment: i32 = 0;
                let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
                // SAFETY: `segment` and `length` live for the call, sized as passed.
                let segmentation = unsafe { libc::getsockopt(fd, libc::SOL_UDP, libc::UDP_SEGMENT, (&mut segment as *mut i32).cast(), &mut length) } == 0;
                (segmentation, Self::set(fd, libc::SOL_UDP, libc::UDP_GRO, 1))
            };
            #[cfg(target_vendor = "apple")]
            let (segmentation, coalescing) = (false, false);

            UDPBatching { segmentation: AtomicBool::new(segmentation), coalescing, addressed }
        }

        /// Whether a failed segmented send may mean the kernel or the device
        /// will not segment, rather than that the network failed: `EIO` when
        /// the device cannot offload the checksum, `EINVAL` or `EOPNOTSUPP`
        /// when segmentation is refused outright.
        #[cfg(target_os = "linux")]
        pub(super) fn refused(error: &std::io::Error) -> bool {
            matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP))
        }

        /// Sends `data` in one call: as datagrams of `segment` octets when it
        /// is given, which only Linux takes, and as one datagram otherwise.
        pub(super) async fn send(
            socket: &UdpSocket,
            data: &[u8],
            segment: Option<usize>,
            to: Option<SocketAddr>,
            source: Option<IpAddr>,
        ) -> std::io::Result<()> {
            let fd = socket.as_raw_fd();
            socket.async_io(Interest::WRITABLE, || Self::transmit(fd, data, segment, to, source)).await
        }

        /// [`Syscalls::send`], without waiting.
        pub(super) fn try_send(socket: &UdpSocket, data: &[u8], segment: Option<usize>, to: Option<SocketAddr>, source: Option<IpAddr>) -> std::io::Result<()> {
            let fd = socket.as_raw_fd();
            socket.try_io(Interest::WRITABLE, || Self::transmit(fd, data, segment, to, source))
        }

        fn transmit(fd: i32, data: &[u8], segment: Option<usize>, to: Option<SocketAddr>, source: Option<IpAddr>) -> std::io::Result<()> {
            let address = to.map(socket2::SockAddr::from);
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

            let mut used = 0;
            if let Some(source) = source {
                used += match Self::source(source) {
                    Source::V4(info) => Self::push(&mut control, used, libc::IPPROTO_IP, libc::IP_PKTINFO, info),
                    Source::V6(info) => Self::push(&mut control, used, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info),
                };
            }
            #[cfg(target_os = "linux")]
            if let Some(segment) = segment {
                let segment = u16::try_from(segment).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "a segment is at most 65535 octets"))?;
                used += Self::push(&mut control, used, libc::SOL_UDP, libc::UDP_SEGMENT, segment);
            }
            #[cfg(target_vendor = "apple")]
            let _ = segment;
            if used > 0 {
                message.msg_control = control.as_mut_ptr().cast();
                message.msg_controllen = used as _;
            }

            // SAFETY: `data`, `iov`, `address` and `control` all outlive the
            // call, which only reads them, and are as long as `message` says.
            let sent = unsafe { libc::sendmsg(fd, &message, 0) };
            match sent {
                sent if sent < 0 => Err(std::io::Error::last_os_error()),
                sent if sent as usize != data.len() => Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "the kernel took part of a send")),
                _ => Ok(()),
            }
        }

        /// Writes a control message carrying `value` `used` octets into
        /// `control`, and says how many octets it takes there.
        fn push<T: Copy>(control: &mut [u64; CONTROL_WORDS], used: usize, level: i32, kind: i32, value: T) -> usize {
            let size = std::mem::size_of::<T>() as u32;
            // SAFETY: `CMSG_SPACE` and `CMSG_LEN` only compute.
            let (space, length) = unsafe { (libc::CMSG_SPACE(size) as usize, libc::CMSG_LEN(size)) };
            assert!(used + space <= std::mem::size_of_val(control), "the control buffer holds every message sent with it");

            // SAFETY: `used` is a sum of `CMSG_SPACE`s, so the header is
            // aligned as `cmsghdr` needs in this `u64` array, and the assert
            // above keeps the header and its payload inside it.
            unsafe {
                let header = control.as_mut_ptr().cast::<u8>().add(used).cast::<libc::cmsghdr>();
                (*header).cmsg_level = level;
                (*header).cmsg_type = kind;
                (*header).cmsg_len = length as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<T>(), value);
            }
            space
        }

        /// The control message that sends from `address`. The interface is
        /// left to the kernel's routes.
        fn source(address: IpAddr) -> Source {
            let v4 = |address: Ipv4Addr| {
                let any = libc::in_addr { s_addr: 0 };
                Source::V4(libc::in_pktinfo { ipi_ifindex: 0, ipi_spec_dst: libc::in_addr { s_addr: u32::from_ne_bytes(address.octets()) }, ipi_addr: any })
            };

            match address {
                IpAddr::V4(address) => v4(address),
                // Apple's systems send to an IPv4-mapped peer through IPv4,
                // which reads only its own control message; Linux takes the
                // mapped address in the IPv6 one.
                #[cfg(target_vendor = "apple")]
                IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => v4(address.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED)),
                IpAddr::V6(address) => Source::V6(libc::in6_pktinfo { ipi6_addr: libc::in6_addr { s6_addr: address.octets() }, ipi6_ifindex: 0 }),
            }
        }

        pub(super) fn try_receive(socket: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<UDPArrival> {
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

                #[cfg_attr(target_vendor = "apple", allow(unused_mut))]
                let mut segment = len;
                let mut to = None;
                // A `msghdr` that describes only the control octets the kernel
                // wrote, for `CMSG_FIRSTHDR` and `CMSG_NXTHDR` to walk.
                // SAFETY: as above, a zeroed `msghdr` is a valid empty one, and
                // the walk stays within `controlled` octets of `control`; each
                // message carries the type read from it, which any octets are
                // valid for.
                unsafe {
                    let mut message: libc::msghdr = std::mem::zeroed();
                    message.msg_control = control.as_mut_ptr().cast();
                    message.msg_controllen = controlled as _;

                    let mut header = libc::CMSG_FIRSTHDR(&message);
                    while !header.is_null() {
                        match ((*header).cmsg_level, (*header).cmsg_type) {
                            #[cfg(target_os = "linux")]
                            (libc::SOL_UDP, libc::UDP_GRO) => {
                                let size = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>());
                                segment = usize::try_from(size).ok().filter(|size| *size > 0).unwrap_or(len);
                            }
                            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                                let info = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::in_pktinfo>());
                                // Linux fills `ipi_spec_dst` with the address
                                // to answer from, which for a broadcast is not
                                // the one sent to; Apple's systems only
                                // `ipi_addr`.
                                #[cfg(target_os = "linux")]
                                let address = info.ipi_spec_dst;
                                #[cfg(target_vendor = "apple")]
                                let address = info.ipi_addr;
                                to = Some(IpAddr::V4(Ipv4Addr::from(address.s_addr.to_ne_bytes())));
                            }
                            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                                let info = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::in6_pktinfo>());
                                to = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                            }
                            _ => {}
                        }
                        header = libc::CMSG_NXTHDR(&message, header);
                    }
                }

                let from = from.as_socket().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "a datagram came from no IP address"))?;

                // Nothing can be sent from a group's address.
                let to = to.filter(|address| !address.is_multicast() && !address.is_unspecified());
                Ok(UDPArrival { len, from, to, segment: segment.min(len) })
            })
        }
    }

    /// The control message that names the address to send from.
    enum Source {
        V4(libc::in_pktinfo),
        V6(libc::in6_pktinfo),
    }
}
