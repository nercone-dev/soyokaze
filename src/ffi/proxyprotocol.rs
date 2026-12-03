//! The PROXY protocol, from C: reading and writing a header, and the
//! settings a server reads one on its listeners with.

use std::mem::MaybeUninit;
use std::net::SocketAddr;

use bytes::Bytes;

use crate::ffi::errors::{ErrorHandle, Status};
use crate::ffi::{Buffer, Double, Slice};
use crate::forwarded::TrustedProxies;
use crate::proxyprotocol::{ProxyHeader, ProxyProtocol as Settings};

/// How a server reads a PROXY protocol header off every stream connection,
/// as [`ProxyProtocol`](crate::proxyprotocol::ProxyProtocol) says.
///
/// Zero is the default of every field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProxyProtocol {
    /// The load balancers a header is taken from, from
    /// [`soyokaze_trusted_proxies_new`](crate::ffi::forwarded::soyokaze_trusted_proxies_new);
    /// borrowed, copied when the server is built. Null takes one from any
    /// peer, which is only safe on a port nothing else can reach.
    pub sources: *const TrustedProxies,
    /// In seconds, how long a connection has to deliver its header. Zero
    /// takes the default, 5; a negative value bounds it only by the
    /// handshake timeout.
    pub timeout: f64,
    /// The longest version 2 header taken. Zero takes the default, 4096.
    pub max_size: usize,
    /// Whether version 1, the text form, is refused.
    pub disable_v1: bool,
    /// Whether version 2, the binary form, is refused.
    pub disable_v2: bool,
}

impl crate::ffi::Fallback for ProxyProtocol {
    fn fallback() -> Self {
        Self { sources: std::ptr::null(), timeout: 0.0, max_size: 0, disable_v1: false, disable_v2: false }
    }
}

impl ProxyProtocol {
    /// The settings this stands for.
    ///
    /// # Safety
    ///
    /// `sources` must either be null or a live [`TrustedProxies`] handle.
    pub unsafe fn parse(&self) -> Settings {
        let defaults = Settings::default();
        Settings {
            // SAFETY: the caller promises `sources` is null or a live handle.
            sources: unsafe { self.sources.as_ref() }.cloned(),
            timeout: Double::parse(self.timeout, defaults.timeout),
            max_size: if self.max_size == 0 { defaults.max_size } else { self.max_size },
            v1: !self.disable_v1,
            v2: !self.disable_v2,
        }
    }
}

/// Reads a PROXY header from the start of `data`: [`ProxyHeader::parse`],
/// a version 2 header held to `max` octets (zero takes 4096).
///
/// On success `*out` is the header, which the caller frees with
/// [`soyokaze_proxy_header_free`], and `*used` how many octets it took; when
/// `data` is the start of a header still arriving, `*out` is null and
/// `*used` zero.
///
/// # Safety
///
/// `data` must point to `data_len` readable octets, and `out` and `used`
/// must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_header_parse(data: *const u8, data_len: usize, max: usize, out: Option<&mut MaybeUninit<*mut ProxyHeader>>, used: Option<&mut MaybeUninit<usize>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(out), Some(used)) = (out, used) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises `data` is null or points to `data_len`
        // readable octets.
        let Some(data) = (unsafe { Slice::borrow(data, data_len) }) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let max = if max == 0 { Settings::MAX_SIZE } else { max };
        match ProxyHeader::parse(data, max) {
            Ok(Some((header, taken))) => {
                used.write(taken);
                out.write(Box::into_raw(Box::new(header)));
                Status::Ok
            }
            Ok(None) => {
                used.write(0);
                out.write(std::ptr::null_mut());
                Status::Ok
            }
            Err(failure) => ErrorHandle::fail(error, &failure),
        }
    })
}

/// A header relaying a connection from `source` to `destination`, each an
/// address and port as text (`192.0.2.1:56324`, `[2001:db8::1]:443`); with
/// either absent, a header that relays nothing. For
/// [`soyokaze_proxy_header_encode`].
///
/// # Safety
///
/// `source` and `destination` must either be null or point to their stated
/// number of readable octets, and `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_header_new(source: *const u8, source_len: usize, destination: *const u8, destination_len: usize, out: Option<&mut MaybeUninit<*mut ProxyHeader>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let Some(out) = out else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        // SAFETY: the caller promises each is null or points to its stated
        // number of readable octets.
        let (source, destination) = unsafe { (Slice::borrow_text(source, source_len), Slice::borrow_text(destination, destination_len)) };
        let parse = |address: Option<&str>| address.map(str::parse::<SocketAddr>).transpose();

        let (Ok(source), Ok(destination)) = (parse(source), parse(destination)) else {
            return ErrorHandle::refuse_with(error, Status::Invalid, "a PROXY header address is an address and a port");
        };

        let relayed = source.is_some() && destination.is_some();
        let header = ProxyHeader { version: 2, relayed, source: source.filter(|_| relayed), destination: destination.filter(|_| relayed), tlvs: Vec::new() };
        out.write(Box::into_raw(Box::new(header)));
        Status::Ok
    })
}

/// Releases a [`ProxyHeader`].
///
/// # Safety
///
/// `header` must come from [`soyokaze_proxy_header_parse`] or
/// [`soyokaze_proxy_header_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_header_free(header: *mut ProxyHeader) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `header` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        unsafe { crate::ffi::Owned::free(header) }
    })
}

/// The header's version: 1 for the text form, 2 for the binary one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_version(header: Option<&ProxyHeader>) -> u8 {
    crate::ffi::Guard::run(move || {
        header.map_or(0, |header| header.version)
    })
}

/// Whether the header relays a client's connection.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_relayed(header: Option<&ProxyHeader>) -> bool {
    crate::ffi::Guard::run(move || {
        header.is_some_and(|header| header.relayed)
    })
}

/// The client's address and port as text, owned by the caller; empty when
/// the header relays none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_source(header: Option<&ProxyHeader>) -> Buffer {
    crate::ffi::Guard::run(move || {
        header.and_then(|header| header.source).map_or(Buffer::EMPTY, |address| Buffer::new(address.to_string().into_bytes()))
    })
}

/// The address and port the client connected to, as text, owned by the
/// caller; empty when the header relays none.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_destination(header: Option<&ProxyHeader>) -> Buffer {
    crate::ffi::Guard::run(move || {
        header.and_then(|header| header.destination).map_or(Buffer::EMPTY, |address| Buffer::new(address.to_string().into_bytes()))
    })
}

/// How many type-length-value records the header carries.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_tlv_count(header: Option<&ProxyHeader>) -> usize {
    crate::ffi::Guard::run(move || {
        header.map_or(0, |header| header.tlvs.len())
    })
}

/// The type of record `index`, or -1 past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_tlv_type(header: Option<&ProxyHeader>, index: usize) -> i32 {
    crate::ffi::Guard::run(move || {
        header.and_then(|header| header.tlvs.get(index)).map_or(-1, |(kind, _)| i32::from(*kind))
    })
}

/// The value of record `index`, lent by the handle; absent past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_header_tlv_value(header: Option<&ProxyHeader>, index: usize) -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::maybe(header.and_then(|header| header.tlvs.get(index)).map(|(_, value)| value.as_ref()))
    })
}

/// Adds a record of `kind` to the end of the header, for version 2.
///
/// # Safety
///
/// `value` must point to `value_len` readable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_header_add_tlv(header: Option<&mut ProxyHeader>, kind: u8, value: *const u8, value_len: usize) -> Status {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `value` is null or points to
        // `value_len` readable octets.
        let (Some(header), Some(value)) = (header, unsafe { Slice::borrow(value, value_len) }) else {
            return Status::Invalid;
        };

        header.tlvs.push((kind, Bytes::copy_from_slice(value)));
        Status::Ok
    })
}

/// The header written in `version`, 1 or 2, into `*out`, owned by the
/// caller: [`ProxyHeader::encode_v1`] or [`ProxyHeader::encode_v2`].
///
/// # Safety
///
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_proxy_header_encode(header: Option<&ProxyHeader>, version: u8, out: Option<&mut MaybeUninit<Buffer>>, error: Option<&mut MaybeUninit<*mut ErrorHandle>>) -> Status {
    crate::ffi::Guard::status(error, move |error| {
        let (Some(header), Some(out)) = (header, out) else {
            return ErrorHandle::refuse(error, Status::Invalid);
        };

        let encoded = match version {
            1 => Ok(header.encode_v1()),
            2 => header.encode_v2(),
            _ => return ErrorHandle::refuse_with(error, Status::Invalid, "the PROXY protocol has versions 1 and 2"),
        };

        ErrorHandle::complete(out, error, encoded.map(Buffer::new))
    })
}

/// The settings [`ProxyProtocol`] holds by default, to be adjusted.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_proxy_protocol_default() -> ProxyProtocol {
    crate::ffi::Guard::run(move || {
        <ProxyProtocol as crate::ffi::Fallback>::fallback()
    })
}
