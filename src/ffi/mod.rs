//! A C ABI over the crate, for callers outside Rust.
//!
//! Every symbol here is `extern "C"` and prefixed `soyokaze_`, and the shared
//! library the crate builds as (`libsoyokaze.so`, `libsoyokaze.dylib`,
//! `soyokaze.dll`) exports exactly this surface. The C declarations live in
//! `include/soyokaze.h`.
//!
//! # Layout
//!
//! The modules mirror the crate they wrap: [`types`] carries [`URL`] and
//! [`Message`], [`errors`] carries [`Error`] across the boundary, [`cookies`]
//! carries the cookie types, [`hsts`] the HSTS policy,
//! [`responses`] the response constructors,
//! [`finalizer`] the date formatting, [`websocket`] the WebSocket connection,
//! [`tls`] the identities and Encrypted Client Hello, [`auth`] the
//! authentication challenges and answers, [`proxy`] the proxy settings,
//! [`altsvc`] the alternative services, [`sse`] the event-stream parser,
//! [`api`] the two entry
//! points, and [`helpers`] the codecs. What every module shares lives here —
//! the [`Slice`] and [`Buffer`] octet views, and the [`Runtime`] that turns
//! the crate's async surface into blocking calls.
//!
//! [`Error`]: crate::errors::Error
//! [`URL`]: crate::types::URL
//! [`Message`]: crate::types::Message
//!
//! # Conventions
//!
//! - A fallible call returns a [`Status`] and writes its result through an out
//!   parameter. Passing a non-null `error` out parameter takes ownership of an
//!   [`Error`] handle describing the failure, which the caller frees with
//!   `soyokaze_error_free`.
//! - Text and octets go in as a pointer and a length, never as a NUL-terminated
//!   string, so a value may hold a NUL and need not be copied to be passed.
//! - Text and octets come back either as a [`Slice`], borrowed from a handle and
//!   valid until that handle is freed or modified, or as a [`Buffer`], owned by
//!   the caller and freed with `soyokaze_buffer_free`.
//! - A handle is freed exactly once, with the `_free` call that matches the
//!   `_new`, `_parse` or `_request` call that produced it. A call documented as
//!   consuming a handle frees it itself, and the caller must not.
//! - A null handle is treated as absent wherever that is meaningful, and is
//!   never dereferenced.
//! - Every other pointer argument is null or points to a live, aligned value
//!   of its type. The Rust signatures say so themselves wherever they can: a
//!   handle the call reads arrives as `Option<&T>`, one it changes as
//!   `Option<&mut T>`, and an out parameter as `Option<&mut MaybeUninit<T>>`,
//!   since C may hand over uninitialised memory to be written. A function
//!   whose arguments are all of these, or plain values, is a safe `extern
//!   "C" fn`; one that still takes a raw pointer it dereferences — an octet
//!   run, an array, a handle it consumes, a `ConnectionHandle` or
//!   `WebSocket`, or two out parameters of one type — is `unsafe` and says
//!   what it needs under `# Safety`. An out parameter must not overlap
//!   anything else the same call reads or writes; two out parameters of one
//!   C type are the exception, and are kept raw for that reason. "One C
//!   type" is as the platform sees it: `uint64_t` and `size_t` are one type
//!   on LP64 Linux, so a `u64` and a `usize` out parameter stay raw too.
//! - Text, octets and arrays passed in must not point into a handle the same
//!   call takes as `&mut`: the reference would overlap memory read through
//!   another pointer, and the change may move or free it. The cores still
//!   take their inputs in before changing anything where they can
//!   (`Headers::set` copies the value before it drops the old fields), but
//!   the rule is what makes the call sound.
//! - An array goes in as a pointer and a count, read through [`Slice::array`]:
//!   a null pointer is the empty array whatever the count says. A call that
//!   needs at least one entry refuses an empty array as it would any other
//!   unusable argument.
//! - A call that takes a handle through a non-const pointer may change it, so
//!   it must not run alongside any other call on the same handle; calls that
//!   take it through a const pointer may run together. Freeing a handle while
//!   a call on it is still running is a use after free. A caller that reaches
//!   one handle from several threads serialises its calls accordingly. The
//!   one exception is an `_interrupt` call, which may be made from any thread
//!   while another call on the same handle is running — it is how a call that
//!   is waiting on the peer is made to give up.
//! - No call lets a panic out. A panic unwinding into C is undefined
//!   behaviour, and Rust aborts the process rather than let it happen, which
//!   takes a host such as Python down with it. Every function's body runs
//!   under [`Guard`], which turns a panic into the answer an absent argument
//!   would get ([`Fallback`]); a call that returns a [`Status`] answers
//!   [`Status::Panic`] and writes the panic's message through its `error`
//!   out parameter. A panic is a bug in the library: the handles the call was
//!   given may be left half-changed, and are fit only to be freed.

pub mod types;
pub mod errors;
pub mod cookies;
pub mod hsts;
pub mod responses;
pub mod finalizer;
pub mod websocket;
pub mod tls;
pub mod auth;
pub mod proxy;
pub mod altsvc;
pub mod sse;
pub mod forwarded;
pub mod proxyprotocol;
pub mod multipart;
pub mod priority;
pub mod connectudp;

pub mod api {
    //! The two entry points a caller of the library reaches for first, from C.
    //!
    //! [`client`] dials an origin, [`server`] binds ports and accepts
    //! connections, and [`common`] holds what the two configure in common.
    //! [`gate`] is the server's admission control, and [`cluster`] runs it
    //! across worker threads.
    //!
    //! Each module wraps its namesake in [`crate::api`].

    pub mod common;
    pub mod client;
    pub mod server;
    pub mod gate;
    pub mod cluster;
}

pub mod versions {
    //! One connection type per HTTP version, over a shared vocabulary, from C.
    //!
    //! Each module wraps its namesake in [`crate::versions`]. What crosses is
    //! the wire format each version is written in — frames, field sections,
    //! start lines, chunks — rather than the connections themselves, which are
    //! reached through [`crate::ffi::api`] as one kind of handle whichever
    //! version framed them.

    pub mod common;
    pub mod quic;
    pub mod h1;
    pub mod h2;
    pub mod h3;
}

pub mod codecs {
    //! The codecs, from C.
    //!
    //! Each module wraps its namesake in [`crate::codecs`].

    pub mod base64;
    pub mod percent;
    pub mod punycode;
    pub mod huffman;
    pub mod fields;
    pub mod hpack;
    pub mod qpack;
    pub mod compression;
}

pub mod helpers {
    //! The small general-purpose pieces, from C.
    //!
    //! Each module wraps its namesake in [`crate::helpers`].

    pub mod scan;
    pub mod octets;
    pub mod text;
    pub mod sha1;
    pub mod md5;
    pub mod sha256;
    pub mod sync;
}

pub use errors::Status;

use std::mem::MaybeUninit;

/// How a number in a configuration struct, or a timeout argument, crosses
/// the ABI when its Rust zero means something other than a quantity: no
/// bound, no floor, wait forever, at once.
///
/// **Zero takes the default, and a negative number stands for the Rust
/// zero.** A zeroed struct (one built against an older header, or by a
/// caller who forgot a field) so means "the default" rather than "no limit",
/// and every value Rust can hold still has a spelling. Every `double` in a
/// configuration struct, and every timeout argument, follows this; see
/// `.docs/ffi.md`.
pub struct Double;

impl Double {
    /// The Rust value a C number stands for: zero takes `default`, a
    /// negative one (or NaN) is the Rust zero, and anything else is itself.
    pub fn parse(value: f64, default: f64) -> f64 {
        if value == 0.0 {
            default
        } else if value < 0.0 || value.is_nan() {
            0.0
        } else {
            value
        }
    }

    /// The C number for a Rust value, so that [`Double::parse`] reads it
    /// back: anything that is not positive — the Rust zero, and the negative
    /// and NaN values Rust reads as it — is written as `-1`.
    pub fn build(value: f64) -> f64 {
        if value > 0.0 { value } else { -1.0 }
    }

    /// A timeout argument read as the Rust `Option` it stands for, for a call
    /// whose Rust `None` takes a configured default: zero is `None`, a
    /// negative number is `Some(0.0)` (wait as long as it takes), and anything
    /// else is itself.
    pub fn optional(value: f64) -> Option<f64> {
        if value == 0.0 {
            None
        } else if value < 0.0 || value.is_nan() {
            Some(0.0)
        } else {
            Some(value)
        }
    }
}

/// A borrowed view of octets.
///
/// Points into whichever handle produced it and stays valid until that handle
/// is freed or modified. A `data` of null means the value was absent, which is
/// how a lookup that found nothing is told apart from one that found an empty
/// value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slice {
    /// The first octet, or null when the value is absent.
    pub data: *const u8,
    /// How many octets there are.
    pub len: usize,
}

impl Slice {
    /// The slice that stands for an absent value.
    pub const ABSENT: Self = Self { data: std::ptr::null(), len: 0 };

    /// A view of `octets`.
    pub fn new(octets: &[u8]) -> Self {
        Self { data: octets.as_ptr(), len: octets.len() }
    }

    /// A view of `text`.
    pub fn text(text: &str) -> Self {
        Self::new(text.as_bytes())
    }

    /// A view of `octets` (text or not), or [`Slice::ABSENT`] when there is
    /// none.
    pub fn maybe<T: AsRef<[u8]> + ?Sized>(octets: Option<&T>) -> Self {
        match octets {
            Some(octets) => Self::new(octets.as_ref()),
            None => Self::ABSENT,
        }
    }

    /// Whether the value was absent.
    pub fn is_absent(&self) -> bool {
        self.data.is_null()
    }

    /// Borrows `len` octets from `data`.
    ///
    /// A null `data` borrows nothing, which is how an absent argument is
    /// passed.
    ///
    /// # Safety
    ///
    /// `data` must either be null or point to `len` readable octets that
    /// outlive the returned slice.
    pub unsafe fn borrow<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
        if data.is_null() {
            return None;
        }

        // SAFETY: `data` is not null, and the caller promises it points to
        // `len` readable octets that outlive the returned slice.
        Some(unsafe { std::slice::from_raw_parts(data, len) })
    }

    /// Borrows `len` octets from `data` as UTF-8.
    ///
    /// Returns `None` when the argument is absent or is not UTF-8, which
    /// callers report as [`Status::Invalid`].
    ///
    /// # Safety
    ///
    /// As [`Slice::borrow`].
    pub unsafe fn borrow_text<'a>(data: *const u8, len: usize) -> Option<&'a str> {
        // SAFETY: passed on from this function's own contract.
        std::str::from_utf8(unsafe { Self::borrow(data, len) }?).ok()
    }

    /// Borrows a C array of `count` elements of any type starting at `data`.
    ///
    /// A null `data` is the empty array whatever `count` says. This is the
    /// one rule every call taking a pointer and a count follows, so a caller
    /// with nothing to pass may pass null and any count. Unlike
    /// [`Slice::borrow`], null does not stand for an absent value here: a
    /// call that has to tell "no array" from "an empty one" checks for null
    /// itself.
    ///
    /// Nothing is allocated, so an absurd `count` costs nothing before it is
    /// checked. The elements are borrowed as they lie, so `T` must be a type
    /// every bit pattern C can leave in it is valid for — numbers, pointers,
    /// the `#[repr(C)]` structs built of them — never a Rust enum, which is
    /// read as its number and converted with `from_code`.
    ///
    /// # Safety
    ///
    /// `data` must either be null or point to `count` readable, initialised
    /// and aligned elements that outlive the returned slice and are not
    /// changed while it is held.
    pub unsafe fn array<'a, T>(data: *const T, count: usize) -> &'a [T] {
        if data.is_null() || count == 0 {
            return &[];
        }

        // SAFETY: `data` is not null, and the caller promises it points to
        // `count` readable elements that outlive the slice.
        unsafe { std::slice::from_raw_parts(data, count) }
    }

    /// The pairs `names` and `values` hold, side by side, as text; `None` when
    /// any entry is null or not UTF-8.
    ///
    /// # Safety
    ///
    /// `names` and `values` must either be null or point to `count` slices each,
    /// every one null or pointing to its stated number of readable octets.
    pub unsafe fn text_pairs<'a>(names: *const Self, values: *const Self, count: usize) -> Option<Vec<(&'a str, &'a str)>> {
        // SAFETY: the caller promises both arrays are null or `count` long.
        let (names, values) = unsafe { (Self::array(names, count), Self::array(values, count)) };
        if names.len() != values.len() {
            return None;
        }

        names
            .iter()
            .zip(values)
            // SAFETY: the caller promises every slice is null or points to its
            // stated number of readable octets.
            .map(|(name, value)| Some((unsafe { Self::borrow_text(name.data, name.len) }?, unsafe { Self::borrow_text(value.data, value.len) }?)))
            .collect()
    }
}

/// Octets owned by the caller.
///
/// Freed with [`soyokaze_buffer_free`]. `capacity` is what the allocation was
/// made with and has to be handed back untouched for the memory to be released.
#[repr(C)]
pub struct Buffer {
    /// The first octet, or null when the buffer is empty.
    pub data: *mut u8,
    /// How many octets there are.
    pub len: usize,
    /// How many octets were allocated.
    pub capacity: usize,
}

impl Buffer {
    /// An empty buffer, which needs no freeing but may be freed anyway.
    pub const EMPTY: Self = Self { data: std::ptr::null_mut(), len: 0, capacity: 0 };

    /// Hands `octets` to the caller.
    ///
    /// An empty `octets` comes back as [`Buffer::EMPTY`] rather than as a
    /// pointer to nothing. A `Vec` that holds no octets still carries a
    /// pointer — the aligned one it stands on before it allocates — and
    /// handing that back would make `data` non-null for a buffer that is
    /// empty, which is exactly what this type documents null to mean.
    pub fn new(octets: Vec<u8>) -> Self {
        if octets.is_empty() {
            return Self::EMPTY;
        }

        let mut octets = std::mem::ManuallyDrop::new(octets);
        Self { data: octets.as_mut_ptr(), len: octets.len(), capacity: octets.capacity() }
    }

    /// Hands `octets` to the caller, without copying them to a new
    /// allocation when nothing else shares theirs.
    ///
    /// Octets cut from a larger read keep all of it allocated. A caller that
    /// holds on to a small message must not hold the rest with it, so an
    /// allocation more than twice what it carries is cut down.
    pub fn of(octets: bytes::Bytes) -> Self {
        let mut octets = Vec::from(octets);
        if octets.capacity() / 2 > octets.len() {
            octets.shrink_to_fit();
        }
        Self::new(octets)
    }
}

/// Releases a [`Buffer`].
///
/// A buffer that was already freed, or that never held anything, must not be
/// passed twice; an empty buffer is safe to pass.
///
/// # Safety
///
/// `buffer` must be one this library produced and has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_buffer_free(buffer: Buffer) {
    crate::ffi::Guard::run(move || {
        if !buffer.data.is_null() {
            // SAFETY: `buffer.data` is not null, and the caller promises the buffer
            // came from `Buffer::new` untouched and is freed once, so its pointer,
            // length and capacity are those of a `Vec<u8>` nobody else owns.
            drop(unsafe { Vec::from_raw_parts(buffer.data, buffer.len, buffer.capacity) });
        }
    })
}

/// The crate's version, as `MAJOR.MINOR.PATCH`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version() -> Slice {
    crate::ffi::Guard::run(move || {
        Slice::text(env!("CARGO_PKG_VERSION"))
    })
}

/// A raw pointer wrapped so a spawned task may carry it.
///
/// For a pointer this library does not own — a callback's `context`. The C
/// caller already promised, by handing the pointer to a server that reaches
/// it from many threads, that this is sound. A pointer this library does own
/// travels as an [`Owned`] instead, so it is freed if it never arrives.
pub struct SendPtr<T: ?Sized>(pub *mut T);

// SAFETY: moving a pointer to another thread reads nothing through it; whoever
// dereferences it there does so in `unsafe` code that answers for it, and the
// one pointer carried this way is the C caller's `context`, which it promised
// may be reached from any thread.
unsafe impl<T: ?Sized> Send for SendPtr<T> {}

/// A boxed value on its way to or from C, freed if nobody takes it.
///
/// Every handle this library hands out is a [`Box`] turned into a raw
/// pointer, and each `_free` call turns it back with [`Owned::free`]. In
/// between, a handle that has to cross a point where it may be dropped
/// instead of delivered — a closure queued on a blocking thread that a
/// runtime shutting down never runs, or a task waiting for a callback that
/// is dropped under a deadline — is carried as one of these, so dropping it
/// frees the handle rather than leaking it.
pub struct Owned<T>(*mut T);

// SAFETY: an `Owned<T>` is the only owner of its box, as `Box<T>` is, so it may
// cross threads whenever `T` may.
unsafe impl<T: Send> Send for Owned<T> {}

impl<T> Owned<T> {
    /// Boxes `value`.
    pub fn new(value: T) -> Self {
        Self(Box::into_raw(Box::new(value)))
    }

    /// Takes over a handle C handed back; a null handle holds nothing.
    ///
    /// # Safety
    ///
    /// `handle` must either be null or come from `Box::into_raw` and be owned
    /// by no one else.
    pub unsafe fn from_raw(handle: *mut T) -> Self {
        Self(handle)
    }

    /// Hands the handle to C, which then owns it.
    pub fn into_raw(self) -> *mut T {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }

    /// The value, unboxed, or `None` when the handle was null.
    pub fn take(self) -> Option<T> {
        let handle = std::ptr::NonNull::new(self.into_raw())?;
        // SAFETY: the pointer is not null, and an `Owned` only ever holds null
        // or a box from `Box::into_raw` it alone owns; `into_raw` has given
        // that ownership up, so it is taken back once.
        Some(*unsafe { Box::from_raw(handle.as_ptr()) })
    }

    /// Releases a handle `Box::into_raw` handed out, which is what every
    /// `_free` call does. A null handle frees nothing.
    ///
    /// # Safety
    ///
    /// As [`Owned::from_raw`].
    pub unsafe fn free(handle: *mut T) {
        // SAFETY: passed on from this function's own contract, which is
        // `from_raw`'s.
        drop(unsafe { Self::from_raw(handle) });
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: not null, and an `Owned` only ever holds null or a box
            // from `Box::into_raw` it alone owns, which is dropped once, here.
            drop(unsafe { Box::from_raw(self.0) });
        }
    }
}

/// A flag one thread raises to make another thread's blocking call give up.
///
/// A blocking call on a connection holds the connection mutably for as long
/// as it waits, so nothing else may touch the connection meanwhile — closing
/// it included. What may be touched is this, which sits beside the connection
/// in its handle and is only ever reached shared: [`Interrupt::raise`] from
/// one thread wakes [`Interrupt::guard`] in another, which drops the work it
/// was waiting on and reports [`Error::Closed`].
///
/// Once raised it stays raised, so every later guarded call fails at once.
/// Work that was dropped partway may have left the connection's framing
/// mid-message, so an interrupted connection is fit only to be closed and
/// freed.
///
/// [`Error::Closed`]: crate::errors::Error::Closed
#[derive(Default)]
pub struct Interrupt {
    /// Whether the flag has been raised.
    raised: std::sync::atomic::AtomicBool,
    /// What a guarded call waits on alongside its work.
    waiters: tokio::sync::Notify,
}

impl Interrupt {
    /// A flag that has not been raised.
    pub fn new() -> Self {
        Self::default()
    }

    /// Raises the flag, waking every guarded call that is waiting.
    pub fn raise(&self) {
        self.raised.store(true, std::sync::atomic::Ordering::SeqCst);
        self.waiters.notify_waiters();
    }

    /// Whether the flag has been raised.
    pub fn raised(&self) -> bool {
        self.raised.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Runs `work` until it finishes or the flag is raised, whichever is
    /// first.
    ///
    /// The wait is registered before the flag is read, so a raise that lands
    /// between the two is not missed.
    pub async fn guard<T>(&self, work: impl std::future::Future<Output = Result<T, crate::errors::Error>>) -> Result<T, crate::errors::Error> {
        let notified = self.waiters.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if self.raised() {
            return Err(crate::errors::Error::Closed);
        }

        tokio::select! {
            biased;
            _ = notified => Err(crate::errors::Error::Closed),
            result = work => result,
        }
    }
}

/// Running the body of an `extern "C"` function so that no panic leaves it.
///
/// See the module documentation. The library is built to unwind (the
/// default `panic` strategy); a build with `panic = "abort"` aborts at the
/// panic itself, before anything here could answer for it.
pub struct Guard;

/// What a call answers in place of a result when it panicked: what it would
/// answer for an absent argument, as far as the return type can say it.
pub trait Fallback {
    /// The answer.
    fn fallback() -> Self;
}

/// A blocking call made where it cannot wait: on a thread that is already
/// driving asynchronous work, such as one of a runtime's workers.
///
/// Raised by [`Runtime::block_on`] as a panic payload, and answered by
/// [`Guard::status`] with [`Status::Runtime`] rather than [`Status::Panic`]:
/// it is the caller's mistake, not the library's.
#[derive(Debug, Clone, Copy)]
pub struct InsideRuntime;

impl InsideRuntime {
    /// What the failure says.
    pub const MESSAGE: &'static str = "a blocking call was made on a thread that is driving asynchronous work, where it cannot wait; make it from another thread";
}

impl Guard {
    /// Runs `body`, answering [`Fallback::fallback`] if it panics.
    pub fn run<R: Fallback>(body: impl FnOnce() -> R) -> R {
        // AssertUnwindSafe: what a panic may have left half-changed is the
        // handles the call was given, and the module documentation tells the
        // caller they are then fit only to be freed.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or_else(|_| R::fallback())
    }

    /// Runs the body of a call that reports its failures through `error`,
    /// answering [`Status::Panic`] — or [`Status::Runtime`] for
    /// [`InsideRuntime`] — with the panic's message if it panics.
    pub fn status(mut error: Option<&mut MaybeUninit<*mut errors::ErrorHandle>>, body: impl FnOnce(Option<&mut MaybeUninit<*mut errors::ErrorHandle>>) -> Status) -> Status {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(error.as_deref_mut())));

        match outcome {
            Ok(status) => status,
            Err(payload) if payload.is::<InsideRuntime>() => errors::ErrorHandle::refuse_with(error, Status::Runtime, InsideRuntime::MESSAGE),
            Err(payload) => errors::ErrorHandle::refuse_with(error, Status::Panic, &Self::message(payload.as_ref())),
        }
    }

    /// What a panic said, from its payload: the text `panic!` was given, or
    /// a fixed description when it carried something else.
    pub fn message(payload: &(dyn std::any::Any + Send)) -> String {
        let said = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str));
        format!("the library panicked: {}", said.unwrap_or("no message"))
    }
}

/// A future that catches a panic raised while it is polled, so it comes
/// back as a value rather than unwinding through whatever polls it.
pub struct CatchUnwind<F>(pub F);

impl<F: std::future::Future> std::future::Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(self: std::pin::Pin<&mut Self>, context: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        // SAFETY: the inner future is never moved out of the pin: it is only
        // reached through this projection, and `CatchUnwind` has no `Drop`
        // or `Unpin` of its own that could move it.
        let inner = unsafe { self.map_unchecked_mut(|this| &mut this.0) };

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(context))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(value)) => std::task::Poll::Ready(Ok(value)),
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        }
    }
}

macro_rules! fallback {
    ($value:expr => $($kind:ty),+ $(,)?) => {
        $(impl Fallback for $kind {
            fn fallback() -> Self {
                $value
            }
        })+
    };
}

fallback!(() => ());
fallback!(false => bool);
fallback!(0 => u8, u16, u32, u64, usize);
fallback!(-1 => i32, i64, isize);
fallback!(0.0 => f32, f64);
fallback!(Status::Panic => Status);
fallback!(Slice::ABSENT => Slice);
fallback!(Buffer::EMPTY => Buffer);
fallback!(crate::types::Version::V1_1 => crate::types::Version);
fallback!(types::TransportKind::Stream => types::TransportKind);
fallback!(types::HeaderCase::Title => types::HeaderCase);
fallback!(types::BodyKind::None => types::BodyKind);
fallback!(tls::Format::DER => tls::Format);
fallback!(versions::h1::BodyKind::None => versions::h1::BodyKind);
fallback!(versions::h2::Kind::Data => versions::h2::Kind);
fallback!(versions::h3::FrameKind::Data => versions::h3::FrameKind);
fallback!(versions::h3::Kind::Control => versions::h3::Kind);
fallback!(codecs::qpack::EncoderInstructionKind::SetDynamicTableCapacity => codecs::qpack::EncoderInstructionKind);
fallback!(codecs::qpack::DecoderInstructionKind::SectionAcknowledgment => codecs::qpack::DecoderInstructionKind);

impl<T> Fallback for *mut T {
    fn fallback() -> Self {
        std::ptr::null_mut()
    }
}

impl<T> Fallback for *const T {
    fn fallback() -> Self {
        std::ptr::null()
    }
}

/// Plain C structs, answered all zero.
macro_rules! fallback_zeroed {
    ($($kind:ty),+ $(,)?) => {
        $(impl Fallback for $kind {
            fn fallback() -> Self {
                // SAFETY: every field of the struct is an integer, a float, a
                // bool, a raw pointer, or a struct of those (each listed
                // here), and all zero is a valid value of every one: zero,
                // false, null.
                unsafe { std::mem::zeroed() }
            }
        })+
    };
}

fallback_zeroed!(
    types::Limits,
    websocket::WebSocketLimits,
    hsts::HSTSPolicy,
    tls::TLSConfig,
    tls::Security,
    codecs::huffman::Symbol,
    codecs::compression::EncoderSettings,
    versions::h1::H1Limits,
    priority::Priority,
    versions::h2::H2Limits,
    versions::h2::H2Settings,
    versions::h2::Parameter,
    versions::h3::H3Limits,
    versions::h3::H3Settings,
    versions::h3::Parameter,
    api::client::ClientLimits,
    api::client::ClientConfig,
    api::client::RequestOptions,
    api::server::HandlerCallbacks,
    api::server::ServerLimits,
    api::server::ServerConfig,
    api::gate::Rate,
);

/// The runtime the blocking calls in this module drive.
///
/// The crate's own surface is async; every FFI call that has to wait runs on
/// one of these. It is multi-threaded, so work a call leaves running — the
/// accept loops [`api::server::soyokaze_server_serve`] starts, most of all —
/// keeps running after that call returns.
///
/// Every call that runs on one takes it through a const pointer, since it is
/// only ever reached shared: any number of calls, from any threads, may use
/// one runtime at once. Only [`soyokaze_runtime_free`] must have it to itself.
///
/// Beside the runtime are the slots its callbacks take, shared by every
/// server served on it.
pub struct Runtime(pub tokio::runtime::Runtime, pub std::sync::Arc<CallbackSlots>);

/// Which of a runtime's blocking threads callbacks may hold.
///
/// A callback holds a blocking thread until it returns, and the same threads
/// read files and resolve names. Left to take every one, callbacks would
/// stop both, and those that wait for a file or a name themselves would then
/// wait on each other. So a callback takes a slot before it is queued, there
/// are fewer slots than threads ([`CallbackSlots::RESERVED`]), and one that
/// finds none free waits for its turn rather than failing.
///
/// The slots are counted for each runtime apart, as the threads are: the
/// workers of a cluster share one of these, and each has a runtime of its
/// own.
pub struct CallbackSlots {
    limit: usize,
    runtimes: std::sync::Mutex<std::collections::HashMap<tokio::runtime::Id, std::sync::Arc<tokio::sync::Semaphore>>>,
}

impl CallbackSlots {
    /// The most blocking threads a runtime starts unless told otherwise,
    /// which is also what Tokio takes.
    pub const BLOCKING_THREADS: usize = 512;

    /// The share of the blocking threads kept from callbacks: one in this
    /// many, and at least one.
    pub const RESERVED: usize = 8;

    /// The number of blocking threads a C `blocking_threads` stands for: zero
    /// takes [`CallbackSlots::BLOCKING_THREADS`], and one is taken as two,
    /// since a callback and the file it waits for need a thread each.
    pub fn threads(blocking_threads: u32) -> usize {
        match blocking_threads {
            0 => Self::BLOCKING_THREADS,
            count => (count as usize).max(2),
        }
    }

    /// The slots of runtimes with `threads` blocking threads each.
    pub fn new(threads: usize) -> std::sync::Arc<Self> {
        let reserved = (threads / Self::RESERVED).max(1);
        std::sync::Arc::new(Self { limit: threads.saturating_sub(reserved).max(1), runtimes: std::sync::Mutex::default() })
    }

    /// How many callbacks may hold a thread of one runtime at once.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Waits for a slot on the runtime this is awaited on, held until what
    /// it returns is dropped.
    pub async fn acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let slots = {
            let mut runtimes = crate::helpers::sync::Lock::on(&self.runtimes);
            let slots = runtimes.entry(tokio::runtime::Handle::current().id()).or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(self.limit)));
            std::sync::Arc::clone(slots)
        };

        // Only a closed semaphore has none to give, and nothing closes these.
        slots.acquire_owned().await.ok()
    }
}

impl Runtime {
    /// Runs `future` to completion on this runtime, blocking the calling
    /// thread, as [`tokio::runtime::Runtime::block_on`] does.
    ///
    /// The one difference is what happens when the call is made where it
    /// cannot block: on a thread that is already driving asynchronous work.
    /// Tokio panics there; this raises [`InsideRuntime`] instead, which
    /// [`Guard`] reports as [`Status::Runtime`] — the caller's mistake —
    /// rather than as a panic of the library's. A panic of `future`'s own goes
    /// on as the panic it is.
    pub fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        Self::block(|caught| self.0.block_on(caught), future)
    }

    /// [`Runtime::block_on`] through a handle to a runtime.
    pub fn block_on_handle<F: std::future::Future>(handle: &tokio::runtime::Handle, future: F) -> F::Output {
        Self::block(|caught| handle.block_on(caught), future)
    }

    /// Blocks on `future` with `block`, telling a panic of `future`'s apart
    /// from one `block` raises before it ever polls it.
    fn block<F: std::future::Future>(block: impl FnOnce(CatchUnwind<F>) -> std::thread::Result<F::Output>, future: F) -> F::Output {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| block(CatchUnwind(future)))) {
            Ok(Ok(output)) => output,
            Ok(Err(payload)) => std::panic::resume_unwind(payload),
            Err(_) => std::panic::resume_unwind(Box::new(InsideRuntime)),
        }
    }
}

/// Builds a [`Runtime`] with `workers` threads, or one thread per core when
/// `workers` is zero.
///
/// Returns null when the runtime cannot be built.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_runtime_new(workers: u32) -> *mut Runtime {
    crate::ffi::Guard::run(move || {
        soyokaze_runtime_new_with(workers, 0)
    })
}

/// [`soyokaze_runtime_new`] with at most `blocking_threads` threads for work
/// that blocks: a server's callbacks, each of which holds one until it
/// returns, and the reading of files and resolving of names.
///
/// Zero takes [`CallbackSlots::BLOCKING_THREADS`], 512, and one is taken as
/// two. One in eight, and at least one, is kept from callbacks; past the rest
/// a callback waits until another returns. Threads are started as they are
/// needed and let go when idle, so a high ceiling costs nothing until it is
/// reached.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_runtime_new_with(workers: u32, blocking_threads: u32) -> *mut Runtime {
    crate::ffi::Guard::run(move || {
        let threads = CallbackSlots::threads(blocking_threads);
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.enable_all();
        builder.max_blocking_threads(threads);

        if workers > 0 {
            builder.worker_threads(workers as usize);
        }

        match builder.build() {
            Ok(runtime) => Box::into_raw(Box::new(Runtime(runtime, CallbackSlots::new(threads)))),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Releases a [`Runtime`], waiting for the work still on it to finish.
///
/// Released from a thread that is inside a runtime — one of its own workers
/// or blocking threads, or another runtime's — it cannot wait: waiting there
/// is refused by tokio, or would wait on the very thread doing the waiting.
/// It is then shut down without waiting
/// ([`tokio::runtime::Runtime::shutdown_background`]): its work is dropped
/// where it stands rather than finished.
///
/// # Safety
///
/// `runtime` must come from [`soyokaze_runtime_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_runtime_free(runtime: *mut Runtime) {
    crate::ffi::Guard::run(move || {
        // SAFETY: the caller promises `runtime` is null or a live handle from
        // `Box::into_raw` that nobody else owns.
        let Some(runtime) = (unsafe { Owned::from_raw(runtime) }).take() else {
            return;
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            runtime.0.shutdown_background();
        } else {
            drop(runtime);
        }
    })
}
