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
//! [`tls`] the identities and Encrypted Client Hello, [`api`] the two entry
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

pub mod types;
pub mod errors;
pub mod cookies;
pub mod hsts;
pub mod responses;
pub mod finalizer;
pub mod websocket;
pub mod tls;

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
    pub mod text;
    pub mod sha1;
    pub mod sync;
}

pub use errors::Status;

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

    /// A view of `text`, or [`Slice::ABSENT`] when there is none.
    pub fn maybe(text: Option<&str>) -> Self {
        match text {
            Some(text) => Self::text(text),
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
    if !buffer.data.is_null() {
        // SAFETY: `buffer.data` is not null, and the caller promises the buffer
        // came from `Buffer::new` untouched and is freed once, so its pointer,
        // length and capacity are those of a `Vec<u8>` nobody else owns.
        drop(unsafe { Vec::from_raw_parts(buffer.data, buffer.len, buffer.capacity) });
    }
}

/// The crate's version, as `MAJOR.MINOR.PATCH`.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_version() -> Slice {
    Slice::text(env!("CARGO_PKG_VERSION"))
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
pub struct Runtime(pub tokio::runtime::Runtime);

/// Builds a [`Runtime`] with `workers` threads, or one thread per core when
/// `workers` is zero.
///
/// Returns null when the runtime cannot be built.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_runtime_new(workers: u32) -> *mut Runtime {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();

    if workers > 0 {
        builder.worker_threads(workers as usize);
    }

    match builder.build() {
        Ok(runtime) => Box::into_raw(Box::new(Runtime(runtime))),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Releases a [`Runtime`], waiting for the work still on it to finish.
///
/// # Safety
///
/// `runtime` must come from [`soyokaze_runtime_new`] and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_runtime_free(runtime: *mut Runtime) {
    // SAFETY: the caller promises `runtime` is null or a live handle from
    // `Box::into_raw` that nobody else owns.
    unsafe { Owned::free(runtime) }
}
