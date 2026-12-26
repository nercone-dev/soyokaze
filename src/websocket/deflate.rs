//! permessage-deflate (RFC 7692): WebSocket messages compressed with DEFLATE.
//!
//! [`DeflateParameters`] is what an offer or a response says,
//! [`Deflate`] is what the two ends settled on and how this end negotiates
//! it, and [`MessageDeflater`] and [`MessageInflater`] are the codec, one
//! message at a time.
//!
//! The codec is `flate2`'s own Rust DEFLATE, which always uses the full
//! 32 KiB window. That decides two rules of the negotiation: this end never
//! offers `client_max_window_bits` (so the server can never ask it to
//! compress with a smaller window), and a server declines an offer whose
//! `server_max_window_bits` is below 15 rather than accept a window it
//! cannot keep to (RFC 7692 §7.1.2.1). Decompressing takes any window up to
//! 32 KiB, so neither limits what is accepted.
//!
//! Decompressed messages are held to the same ceiling as any other
//! ([`WebSocketLimits::max_message_size`]), counted as they are inflated,
//! so a small message cannot grow into a large one in memory.
//!
//! [`WebSocketLimits::max_message_size`]: super::WebSocketLimits::max_message_size

use super::extension::Extension;
use crate::types::Headers;
use crate::versions::common::Error;

/// The extension's name in `Sec-WebSocket-Extensions`.
pub const NAME: &str = "permessage-deflate";

/// The four octets a sync flush ends with, which a sender takes off each
/// message and a receiver puts back (RFC 7692 §7.2.1, §7.2.2).
pub const TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// The `RSV1` bit, which this extension calls "Per-Message Compressed"
/// (RFC 7692 §6), as it sits in a frame's first octet.
pub const COMPRESSED: u8 = 0x40;

/// The window this end compresses with, as a base-2 logarithm: the 32 KiB
/// RFC 7692 §7.2.1 allows at most, and the only one the codec has.
pub const WINDOW_BITS: u8 = 15;

/// The parameters one offer or response carries (RFC 7692 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeflateParameters {
    /// `server_no_context_takeover`: the server starts every message with an
    /// empty window.
    pub server_no_context_takeover: bool,
    /// `client_no_context_takeover`: the client does, or (in an offer) is
    /// willing to.
    pub client_no_context_takeover: bool,
    /// `server_max_window_bits`: the largest window the server compresses
    /// with.
    pub server_max_window_bits: Option<u8>,
    /// `client_max_window_bits`: present with no value in an offer that only
    /// says the client could take a limit, and with one where there is a
    /// limit.
    pub client_max_window_bits: Option<Option<u8>>,
}

impl DeflateParameters {
    /// Reads the parameters of one `permessage-deflate` element.
    ///
    /// Returns `None` for what RFC 7692 §7 has a server decline and a client
    /// fail on: a parameter it does not define, one repeated, or a value
    /// that is not valid.
    pub fn parse(params: &[(String, Option<String>)]) -> Option<Self> {
        let mut parsed = Self::default();
        let mut seen = [false; 4];

        for (name, value) in params {
            let index = match name.to_ascii_lowercase().as_str() {
                "server_no_context_takeover" => {
                    parsed.server_no_context_takeover = value.is_none().then_some(true)?;
                    0
                }
                "client_no_context_takeover" => {
                    parsed.client_no_context_takeover = value.is_none().then_some(true)?;
                    1
                }
                "server_max_window_bits" => {
                    parsed.server_max_window_bits = Some(Self::window_bits(value.as_deref()?)?);
                    2
                }
                "client_max_window_bits" => {
                    parsed.client_max_window_bits = Some(match value {
                        Some(value) => Some(Self::window_bits(value)?),
                        None => None,
                    });
                    3
                }
                _ => return None,
            };

            if std::mem::replace(&mut seen[index], true) {
                return None;
            }
        }

        Some(parsed)
    }

    /// A window size as RFC 7692 §7.1.2.1 writes it: a decimal integer from
    /// 8 to 15 with no leading zero.
    pub fn window_bits(value: &str) -> Option<u8> {
        if value.starts_with('0') || value.is_empty() || value.len() > 2 || !value.bytes().all(|octet| octet.is_ascii_digit()) {
            return None;
        }

        value.parse().ok().filter(|bits| (8..=15).contains(bits))
    }

    /// The element these parameters make, named [`NAME`].
    pub fn extension(&self) -> Extension {
        let mut extension = Extension::new(NAME);
        if self.server_no_context_takeover {
            extension = extension.with("server_no_context_takeover", None);
        }
        if self.client_no_context_takeover {
            extension = extension.with("client_no_context_takeover", None);
        }
        if let Some(bits) = self.server_max_window_bits {
            extension = extension.with("server_max_window_bits", Some(bits.to_string()));
        }
        if let Some(bits) = self.client_max_window_bits {
            extension = extension.with("client_max_window_bits", bits.map(|bits| bits.to_string()));
        }
        extension
    }
}

/// What this end asks of permessage-deflate before anything is negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeflateConfig {
    /// The DEFLATE level messages are compressed at, 0 (stored) to 9.
    pub level: u32,
    /// Whether this end gives up the window between messages, in both
    /// directions: it compresses each message from an empty window, and
    /// asks the peer to do the same, so that neither codec's state outlives
    /// a message. Costs compression ratio, saves the memory the two windows
    /// hold for as long as the connection is open.
    pub no_context_takeover: bool,
}

/// What both ends agreed on, as this end sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deflate {
    /// The level this end compresses at.
    pub level: u32,
    /// Whether this end starts every message it sends from an empty window.
    pub local_no_context_takeover: bool,
    /// Whether the peer does, so that this end may forget the window it
    /// decompresses with once a message is done.
    pub peer_no_context_takeover: bool,
}

impl Deflate {
    /// Whether this build can compress at all (the `deflate` feature).
    pub fn available() -> bool {
        cfg!(feature = "deflate")
    }

    /// The `Sec-WebSocket-Extensions` a client offers, most preferred first.
    ///
    /// Without [`DeflateConfig::no_context_takeover`] a plain offer. With it,
    /// an offer that asks the server to give up its window too, followed by
    /// one that does not, for a server that will not (RFC 7692 §7.1.3 shows
    /// the same fallback). Neither offers `client_max_window_bits`, which
    /// would let the server ask for a window this end does not have.
    pub fn offer(config: &DeflateConfig) -> String {
        let mut offers = Vec::with_capacity(2);
        if config.no_context_takeover {
            offers.push(DeflateParameters { server_no_context_takeover: true, client_no_context_takeover: true, ..DeflateParameters::default() }.extension());
            offers.push(DeflateParameters { client_no_context_takeover: true, ..DeflateParameters::default() }.extension());
        } else {
            offers.push(DeflateParameters::default().extension());
        }

        Extension::write_list(&offers)
    }

    /// The offer a server takes from a handshake request, and the
    /// `Sec-WebSocket-Extensions` value that accepts it, or `None` when it
    /// accepts none.
    ///
    /// The first `permessage-deflate` offer that is valid and that this end
    /// can keep to wins (RFC 7692 §5 recommends the client's order); an offer
    /// that is not is declined and the next is tried. A field that breaks the
    /// grammar of RFC 6455 §9.1 is declined as a whole: a server cannot fail
    /// the client's connection, and going on without compression is safe.
    pub fn accept(request: &Headers, config: &DeflateConfig) -> Option<(Self, String)> {
        if !Self::available() {
            return None;
        }

        let offers = Extension::parse_list(request.get_all_bytes("sec-websocket-extensions"))?;

        offers.iter().filter(|offer| offer.name.eq_ignore_ascii_case(NAME)).find_map(|offer| {
            let offered = DeflateParameters::parse(&offer.params)?;

            // A smaller window than this end's codec has cannot be kept to.
            if offered.server_max_window_bits.is_some_and(|bits| bits < WINDOW_BITS) {
                return None;
            }

            // `client_no_context_takeover` in an offer says the client is
            // willing; putting it in the answer makes it binding, which lets
            // this end forget its window between messages.
            let answer = DeflateParameters {
                server_no_context_takeover: offered.server_no_context_takeover || config.no_context_takeover,
                client_no_context_takeover: offered.client_no_context_takeover || config.no_context_takeover,
                server_max_window_bits: offered.server_max_window_bits,
                client_max_window_bits: None,
            };

            let agreed = Self {
                level: config.level,
                local_no_context_takeover: answer.server_no_context_takeover,
                peer_no_context_takeover: answer.client_no_context_takeover,
            };

            Some((agreed, Extension::write_list(&[answer.extension()])))
        })
    }

    /// Checks a server's answer against what this end offered (`None` when
    /// it offered nothing), and returns what was agreed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for what RFC 6455 §9.1 and RFC 7692 §5
    /// and §7 have a client fail the connection on: an extension when none
    /// was offered, one that was not offered, more than one, a field
    /// repeated (RFC 6455 §11.3.2), a field that breaks the grammar, or
    /// parameters that are not valid or that answer something not offered.
    pub fn accepted(response: &Headers, config: Option<&DeflateConfig>) -> Result<Option<Self>, Error> {
        let mut values = response.get_all_bytes("sec-websocket-extensions");
        let Some(value) = values.next() else {
            return Ok(None);
        };

        let refuse = |why: &str| Err(Error::Protocol(format!("the server's Sec-WebSocket-Extensions {why}")));

        let Some(config) = config.filter(|_| Self::available()) else {
            return refuse("selects an extension that was not offered");
        };

        if values.next().is_some() {
            return refuse("appears more than once");
        }

        let Some(list) = Extension::parse_list([value]) else {
            return refuse("is malformed");
        };

        let [selected] = list.as_slice() else {
            return refuse("does not select exactly one extension");
        };

        if !selected.name.eq_ignore_ascii_case(NAME) {
            return refuse("selects an extension that was not offered");
        }

        let Some(answer) = DeflateParameters::parse(&selected.params) else {
            return refuse("carries permessage-deflate parameters that are not valid");
        };

        // RFC 7692 §7.1.2.2: not in the answer to an offer that lacked it,
        // and this end never offers it.
        if answer.client_max_window_bits.is_some() {
            return refuse("limits a window that was not offered to be limited");
        }

        Ok(Some(Self {
            level: config.level,
            local_no_context_takeover: answer.client_no_context_takeover || config.no_context_takeover,
            peer_no_context_takeover: answer.server_no_context_takeover,
        }))
    }
}

/// Compresses the messages one end sends (RFC 7692 §7.2.1).
///
/// With the window kept between messages the compressor is held for the
/// life of the connection; without it, it is let go once each message is
/// done, so an idle connection holds none.
pub struct MessageDeflater {
    level: u32,
    no_context_takeover: bool,
    #[cfg(feature = "deflate")]
    stream: Option<flate2::Compress>,
}

impl MessageDeflater {
    /// A compressor at `level`, giving up its window after every message
    /// when `no_context_takeover` is set.
    pub fn new(level: u32, no_context_takeover: bool) -> Self {
        Self {
            level: level.min(9),
            no_context_takeover,
            #[cfg(feature = "deflate")]
            stream: None,
        }
    }

    /// The compressor the agreed settings call for.
    pub fn agreed(deflate: &Deflate) -> Self {
        Self::new(deflate.level, deflate.local_no_context_takeover)
    }

    /// Compresses one whole message into the payload its frame carries: the
    /// DEFLATE data flushed to a byte boundary, with the four octets of
    /// [`TAIL`] taken off the end, or the single empty block `0x00` for a
    /// message that compressed to nothing (RFC 7692 §7.2.3.6).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when this build has no DEFLATE (the
    /// `deflate` feature), and [`Error::Protocol`] if the compressor fails.
    pub fn compress(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        #[cfg(not(feature = "deflate"))]
        {
            let _ = input;
            Err(Error::Invalid("permessage-deflate needs the deflate feature".into()))
        }

        #[cfg(feature = "deflate")]
        {
            let level = flate2::Compression::new(self.level);
            let stream = self.stream.get_or_insert_with(|| flate2::Compress::new(level, false));

            let fail = |error: flate2::CompressError| Error::Protocol(format!("permessage-deflate: {error}"));

            let mut out = Vec::with_capacity(input.len() / 2 + 64);
            let mut used = 0;
            // Whether the last call ran out of room. The call after one that
            // did may only hand over what the compressor held back and stop
            // there, short of the flush (miniz_oxide does), so the room it
            // leaves proves nothing.
            let mut filled = false;
            loop {
                if out.len() == out.capacity() {
                    out.reserve(out.capacity().max(64));
                }

                let before = stream.total_in();
                stream.compress_vec(&input[used..], &mut out, flate2::FlushCompress::Sync).map_err(fail)?;
                used += (stream.total_in() - before) as usize;

                // A sync flush is complete once all the input is in and the
                // compressor stopped with room to spare twice in a row. A
                // call more than needed adds at most an empty block, which
                // ends with the same four octets.
                let full = out.len() == out.capacity();
                if used == input.len() && !full && !filled {
                    break;
                }
                filled = full;
            }

            if self.no_context_takeover {
                self.stream = None;
            }

            if !out.ends_with(&TAIL) {
                return Err(Error::Protocol("permessage-deflate: the compressor did not flush".into()));
            }
            out.truncate(out.len() - TAIL.len());

            if out.is_empty() {
                out.push(0x00);
            }
            Ok(out)
        }
    }
}

impl std::fmt::Debug for MessageDeflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageDeflater").field("level", &self.level).field("no_context_takeover", &self.no_context_takeover).finish_non_exhaustive()
    }
}

/// Decompresses the messages one end receives (RFC 7692 §7.2.2), a frame
/// at a time, never producing more than it is allowed to.
///
/// The window is held across messages unless the peer agreed to give up
/// its own, in which case it is let go once each message is done. It is
/// held across a DEFLATE block with `BFINAL` set as well: the stream that
/// follows one starts with the window the last one left (RFC 7692 §7.2.2
/// keeps "the LZ77 sliding window" of the last message, whatever blocks
/// ended it).
pub struct MessageInflater {
    no_context_takeover: bool,
    #[cfg(feature = "deflate")]
    stream: Option<flate2::Decompress>,
    /// The last [`MessageInflater::WINDOW`] octets decompressed (at most
    /// twice that between trims): what a stream begun after a `BFINAL`
    /// block may refer back to.
    #[cfg(feature = "deflate")]
    history: Vec<u8>,
    /// How many streams a `BFINAL` block has ended in the message being
    /// decompressed, and how many octets it has taken in and produced.
    #[cfg(feature = "deflate")]
    restarts: u64,
    #[cfg(feature = "deflate")]
    handled: u64,
}

impl MessageInflater {
    /// The farthest back a DEFLATE back-reference reaches: 32 KiB
    /// (RFC 1951 §2, §3.2.5), and so the most of the window a restarted
    /// stream needs.
    pub const WINDOW: usize = 32 * 1024;
    /// The least room a frame is decompressed into.
    #[cfg(feature = "deflate")]
    const SMALLEST: usize = 64;

    /// How many streams a message may end with `BFINAL` blocks whatever its
    /// size. RFC 7692 §7.2.3.4 sets no limit; a sender ends one, or one for
    /// each part it wrote the message in.
    pub const RESTARTS: u64 = 16;
    /// How many octets of a message, compressed and decompressed together,
    /// allow it to end one stream more. Each restart replays up to
    /// [`MessageInflater::WINDOW`] octets, so this holds the replaying to 32
    /// octets for each octet the message is worth.
    pub const RESTART_COST: u64 = 1024;

    /// A decompressor, forgetting its window after every message when
    /// `no_context_takeover` is set (the peer does too).
    pub fn new(no_context_takeover: bool) -> Self {
        Self {
            no_context_takeover,
            #[cfg(feature = "deflate")]
            stream: None,
            #[cfg(feature = "deflate")]
            history: Vec::new(),
            #[cfg(feature = "deflate")]
            restarts: 0,
            #[cfg(feature = "deflate")]
            handled: 0,
        }
    }

    /// The decompressor the agreed settings call for.
    pub fn agreed(deflate: &Deflate) -> Self {
        Self::new(deflate.peer_no_context_takeover)
    }

    /// Decompresses the payload of one frame of a compressed message, the
    /// four octets of [`TAIL`] put back after the frame that ends it (`ends`).
    ///
    /// A DEFLATE block with `BFINAL` set ends the stream it is in; what
    /// follows it, in this message or the next, begins a new one
    /// (RFC 7692 §7.2.3.4) that may still refer back into the window.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] once the output would pass `max` octets, or
    /// when the message ends more streams than [`MessageInflater::RESTARTS`]
    /// and [`MessageInflater::RESTART_COST`] allow one of its size,
    /// [`Error::Protocol`] for data that is not DEFLATE, and
    /// [`Error::Invalid`] when this build has no DEFLATE (the `deflate`
    /// feature).
    pub fn inflate(&mut self, input: &[u8], ends: bool, max: u64) -> Result<Vec<u8>, Error> {
        #[cfg(not(feature = "deflate"))]
        {
            let _ = (input, ends, max);
            Err(Error::Invalid("permessage-deflate needs the deflate feature".into()))
        }

        #[cfg(feature = "deflate")]
        {
            let mut stream = self.stream.take().unwrap_or_else(|| flate2::Decompress::new(false));
            // A few times the input skips most of the growing without giving
            // a short message much more room than it needs, which it keeps
            // for as long as the application holds on to it.
            let guess = input.len().saturating_mul(4).clamp(Self::SMALLEST, crate::codecs::compression::Compression::BUFFER);
            let mut out = Vec::with_capacity(usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX).min(guess));

            let tail: &[u8] = if ends { &TAIL } else { &[] };
            for piece in [input, tail] {
                self.feed(&mut stream, piece, max, &mut out)?;
            }

            if ends {
                (self.restarts, self.handled) = (0, 0);
            }

            if ends && self.no_context_takeover {
                self.history = Vec::new();
                return Ok(out);
            }

            self.remember(&out);
            self.stream = Some(stream);
            Ok(out)
        }
    }

    /// Adds `out`, just decompressed, to the window kept for a restarted
    /// stream, keeping the last [`MessageInflater::WINDOW`] octets.
    #[cfg(feature = "deflate")]
    fn remember(&mut self, out: &[u8]) {
        self.history.extend_from_slice(&out[out.len().saturating_sub(Self::WINDOW)..]);
        // Trimmed only once it doubles, so each octet is moved at most once.
        if self.history.len() > 2 * Self::WINDOW {
            self.history.drain(..self.history.len() - Self::WINDOW);
        }
    }

    /// Runs `input` through `stream` into `out`, which may grow to `max`.
    ///
    /// The streams `BFINAL` blocks end are counted across the message and
    /// held to what its size allows ([`MessageInflater::RESTARTS`],
    /// [`MessageInflater::RESTART_COST`]): restarting costs a reset and
    /// replaying the window, work a peer could otherwise ask for without end
    /// with two-octet empty streams that inflate to nothing. They are not
    /// charged against `max`, which is what a message may inflate to: one
    /// that inflates to exactly that is allowed however its blocks end.
    #[cfg(feature = "deflate")]
    fn feed(&mut self, stream: &mut flate2::Decompress, input: &[u8], max: u64, out: &mut Vec<u8>) -> Result<(), Error> {
        let too_large = || Error::Limit(format!("a decompressed message exceeds {max} octets"));
        let mut used = 0;

        loop {
            if out.len() == out.capacity() {
                if out.len() as u64 > max {
                    return Err(too_large());
                }
                // Room for at most one octet past the ceiling, which is how
                // passing it is noticed.
                let room = (max - out.len() as u64).saturating_add(1);
                out.reserve(usize::try_from(room).unwrap_or(usize::MAX).min(out.capacity().max(Self::SMALLEST)));
            }

            let (taken, made) = (stream.total_in(), stream.total_out());
            let status = stream
                .decompress_vec(&input[used..], out, flate2::FlushDecompress::Sync)
                .map_err(|error| Error::Protocol(format!("permessage-deflate: {error}")))?;
            let (taken, made) = ((stream.total_in() - taken) as usize, stream.total_out() - made);
            used += taken;
            self.handled = self.handled.saturating_add(taken as u64 + made);

            if out.len() as u64 > max {
                return Err(too_large());
            }

            if status == flate2::Status::StreamEnd {
                self.restarts += 1;
                if self.restarts > Self::RESTARTS + self.handled / Self::RESTART_COST {
                    return Err(Error::Limit(format!("a message of {} octets ends {} DEFLATE streams", self.handled, self.restarts)));
                }
                stream.reset(false);
                self.prime(stream, out)?;
                continue;
            }

            if taken == 0 && made == 0 {
                if used < input.len() && out.len() < out.capacity() {
                    return Err(Error::Protocol("permessage-deflate: the compressed data does not decode".into()));
                }
                if used == input.len() && out.len() < out.capacity() {
                    return Ok(());
                }
            }
        }
    }

    /// Gives a freshly reset `stream` the window the one before it left:
    /// the last [`MessageInflater::WINDOW`] octets of what was kept from
    /// earlier frames followed by `out`, this frame's output so far.
    ///
    /// `flate2`'s Rust backend has no `set_dictionary` for a decompressor,
    /// so the window goes in as one non-final stored block (RFC 1951
    /// §3.2.4), whose output is thrown away: decoding it leaves exactly
    /// those octets in the window, as any decoder must.
    #[cfg(feature = "deflate")]
    fn prime(&self, stream: &mut flate2::Decompress, out: &[u8]) -> Result<(), Error> {
        let from_out = out.len().min(Self::WINDOW);
        let from_history = (Self::WINDOW - from_out).min(self.history.len());
        let length = from_history + from_out;
        if length == 0 {
            return Ok(());
        }

        // BFINAL 0 and BTYPE 00 padded to the octet, then LEN and NLEN.
        let length16 = u16::try_from(length).map_err(|_| Error::Invalid("a DEFLATE window longer than a stored block".into()))?;
        let mut block = Vec::with_capacity(5 + length);
        block.push(0x00);
        block.extend_from_slice(&length16.to_le_bytes());
        block.extend_from_slice(&(!length16).to_le_bytes());
        block.extend_from_slice(&self.history[self.history.len() - from_history..]);
        block.extend_from_slice(&out[out.len() - from_out..]);

        let mut discard = Vec::with_capacity(length);
        let mut used = 0;
        while used < block.len() {
            let (taken, made) = (stream.total_in(), discard.len());
            let status = stream
                .decompress_vec(&block[used..], &mut discard, flate2::FlushDecompress::Sync)
                .map_err(|error| Error::Protocol(format!("permessage-deflate: {error}")))?;
            let taken = (stream.total_in() - taken) as usize;
            used += taken;
            if status == flate2::Status::StreamEnd || (taken == 0 && discard.len() == made) {
                return Err(Error::Invalid("permessage-deflate: the window did not carry over".into()));
            }
        }
        match discard.len() == length {
            true => Ok(()),
            false => Err(Error::Invalid("permessage-deflate: the window did not carry over".into())),
        }
    }
}

impl std::fmt::Debug for MessageInflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageInflater").field("no_context_takeover", &self.no_context_takeover).finish_non_exhaustive()
    }
}
