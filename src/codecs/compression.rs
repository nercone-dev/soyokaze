//! The content codings a message body may be carried in.
//!
//! [`Compression`] is both the vocabulary and the codec: the tokens
//! `Content-Encoding` and `Accept-Encoding` are written in, and the encoder
//! and decoder those tokens stand for. [`Coding`] is one entry of such a
//! field, which is how a list of them is read.
//!
//! Nothing here knows what a message is. [`Message::compress`] and
//! [`Message::decompress`] are what put a coding on one, and they are also
//! where the rules about which messages may be coded at all live.
//!
//! [`Message::compress`]: crate::types::Message::compress
//! [`Message::decompress`]: crate::types::Message::decompress

use std::fmt;
#[cfg(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate"))]
use std::io::Write;
use std::str::FromStr;

use bytes::Bytes;

/// A content coding a body may be carried in.
///
/// [`Compression::Auto`] is a choice rather than a coding: it names nothing on
/// the wire and is settled against what the peer said it accepts, just before
/// the body goes out.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// The best coding the peer accepts, settled before the body goes out.
    Auto,
    /// `zstd`, RFC 8878.
    Zstd,
    /// `br`, RFC 7932.
    Brotli,
    /// `gzip`, RFC 1952.
    Gzip,
    /// `deflate`, which is RFC 1950 zlib around RFC 1951 deflate.
    Deflate,
}

impl Compression {
    /// Which codecs this build carries, one bit each: `zstd` 8, `br` 4,
    /// `gzip` 2, `deflate` 1 (the `zstd`, `brotli`, `gzip` and `deflate`
    /// Cargo features).
    const BUILT: usize = (cfg!(feature = "zstd") as usize) << 3
        | (cfg!(feature = "brotli") as usize) << 2
        | (cfg!(feature = "gzip") as usize) << 1
        | cfg!(feature = "deflate") as usize;
    /// [`Compression::CODINGS`] for each value of [`Compression::BUILT`].
    const BUILT_CODINGS: [&'static [Self]; 16] = [
        &[],
        &[Self::Deflate],
        &[Self::Gzip],
        &[Self::Gzip, Self::Deflate],
        &[Self::Brotli],
        &[Self::Brotli, Self::Deflate],
        &[Self::Brotli, Self::Gzip],
        &[Self::Brotli, Self::Gzip, Self::Deflate],
        &[Self::Zstd],
        &[Self::Zstd, Self::Deflate],
        &[Self::Zstd, Self::Gzip],
        &[Self::Zstd, Self::Gzip, Self::Deflate],
        &[Self::Zstd, Self::Brotli],
        &[Self::Zstd, Self::Brotli, Self::Deflate],
        &[Self::Zstd, Self::Brotli, Self::Gzip],
        &[Self::Zstd, Self::Brotli, Self::Gzip, Self::Deflate],
    ];
    /// [`Compression::ACCEPTED`] for each value of [`Compression::BUILT`].
    const BUILT_ACCEPTED: [&'static str; 16] = [
        "",
        "deflate",
        "gzip",
        "gzip, deflate",
        "br",
        "br, deflate",
        "br, gzip",
        "br, gzip, deflate",
        "zstd",
        "zstd, deflate",
        "zstd, gzip",
        "zstd, gzip, deflate",
        "zstd, br",
        "zstd, br, deflate",
        "zstd, br, gzip",
        "zstd, br, gzip, deflate",
    ];

    /// Every coding that names something and that this build can code, in
    /// the order one is preferred over the next.
    ///
    /// All four (`zstd`, `br`, `gzip`, `deflate`) with the default features.
    /// A coding whose feature was left out (see [`Compression::available`])
    /// is missing, and so is never offered or chosen.
    pub const CODINGS: &'static [Self] = Self::BUILT_CODINGS[Self::BUILT];
    /// The number of variants, [`Compression::Auto`] included, whether or not
    /// this build can code them: the length of a table indexed by coding.
    pub const COUNT: usize = 5;
    /// [`Compression::CODINGS`] written as an `Accept-Encoding` field value;
    /// empty when no codec was built in.
    pub const ACCEPTED: &'static str = Self::BUILT_ACCEPTED[Self::BUILT];
    /// The token for a body that was not coded at all.
    pub const IDENTITY: &str = "identity";
    /// The deprecated token RFC 9110 §8.4.1 says must be read as `gzip`.
    pub const GZIP_ALIAS: &str = "x-gzip";

    /// The zstd level bodies are encoded at by default; see
    /// [`EncoderSettings::zstd_level`].
    pub const ZSTD_LEVEL: i32 = 3;
    /// The brotli quality bodies are encoded at by default; see
    /// [`EncoderSettings::brotli_quality`].
    pub const BROTLI_QUALITY: i32 = 5;
    /// The log of the brotli window size bodies are encoded with by default;
    /// see [`EncoderSettings::brotli_window`].
    pub const BROTLI_WINDOW: i32 = 22;
    /// The gzip and deflate level bodies are encoded at by default (zlib's
    /// own default); see [`EncoderSettings::deflate_level`].
    pub const DEFLATE_LEVEL: u32 = 6;
    /// In bytes, the room a streaming codec is given to work in.
    pub const BUFFER: usize = 8192;

    /// Whether this build can code in this coding.
    ///
    /// Each coding's codec is a Cargo feature (`zstd`, `brotli`, `gzip`,
    /// `deflate`, all on by default). A coding left out is still known by
    /// name, so a field naming it is read correctly, but it is never offered
    /// in `Accept-Encoding`, a body arriving in it is handed on as it came
    /// (as one in a coding this crate does not implement is), and asking to
    /// code in it is [`Error::Unavailable`]. [`Compression::Auto`] names no
    /// codec and is always available.
    pub fn available(&self) -> bool {
        match self {
            Self::Auto => true,
            Self::Zstd => cfg!(feature = "zstd"),
            Self::Brotli => cfg!(feature = "brotli"),
            Self::Gzip => cfg!(feature = "gzip"),
            Self::Deflate => cfg!(feature = "deflate"),
        }
    }

    /// The Cargo feature that carries this coding's codec; `None` for
    /// [`Compression::Auto`].
    pub fn feature(&self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Zstd => Some("zstd"),
            Self::Brotli => Some("brotli"),
            Self::Gzip => Some("gzip"),
            Self::Deflate => Some("deflate"),
        }
    }

    /// The coding's token, as `Content-Encoding` spells it.
    ///
    /// [`Compression::Auto`] names no coding and so is empty: it stands for a
    /// choice that has yet to be made, and never appears on the wire.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "",
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
        }
    }

    /// The coding a token names, ignoring case.
    ///
    /// Never answers [`Compression::Auto`], which names nothing. `x-gzip` is
    /// read as `gzip`, as RFC 9110 §8.4.1 says it must be. A token this crate
    /// does not implement — `compress` and `identity` among them — names
    /// nothing here, so a body carried in one is left exactly as it arrived.
    pub fn parse(token: &str) -> Option<Self> {
        let token = token.trim_ascii();

        // The length and the first octet together name at most one candidate,
        // so a token naming no coding of ours is turned away without comparing
        // anything: a field lists several codings and every one of them is
        // looked up here, on every message that carries the field.
        match (token.len(), token.as_bytes().first()?.to_ascii_lowercase()) {
            (2, b'b') => token.eq_ignore_ascii_case(Self::Brotli.as_str()).then_some(Self::Brotli),
            (4, b'g') => token.eq_ignore_ascii_case(Self::Gzip.as_str()).then_some(Self::Gzip),
            (4, b'z') => token.eq_ignore_ascii_case(Self::Zstd.as_str()).then_some(Self::Zstd),
            (6, b'x') => token.eq_ignore_ascii_case(Self::GZIP_ALIAS).then_some(Self::Gzip),
            (7, b'd') => token.eq_ignore_ascii_case(Self::Deflate.as_str()).then_some(Self::Deflate),
            _ => None,
        }
    }

    /// The best coding an `Accept-Encoding` field permits.
    ///
    /// `values` is every `accept-encoding` field the message carries, each of
    /// which may list several codings. A coding at `q=0` is refused, `*` stands
    /// for every coding the field does not name, and among what is left the
    /// first of [`Compression::CODINGS`] wins — quality settles what is
    /// acceptable to the peer, while which of the acceptable ones to send is
    /// this end's own business.
    ///
    /// `None` when nothing is permitted, which is also what an absent field
    /// means. RFC 9110 §12.5.3 would let a sender code anything when the field
    /// is absent, but a peer that asked for nothing is far likelier to be one
    /// that cannot decode than one that did not bother to ask.
    pub fn accepted<'a>(values: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut quality = [None; Self::COUNT];
        let mut wildcard = None;

        // A field at a time and an entry at a time, rather than the two
        // flattened into one iterator: this is walked for every message that
        // carries the field, and the plain loops are what the flattening
        // costs more than.
        for value in values {
            for coding in Coding::list(value) {
                match coding.compression() {
                    Some(compression) => quality[compression as usize] = Some(coding.quality),
                    None if coding.wildcard() => wildcard = Some(coding.quality),
                    None => {}
                }
            }
        }

        let permitted = |coding: &Self| quality[*coding as usize].or(wildcard).unwrap_or(Coding::NONE) > Coding::NONE;
        Self::CODINGS.iter().copied().find(permitted)
    }

    /// The coding a `Content-Encoding` field says the body is already carried in.
    ///
    /// `None` when the field is absent, names only `identity`, names a coding
    /// this crate does not implement (or one this build left out, see
    /// [`Compression::available`]), or names more than one — in each of those
    /// cases the body cannot be decoded and must be handed on as it arrived.
    pub fn applied<'a>(values: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut applied = None;

        for value in values {
            for coding in Coding::list(value) {
                if coding.token.eq_ignore_ascii_case(Self::IDENTITY) {
                    continue;
                }

                if applied.is_some() {
                    return None;
                }

                applied = Some(coding.compression().filter(Self::available)?);
            }
        }

        applied
    }

    /// Whether a `Content-Encoding` field says the body is coded at all.
    ///
    /// Answers yes for a coding this crate does not implement, which is what
    /// makes it the question "is the body still compressed" rather than "can
    /// this crate decode it". `identity` codes nothing and so does not count.
    pub fn encoded<'a>(values: impl Iterator<Item = &'a str>) -> bool {
        for value in values {
            for coding in Coding::list(value) {
                if !coding.token.eq_ignore_ascii_case(Self::IDENTITY) {
                    return true;
                }
            }
        }

        false
    }

    /// The largest zstd window a decoder accepts, as a power of two: 2^23,
    /// the 8 MiB RFC 9659 §3 sets for the `zstd` content coding.
    pub const ZSTD_WINDOW_LOG: u32 = 23;

    /// Whether `input` opens with a zlib header (RFC 1950 §2.2): compression
    /// method 8, a window of at most 32 KiB, and a check value that makes the
    /// first two octets a multiple of 31.
    pub fn zlib_header(input: &[u8]) -> bool {
        match input {
            [cmf, flg, ..] => cmf & 0x0f == 8 && cmf >> 4 <= 7 && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0,
            _ => false,
        }
    }

    /// Encodes `input` in this coding, with the default
    /// [`EncoderSettings`].
    ///
    /// # Errors
    ///
    /// As [`Compression::encode_into`].
    pub fn encode(&self, input: &[u8]) -> Result<Bytes, Error> {
        self.encode_with(input, &EncoderSettings::default())
    }

    /// Encodes `input` in this coding, with `settings`.
    ///
    /// # Errors
    ///
    /// As [`Compression::encode_into`].
    pub fn encode_with(&self, input: &[u8], settings: &EncoderSettings) -> Result<Bytes, Error> {
        let mut out = Vec::with_capacity(input.len() / 2 + Self::BUFFER.min(input.len() + 64));
        self.encode_into_with(input, &mut out, settings)?;
        Ok(Bytes::from(out))
    }

    /// [`Compression::encode`], appending to a buffer the caller owns.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Settled`] for [`Compression::Auto`], which names no
    /// coding to encode in, [`Error::Unavailable`] for a coding this build
    /// left out, and [`Error::Coding`] when the encoder fails.
    pub fn encode_into(&self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        self.encode_into_with(input, out, &EncoderSettings::default())
    }

    /// [`Compression::encode_with`], appending to a buffer the caller owns.
    ///
    /// The whole input is known here, so a codec is given no more room than
    /// the input can use: the brotli window is narrowed to the smallest that
    /// holds the input (as brotli's own one-shot encoder does), and zstd is
    /// told the input's size, from which it sizes its window and tables.
    /// Neither changes what a decoder reads; both keep a small body from
    /// costing what [`EncoderSettings`] allows a large one.
    ///
    /// # Errors
    ///
    /// As [`Compression::encode_into`].
    #[allow(unused_variables)]
    #[cfg_attr(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")), allow(clippy::ptr_arg))]
    pub fn encode_into_with(&self, input: &[u8], out: &mut Vec<u8>, settings: &EncoderSettings) -> Result<(), Error> {
        #[allow(unreachable_patterns)]
        match self {
            Self::Auto => Err(Error::Settled),

            #[cfg(feature = "zstd")]
            Self::Zstd => {
                let mut encoder = zstd::stream::write::Encoder::new(out, settings.zstd()).map_err(Error::coding)?;
                encoder.set_pledged_src_size(Some(input.len() as u64)).map_err(Error::coding)?;
                encoder.write_all(input).map_err(Error::coding)?;
                encoder.finish().map(drop).map_err(Error::coding)
            }

            #[cfg(feature = "brotli")]
            Self::Brotli => {
                let params = settings.brotli(Some(input.len()));
                let mut source = input;

                brotli::BrotliCompress(&mut source, out, &params).map(drop).map_err(Error::coding)
            }

            #[cfg(feature = "gzip")]
            Self::Gzip => {
                let mut encoder = flate2::write::GzEncoder::new(out, settings.deflate());
                encoder.write_all(input).map_err(Error::coding)?;
                encoder.finish().map(drop).map_err(Error::coding)
            }

            #[cfg(feature = "deflate")]
            Self::Deflate => {
                let mut encoder = flate2::write::ZlibEncoder::new(out, settings.deflate());
                encoder.write_all(input).map_err(Error::coding)?;
                encoder.finish().map(drop).map_err(Error::coding)
            }

            coding => Err(Error::Unavailable(*coding)),
        }
    }

    /// Decodes `input`, refusing to produce more than `max` octets.
    ///
    /// # Errors
    ///
    /// As [`Compression::decode_into`].
    pub fn decode(&self, input: &[u8], max: u64) -> Result<Bytes, Error> {
        // Start at a few times the coded size, bounded by `max` and by
        // `BUFFER`, so a typical body skips most of the doubling reallocations
        // without letting a small input reserve much on its own say-so.
        let mut out = Vec::with_capacity(input.len().saturating_mul(4).min(usize::try_from(max).unwrap_or(usize::MAX)).min(Self::BUFFER));
        self.decode_into(input, max, &mut out)?;
        Ok(Bytes::from(out))
    }

    /// The most a whole-body decode asks a [`Decoder`] for in one call, so
    /// that the room it sets aside grows with the body instead of being
    /// reserved up to the ceiling at once.
    pub const DECODE_STEP: usize = 1024 * 1024;

    /// [`Compression::decode`], appending to a buffer the caller owns.
    ///
    /// The body is run through a [`Decoder`] in one go, so a body decoded
    /// whole and one decoded as it arrives are held to the same rules; they
    /// are listed there. The ceiling is what stops a small body decoding into
    /// an enormous one: the decoder is never asked for more than one octet
    /// past `max`, so passing it is noticed without ever holding more than
    /// that. `out` is left as it was found when anything goes wrong.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Settled`] for [`Compression::Auto`],
    /// [`Error::Unavailable`] for a coding this build left out,
    /// [`Error::TooLarge`] once the decoded body passes `max`, and
    /// [`Error::Coding`] when the body will not decode.
    pub fn decode_into(&self, input: &[u8], max: u64, out: &mut Vec<u8>) -> Result<(), Error> {
        let start = out.len();
        let decoded = Self::decode_whole(Decoder::new(*self, max), input, start, out);

        if decoded.is_err() {
            out.truncate(start);
        }

        decoded
    }

    /// Runs all of `input` through `decoder` and checks that the body ended
    /// there, asking for room that doubles with what has been decoded.
    fn decode_whole(decoder: Result<Decoder, Error>, input: &[u8], start: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut decoder = decoder?;
        let mut rest = input;

        loop {
            let room = (out.len() - start).clamp(Self::BUFFER, Self::DECODE_STEP);
            let before = out.len();
            out.resize(before + room, 0);

            let decoded = decoder.decode(rest, &mut out[before..]);
            let (used, written) = match decoded {
                Ok(progress) => progress,
                Err(error) => {
                    out.truncate(before);
                    return Err(error);
                }
            };
            out.truncate(before + written);
            rest = &rest[used..];

            if rest.is_empty() && written < room {
                return decoder.finish();
            }
        }
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Compression {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or(())
    }
}

/// How hard, and with how much memory, each codec encodes.
///
/// Decoding needs no settings: a decoder follows whatever the body was coded
/// with, held to the ceilings [`Decoder`] documents. Encoding chooses, and
/// what it chooses decides both how small a body comes out and how much
/// memory each body being coded holds while it is coded. That memory is per
/// body, so on a server it is multiplied by every response being coded at
/// once. The figures docs/limits.md gives for each setting were measured;
/// the window is the part that matters most.
///
/// A body held in memory and coded whole ([`Compression::encode_with`]) is
/// coded with no more room than its size needs, so a small body costs far
/// less than a streamed one ([`Encoder`]), which must be ready for any size.
///
/// Values outside a codec's range are brought into it rather than refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderSettings {
    /// The zstd compression level, from [`EncoderSettings::ZSTD_LEVEL_MIN`]
    /// (fastest) to [`EncoderSettings::ZSTD_LEVEL_MAX`] (smallest); 0 is
    /// zstd's own default, 3. [`Compression::ZSTD_LEVEL`] by default.
    pub zstd_level: i32,
    /// The brotli quality, 0 (fastest) to 11 (smallest).
    /// [`Compression::BROTLI_QUALITY`] by default.
    pub brotli_quality: u32,
    /// The base-2 logarithm of the brotli window, 10 (1 KiB) to 24 (16 MiB).
    /// [`Compression::BROTLI_WINDOW`] by default.
    ///
    /// The window is most of what a brotli encoder holds; a smaller one costs
    /// compression only on bodies larger than it.
    pub brotli_window: u32,
    /// The gzip and deflate level, 0 (stored, no compression) to 9
    /// (smallest). [`Compression::DEFLATE_LEVEL`] by default.
    pub deflate_level: u32,
}

impl EncoderSettings {
    /// The fastest zstd level this accepts.
    pub const ZSTD_LEVEL_MIN: i32 = -7;
    /// The smallest-output zstd level this accepts.
    ///
    /// Levels above 19 are zstd's "ultra" levels, whose window passes the
    /// 8 MiB RFC 9659 §3 allows the `zstd` content coding; a decoder that
    /// keeps to the RFC (as [`Decoder`] does) would refuse their output.
    pub const ZSTD_LEVEL_MAX: i32 = 19;
    /// The smallest brotli window this accepts, as a logarithm (RFC 7932 §9.1).
    pub const BROTLI_WINDOW_MIN: u32 = 10;
    /// The largest brotli window this accepts, as a logarithm (RFC 7932 §9.1).
    pub const BROTLI_WINDOW_MAX: u32 = 24;
    /// The highest brotli quality.
    pub const BROTLI_QUALITY_MAX: u32 = 11;
    /// The smallest window [`EncoderSettings::brotli_window_for`] narrows
    /// to at qualities 5 to 9; see there.
    pub const BROTLI_WINDOW_HASHED: u32 = 17;
    /// The highest gzip and deflate level.
    pub const DEFLATE_LEVEL_MAX: u32 = 9;

    /// Settings for small memory: zstd at level 1, brotli at quality 4 with a
    /// 256 KiB window (18), and gzip and deflate at the default level 6.
    ///
    /// What [`Limits::compact`](crate::types::Limits::compact) uses; see
    /// docs/limits.md for what each costs.
    pub const fn compact() -> Self {
        Self { zstd_level: 1, brotli_quality: 4, brotli_window: 18, deflate_level: Compression::DEFLATE_LEVEL }
    }

    /// The zstd level to use, brought into range.
    pub fn zstd(&self) -> i32 {
        self.zstd_level.clamp(Self::ZSTD_LEVEL_MIN, Self::ZSTD_LEVEL_MAX)
    }

    /// The brotli quality to use, brought into range.
    pub fn brotli_quality(&self) -> u32 {
        self.brotli_quality.min(Self::BROTLI_QUALITY_MAX)
    }

    /// The brotli window to use, brought into range and, where the input's
    /// `size` is known, narrowed to the smallest window that holds it.
    ///
    /// A window of `2^w` holds `2^w - 16` octets (RFC 7932 §9.1); this picks
    /// the window the same way brotli's own one-shot encoder does, except at
    /// qualities 5 to 9, where it never goes below
    /// [`EncoderSettings::BROTLI_WINDOW_HASHED`]. There the encoder picks
    /// its match finder by window, and the one it uses for a window of 64 KiB
    /// or less holds some 32 MiB whatever the body's size, where a window of
    /// 128 KiB costs 1 to 17 MiB less than that (measured with brotli 9.1).
    pub fn brotli_window_for(&self, size: Option<usize>) -> u32 {
        let window = self.brotli_window.clamp(Self::BROTLI_WINDOW_MIN, Self::BROTLI_WINDOW_MAX);

        let Some(size) = size else {
            return window;
        };

        let floor = match self.brotli_quality() {
            5..=9 => Self::BROTLI_WINDOW_HASHED.min(window),
            _ => Self::BROTLI_WINDOW_MIN,
        };
        let mut needed = floor;

        while needed < window && (1usize << needed) - 16 < size {
            needed += 1;
        }

        needed
    }

    /// The gzip and deflate level to use, brought into range.
    pub fn deflate_level(&self) -> u32 {
        self.deflate_level.min(Self::DEFLATE_LEVEL_MAX)
    }

    /// The brotli parameters these settings stand for; see
    /// [`EncoderSettings::brotli_window_for`] for `size`.
    #[cfg(feature = "brotli")]
    fn brotli(&self, size: Option<usize>) -> brotli::enc::BrotliEncoderParams {
        let mut params =
            brotli::enc::BrotliEncoderParams { quality: self.brotli_quality() as i32, lgwin: self.brotli_window_for(size) as i32, ..Default::default() };

        if let Some(size) = size {
            params.size_hint = size;
        }

        params
    }

    /// The gzip and deflate level these settings stand for.
    #[cfg(any(feature = "gzip", feature = "deflate"))]
    fn deflate(&self) -> flate2::Compression {
        flate2::Compression::new(self.deflate_level())
    }
}

impl Default for EncoderSettings {
    fn default() -> Self {
        Self {
            zstd_level: Compression::ZSTD_LEVEL,
            brotli_quality: Compression::BROTLI_QUALITY as u32,
            brotli_window: Compression::BROTLI_WINDOW as u32,
            deflate_level: Compression::DEFLATE_LEVEL,
        }
    }
}

/// One entry of a comma-separated content coding list.
///
/// Both `Content-Encoding` and `Accept-Encoding` are written this way, so both
/// are read through this; only the latter carries a quality, and an entry that
/// carries none is fully acceptable.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coding<'a> {
    /// The token as it was written, which may be `*` or name nothing at all.
    pub token: &'a str,
    /// The quality the entry carries.
    pub quality: f32,
}

impl<'a> Coding<'a> {
    /// The token standing for every coding the field does not name.
    pub const WILDCARD: &'static str = "*";
    /// The quality of an entry that carries none, which is full acceptance.
    pub const FULL: f32 = 1.0;
    /// The quality at which an entry is a refusal.
    pub const NONE: f32 = 0.0;
    /// The parameter carrying an entry's quality.
    pub const QUALITY: &'static str = "q";
    /// What a quality is divided by, indexed by how many digits follow the point.
    pub const PLACES: [f32; 4] = [1.0, 10.0, 100.0, 1000.0];

    /// Reads a quality value, or `None` for anything outside its grammar.
    ///
    /// RFC 9110 §12.4.2 gives `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "."
    /// 0*3("0") ] )`, which is five octets at the most and is read here
    /// directly rather than through the general float parser — which is most
    /// of what reading one entry of a field costs. Whatever the grammar does
    /// not admit answers `None`, so [`Coding::parse`] can fall back and a
    /// sender writing something else is read exactly as it was before.
    ///
    /// A whole part other than zero or one is not refused here: it parses to a
    /// quality above one, which is refused where the value is used, and that
    /// is the same answer by a shorter road.
    #[inline]
    pub fn qvalue(text: &str) -> Option<f32> {
        let (whole, fraction) = text.as_bytes().split_first()?;

        if !whole.is_ascii_digit() {
            return None;
        }

        let mut value = (whole - b'0') as u32;
        let mut places = 0;

        if let Some((point, digits)) = fraction.split_first() {
            if *point != b'.' || digits.len() >= Self::PLACES.len() {
                return None;
            }

            for digit in digits {
                if !digit.is_ascii_digit() {
                    return None;
                }

                value = value * 10 + (digit - b'0') as u32;
                places += 1;
            }
        }

        Some(value as f32 / Self::PLACES[places])
    }

    /// Reads one entry, with whatever parameters follow it.
    ///
    /// A quality outside zero to one is a refusal rather than an error: RFC
    /// 9110 §12.4.2 admits no such value, and reading it as full acceptance
    /// would let a malformed field talk this end into coding a body the peer
    /// cannot read.
    pub fn parse(entry: &'a str) -> Self {
        // Trimming is asked of ASCII whitespace rather than of every code
        // point the Unicode tables call whitespace: the surrounding space RFC
        // 9110 §5.6.3 admits is a space or a tab, and deciding that one octet
        // at a time is what a whole field of entries pays for.
        let (token, parameters) = match Coding::split(entry, Self::PARAMETER) {
            Some((token, parameters)) => (token.trim_ascii(), Some(parameters)),
            None => (entry.trim_ascii(), None),
        };

        let Some(parameters) = parameters else {
            return Self { token, quality: Self::FULL };
        };

        let written = parameters
            .split(Self::PARAMETER as char)
            .filter_map(|parameter| parameter.split_once('='))
            .find(|(name, _)| name.trim_ascii().eq_ignore_ascii_case(Self::QUALITY));

        let quality = match written {
            Some((_, value)) => {
                let value = value.trim_ascii();
                Self::qvalue(value).or_else(|| value.parse::<f32>().ok()).filter(|quality| (Self::NONE..=Self::FULL).contains(quality)).unwrap_or(Self::NONE)
            }
            None => Self::FULL,
        };

        Self { token, quality }
    }

    /// The octet separating one entry of a list from the next.
    pub const SEPARATOR: u8 = b',';
    /// The octet separating an entry from its parameters.
    pub const PARAMETER: u8 = b';';

    /// Splits `text` at the first `octet`, if it is there.
    ///
    /// `octet` must be ASCII, which every delimiter a field value is written
    /// with is, so the split always lands on a character boundary.
    ///
    /// # Panics
    ///
    /// Debug builds assert that `octet` is ASCII.
    pub fn split(text: &str, octet: u8) -> Option<(&str, &str)> {
        debug_assert!(octet.is_ascii(), "a delimiter outside ASCII can fall inside a character");

        let at = crate::helpers::scan::Scan::find(text.as_bytes(), octet)?;
        Some((&text[..at], &text[at + 1..]))
    }

    /// Reads every entry of a field value, in the order they were written.
    ///
    /// Entries naming nothing at all are dropped, so an empty field value
    /// yields nothing rather than one nameless entry.
    pub fn list(value: &'a str) -> Codings<'a> {
        Codings { rest: value }
    }

    /// The coding this entry names, or `None` for a wildcard or an unknown token.
    pub fn compression(&self) -> Option<Compression> {
        Compression::parse(self.token)
    }

    /// Whether this entry stands for every coding the field does not name.
    pub fn wildcard(&self) -> bool {
        self.token == Self::WILDCARD
    }

    /// Whether this entry permits what it names.
    pub fn accepts(&self) -> bool {
        self.quality > Self::NONE
    }
}

/// The entries of one content coding list, read as they are asked for.
///
/// Every message that carries an `Accept-Encoding` has it read through this,
/// so the entries are found with the crate's own word-at-a-time scan rather
/// than through the general pattern machinery a string split reaches for.
pub struct Codings<'a> {
    /// What is left of the field value.
    pub rest: &'a str,
}

impl<'a> Iterator for Codings<'a> {
    type Item = Coding<'a>;

    fn next(&mut self) -> Option<Coding<'a>> {
        loop {
            if self.rest.is_empty() {
                return None;
            }

            let entry = match Coding::split(self.rest, Coding::SEPARATOR) {
                Some((entry, rest)) => {
                    self.rest = rest;
                    entry
                }
                None => std::mem::take(&mut self.rest),
            };

            let coding = Coding::parse(entry);
            if !coding.token.is_empty() {
                return Some(coding);
            }
        }
    }
}

/// An encoder that codes a body piece by piece, as it is sent.
///
/// [`Compression::encode`] needs the whole body in memory; this takes it in
/// any number of pieces and hands back whatever coded octets are ready after
/// each, so a body that is read from a file or produced over time is coded
/// without ever being held whole. The octets it produces, joined, are a
/// complete body in the coding — the same format [`Compression::decode`]
/// reads.
///
/// Each codec writes into a `Vec<u8>` that this type owns; the octets are
/// moved out of it after every call, so the buffer holds at most what one
/// piece codes to.
pub struct Encoder {
    coding: Compression,
    state: EncoderState,
}

/// The codec underneath an [`Encoder`].
#[cfg_attr(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")), allow(unreachable_code, unused_variables, dead_code))]
enum EncoderState {
    #[cfg(feature = "zstd")]
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
    #[cfg(feature = "brotli")]
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    #[cfg(feature = "gzip")]
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    #[cfg(feature = "deflate")]
    Deflate(flate2::write::ZlibEncoder<Vec<u8>>),
    /// What a build with no codec at all has instead: never made.
    #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
    None(std::convert::Infallible),
}

#[cfg_attr(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")), allow(unreachable_code, unused_variables, dead_code))]
impl Encoder {
    /// An encoder for `coding`, with the default [`EncoderSettings`].
    ///
    /// # Errors
    ///
    /// As [`Encoder::with_settings`].
    pub fn new(coding: Compression) -> Result<Self, Error> {
        Self::with_settings(coding, &EncoderSettings::default())
    }

    /// An encoder for `coding`, with `settings`.
    ///
    /// The body's size is not known, so the brotli window is the one the
    /// settings name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Settled`] for [`Compression::Auto`],
    /// [`Error::Unavailable`] for a coding this build left out, and
    /// [`Error::Coding`] when the codec cannot be set up.
    #[allow(unused_variables)]
    pub fn with_settings(coding: Compression, settings: &EncoderSettings) -> Result<Self, Error> {
        #[allow(unreachable_patterns)]
        let state = match coding {
            Compression::Auto => return Err(Error::Settled),
            #[cfg(feature = "zstd")]
            Compression::Zstd => EncoderState::Zstd(zstd::stream::write::Encoder::new(Vec::new(), settings.zstd()).map_err(Error::coding)?),
            #[cfg(feature = "brotli")]
            Compression::Brotli => {
                EncoderState::Brotli(Box::new(brotli::CompressorWriter::with_params(Vec::new(), Compression::BUFFER, &settings.brotli(None))))
            }
            #[cfg(feature = "gzip")]
            Compression::Gzip => EncoderState::Gzip(flate2::write::GzEncoder::new(Vec::new(), settings.deflate())),
            #[cfg(feature = "deflate")]
            Compression::Deflate => EncoderState::Deflate(flate2::write::ZlibEncoder::new(Vec::new(), settings.deflate())),
            coding => return Err(Error::Unavailable(coding)),
        };

        Ok(Self { coding, state })
    }

    /// The coding this encoder writes.
    pub fn coding(&self) -> Compression {
        self.coding
    }

    /// Codes `input`, appending whatever coded octets are ready to `out`.
    ///
    /// A codec may hold octets back to code them better together with what
    /// follows, so `out` can receive nothing for a small piece.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Coding`] when the codec fails.
    pub fn write(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let result: std::io::Result<()> = match &mut self.state {
            #[cfg(feature = "zstd")]
            EncoderState::Zstd(encoder) => encoder.write_all(input),
            #[cfg(feature = "brotli")]
            EncoderState::Brotli(encoder) => encoder.write_all(input),
            #[cfg(feature = "gzip")]
            EncoderState::Gzip(encoder) => encoder.write_all(input),
            #[cfg(feature = "deflate")]
            EncoderState::Deflate(encoder) => encoder.write_all(input),
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            EncoderState::None(never) => match *never {},
        };
        result.map_err(Error::coding)?;

        self.take(out);
        Ok(())
    }

    /// Codes everything written so far, appending it to `out`.
    ///
    /// What has been written can then be decoded in full from what was
    /// appended, which is what a body produced over time needs: without it a
    /// piece can sit inside the codec until the next one arrives. Flushing
    /// costs some compression, so it is for when the source pauses, not for
    /// every piece.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Coding`] when the codec fails.
    pub fn flush(&mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        let result: std::io::Result<()> = match &mut self.state {
            #[cfg(feature = "zstd")]
            EncoderState::Zstd(encoder) => encoder.flush(),
            #[cfg(feature = "brotli")]
            EncoderState::Brotli(encoder) => encoder.flush(),
            #[cfg(feature = "gzip")]
            EncoderState::Gzip(encoder) => encoder.flush(),
            #[cfg(feature = "deflate")]
            EncoderState::Deflate(encoder) => encoder.flush(),
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            EncoderState::None(never) => match *never {},
        };
        result.map_err(Error::coding)?;

        self.take(out);
        Ok(())
    }

    /// Ends the coded body, appending its last octets to `out`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Coding`] when the codec fails.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<(), Error> {
        let rest: Vec<u8> = match self.state {
            #[cfg(feature = "zstd")]
            EncoderState::Zstd(encoder) => encoder.finish().map_err(Error::coding)?,
            #[cfg(feature = "brotli")]
            EncoderState::Brotli(encoder) => encoder.into_inner(),
            #[cfg(feature = "gzip")]
            EncoderState::Gzip(encoder) => encoder.finish().map_err(Error::coding)?,
            #[cfg(feature = "deflate")]
            EncoderState::Deflate(encoder) => encoder.finish().map_err(Error::coding)?,
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            EncoderState::None(never) => match never {},
        };

        out.extend_from_slice(&rest);
        Ok(())
    }

    /// Moves the octets the codec has written out of its buffer.
    ///
    /// The codec only ever appends to the buffer it writes into, so taking
    /// what it holds is the same as a sink passing the octets along.
    fn take(&mut self, out: &mut Vec<u8>) {
        let written: &mut Vec<u8> = match &mut self.state {
            #[cfg(feature = "zstd")]
            EncoderState::Zstd(encoder) => encoder.get_mut(),
            #[cfg(feature = "brotli")]
            EncoderState::Brotli(encoder) => encoder.get_mut(),
            #[cfg(feature = "gzip")]
            EncoderState::Gzip(encoder) => encoder.get_mut(),
            #[cfg(feature = "deflate")]
            EncoderState::Deflate(encoder) => encoder.get_mut(),
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            EncoderState::None(never) => match *never {},
        };

        if out.is_empty() {
            std::mem::swap(out, written);
        } else {
            out.extend_from_slice(written);
        }
        written.clear();
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder").field("coding", &self.coding).finish_non_exhaustive()
    }
}

/// A decoder that undoes a content coding piece by piece, as the body arrives.
///
/// The counterpart of [`Encoder`]: it takes the coded body in any number of
/// pieces, and hands back at most as many decoded octets per call as the
/// caller has room for, so neither a body that is still arriving nor one
/// that decodes into far more than it arrived as is ever held whole. It is
/// held to a ceiling on the decoded length as the octets pass through.
///
/// The body has to be one the coding defines, and nothing more:
///
/// - A `deflate` body is read as zlib when it opens with a zlib header and as
///   raw deflate otherwise: RFC 9110 §8.4.1.2 names zlib, but enough deployed
///   senders write the raw stream that refusing it would turn a readable body
///   into an error. Choosing by the header, rather than retrying after a zlib
///   failure, decodes each body once.
/// - A `deflate` or `br` body is one stream (RFC 1950, RFC 1951, RFC 7932),
///   and octets after its end are an error rather than silently dropped.
/// - A `gzip` body may hold several members, which RFC 1952 §2.2 defines a
///   gzip file as; all of them are decoded, each member's CRC-32 and length
///   are checked, and octets after the last that do not start another member
///   are an error too. A header with a reserved flag set is refused, as RFC
///   1952 §2.3.1.2 requires.
/// - A `zstd` body may hold several frames (RFC 8878 §3.1), and may not ask
///   for a window larger than [`Compression::ZSTD_WINDOW_LOG`] allows, as RFC
///   9659 §3 lets a decoder insist; without that, one frame header could make
///   the decoder reserve up to 128 MiB before producing anything.
/// - A `br` body may not use the large-window extension: RFC 7932 §9.1
///   allows a window of at most 2^24 − 16 octets, and the extension would
///   let a small header ask for up to 1 GiB.
/// - A body that ends anywhere but at the end of a stream, frame or member —
///   an empty one included — is refused by [`Decoder::finish`].
pub struct Decoder {
    coding: Compression,
    state: DecoderState,
    max: u64,
    produced: u64,
}

/// The codec underneath a [`Decoder`].
#[cfg_attr(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")), allow(unreachable_code, unused_variables, dead_code))]
enum DecoderState {
    /// `ended` is whether the last octets taken in completed a frame.
    #[cfg(feature = "zstd")]
    Zstd { decoder: zstd::stream::raw::Decoder<'static>, ended: bool },
    /// Large: the state carries its Huffman tables and ring buffer inline.
    #[cfg(feature = "brotli")]
    Brotli { state: Box<brotli::BrotliState<brotli::enc::StandardAlloc, brotli::enc::StandardAlloc, brotli::enc::StandardAlloc>>, ended: bool },
    #[cfg(feature = "gzip")]
    Gzip(Box<GzipMembers>),
    #[cfg(feature = "deflate")]
    Deflate(DeflateStream),
    /// What a build with no codec at all has instead: never made.
    #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
    None(std::convert::Infallible),
}

/// A `deflate` body, which is zlib or raw deflate depending on its first two
/// octets.
#[cfg(feature = "deflate")]
struct DeflateStream {
    /// The first octets, held until there are two to judge the header by.
    head: [u8; 2],
    held: usize,
    /// How many of the held octets the inflater has taken.
    fed: usize,
    inflater: Option<flate2::Decompress>,
    ended: bool,
}

/// Where a `gzip` body is within its members (RFC 1952 §2.3).
#[cfg(feature = "gzip")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum GzipPhase {
    /// The fixed ten octets that open a member; `got` of them so far.
    Header { got: usize },
    /// The two-octet length of the extra field.
    ExtraLength { got: usize },
    /// The extra field, `left` octets still to skip.
    Extra { left: usize },
    /// The zero-terminated file name.
    Name,
    /// The zero-terminated comment.
    Comment,
    /// The two-octet header CRC.
    HeaderCheck { got: usize },
    /// The deflate stream.
    Body,
    /// The CRC-32 and length closing the member; `got` of the eight so far.
    Trailer { got: usize },
    /// A member has ended, and another may follow.
    Between,
}

/// A `gzip` body being decoded, a member at a time.
#[cfg(feature = "gzip")]
struct GzipMembers {
    phase: GzipPhase,
    /// The octets of a fixed part being gathered: the header, a length, a
    /// check value or the trailer, whichever the phase is reading.
    fixed: [u8; 10],
    flags: u8,
    /// The CRC of the header so far, which `FHCRC` checks.
    header: flate2::Crc,
    /// The CRC-32 and length of the member's decoded octets.
    content: flate2::Crc,
    inflater: flate2::Decompress,
}

#[cfg_attr(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")), allow(unreachable_code, unused_variables, dead_code))]
impl Decoder {
    /// `FTEXT` and the other flags RFC 1952 §2.3.1 defines.
    #[cfg(feature = "gzip")]
    const GZIP_FHCRC: u8 = 0x02;
    #[cfg(feature = "gzip")]
    const GZIP_FEXTRA: u8 = 0x04;
    #[cfg(feature = "gzip")]
    const GZIP_FNAME: u8 = 0x08;
    #[cfg(feature = "gzip")]
    const GZIP_FCOMMENT: u8 = 0x10;
    /// The flag bits RFC 1952 §2.3.1.2 reserves, which must be zero.
    #[cfg(feature = "gzip")]
    const GZIP_RESERVED: u8 = 0xe0;

    /// A decoder for a body carried in `coding`, refusing to produce more than
    /// `max` decoded octets.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Settled`] for [`Compression::Auto`],
    /// [`Error::Unavailable`] for a coding this build left out, and
    /// [`Error::Coding`] when the codec cannot be set up.
    #[allow(unused_variables)]
    pub fn new(coding: Compression, max: u64) -> Result<Self, Error> {
        #[allow(unreachable_patterns)]
        let state = match coding {
            Compression::Auto => return Err(Error::Settled),
            #[cfg(feature = "zstd")]
            Compression::Zstd => {
                let mut decoder = zstd::stream::raw::Decoder::new().map_err(Error::coding)?;
                decoder.set_parameter(zstd::stream::raw::DParameter::WindowLogMax(Compression::ZSTD_WINDOW_LOG)).map_err(Error::coding)?;
                DecoderState::Zstd { decoder, ended: false }
            }
            #[cfg(feature = "brotli")]
            Compression::Brotli => {
                use brotli::enc::StandardAlloc;

                let state = brotli::BrotliState::new_strict(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
                DecoderState::Brotli { state: Box::new(state), ended: false }
            }
            #[cfg(feature = "gzip")]
            Compression::Gzip => DecoderState::Gzip(Box::new(GzipMembers {
                phase: GzipPhase::Header { got: 0 },
                fixed: [0; 10],
                flags: 0,
                header: flate2::Crc::new(),
                content: flate2::Crc::new(),
                inflater: flate2::Decompress::new(false),
            })),
            #[cfg(feature = "deflate")]
            Compression::Deflate => DecoderState::Deflate(DeflateStream { head: [0; 2], held: 0, fed: 0, inflater: None, ended: false }),
            coding => return Err(Error::Unavailable(coding)),
        };

        Ok(Self { coding, state, max, produced: 0 })
    }

    /// The coding this decoder reads.
    pub fn coding(&self) -> Compression {
        self.coding
    }

    /// The decoded octets produced so far.
    pub fn produced(&self) -> u64 {
        self.produced
    }

    /// Decodes from the front of `input` into `out`, and says how many
    /// octets of `input` it used and how many of `out` it wrote.
    ///
    /// Unless all of `out` was written, all of `input` was used and the
    /// decoder needs more before it can produce anything else. When `out`
    /// filled up, call again with what is left of `input` — an empty slice
    /// when all of it was used, since the decoder may still hold output.
    ///
    /// Nothing is allocated here: the decoder writes only into `out`, so the
    /// caller decides what a call may cost. An empty `out` writes nothing,
    /// but the decoder may still take in some of `input`; the count says how
    /// much.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] once the decoded body passes the ceiling,
    /// and [`Error::Coding`] when the body will not decode or carries octets
    /// past its end. Either way the body is lost: a decoder that has failed
    /// is not used again, and what it wrote to `out` is not part of the body.
    pub fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        // One octet past the ceiling is enough to notice it was passed.
        let allowed = usize::try_from(self.max.saturating_sub(self.produced).saturating_add(1)).unwrap_or(usize::MAX);
        let room = out.len().min(allowed);
        let out = &mut out[..room];

        let (used, written) = match &mut self.state {
            #[cfg(feature = "zstd")]
            DecoderState::Zstd { decoder, ended } => Self::zstd(decoder, ended, input, out)?,
            #[cfg(feature = "brotli")]
            DecoderState::Brotli { state, ended } => Self::brotli(state, ended, input, out)?,
            #[cfg(feature = "gzip")]
            DecoderState::Gzip(members) => members.decode(input, out)?,
            #[cfg(feature = "deflate")]
            DecoderState::Deflate(stream) => stream.decode(input, out)?,
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            DecoderState::None(never) => match *never {},
        };

        self.produced += written as u64;

        if self.produced > self.max {
            return Err(Error::TooLarge(self.max));
        }

        Ok((used, written))
    }

    /// Checks that the body ended where a stream, frame or member does.
    ///
    /// Called once all of the body has been given to [`Decoder::decode`] and
    /// it has nothing left to hand back.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Coding`] when the body was cut off part way, or never
    /// began.
    pub fn finish(&self) -> Result<(), Error> {
        let ended = match &self.state {
            #[cfg(feature = "zstd")]
            DecoderState::Zstd { ended, .. } => *ended,
            #[cfg(feature = "brotli")]
            DecoderState::Brotli { ended, .. } => *ended,
            #[cfg(feature = "gzip")]
            DecoderState::Gzip(members) => members.phase == GzipPhase::Between,
            #[cfg(feature = "deflate")]
            DecoderState::Deflate(stream) => stream.ended,
            #[cfg(not(any(feature = "zstd", feature = "brotli", feature = "gzip", feature = "deflate")))]
            DecoderState::None(never) => match *never {},
        };

        if ended { Ok(()) } else { Err(Error::coding("the coded body ends short of its end")) }
    }

    /// The error for octets that follow the end of a single-stream body.
    #[cfg(any(feature = "brotli", feature = "deflate"))]
    fn trailing(count: usize) -> Error {
        Error::coding(format_args!("{count} octets follow the end of the stream"))
    }

    #[cfg(feature = "zstd")]
    fn zstd(decoder: &mut zstd::stream::raw::Decoder<'static>, ended: &mut bool, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

        let room = out.len();
        let mut source = InBuffer::around(input);
        let mut written = 0;

        loop {
            let before = source.pos();
            let mut window = OutBuffer::around(&mut out[written..]);
            let hint = decoder.run(&mut source, &mut window).map_err(Error::coding)?;
            let made = window.pos();
            let size = room - written;
            written += made;

            // Only a call that moved something says where in a frame the
            // decoder is; one given nothing to do reports the size of a
            // frame header it would like next.
            if made > 0 || source.pos() > before {
                *ended = hint == 0;
            }

            // A window left unfilled means the decoder has handed back all it
            // could from what it was given.
            if written == room || (source.pos() == input.len() && made < size) || (made == 0 && source.pos() == before) {
                return Ok((source.pos(), written));
            }
        }
    }

    #[cfg(feature = "brotli")]
    fn brotli(
        state: &mut brotli::BrotliState<brotli::enc::StandardAlloc, brotli::enc::StandardAlloc, brotli::enc::StandardAlloc>,
        ended: &mut bool,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), Error> {
        if *ended {
            return if input.is_empty() { Ok((0, 0)) } else { Err(Self::trailing(input.len())) };
        }

        let (mut available_in, mut input_offset) = (input.len(), 0);
        let (mut available_out, mut output_offset, mut total) = (out.len(), 0, 0);

        let result =
            brotli::BrotliDecompressStream(&mut available_in, &mut input_offset, input, &mut available_out, &mut output_offset, out, &mut total, state);

        match result {
            brotli::BrotliResult::ResultSuccess => {
                *ended = true;
                match input_offset < input.len() {
                    true => Err(Self::trailing(input.len() - input_offset)),
                    false => Ok((input_offset, output_offset)),
                }
            }
            brotli::BrotliResult::NeedsMoreInput | brotli::BrotliResult::NeedsMoreOutput => Ok((input_offset, output_offset)),
            brotli::BrotliResult::ResultFailure => Err(Error::coding(format_args!("brotli: {:?}", state.error_code))),
        }
    }

    /// Inflates from `input` into `out`, and says how much input it used,
    /// how much output it wrote, and whether the deflate stream ended.
    #[cfg(any(feature = "gzip", feature = "deflate"))]
    fn inflate(inflater: &mut flate2::Decompress, input: &[u8], out: &mut [u8]) -> Result<(usize, usize, bool), Error> {
        let (mut used, mut written) = (0, 0);

        loop {
            let (taken, made) = (inflater.total_in(), inflater.total_out());
            let status = inflater.decompress(&input[used..], &mut out[written..], flate2::FlushDecompress::None).map_err(Error::coding)?;
            let (taken, made) = ((inflater.total_in() - taken) as usize, (inflater.total_out() - made) as usize);
            used += taken;
            written += made;

            if status == flate2::Status::StreamEnd {
                return Ok((used, written, true));
            }

            // Called again with nothing left to read, the inflater hands
            // back whatever output it still held; it stops once it can do
            // nothing more.
            if written == out.len() || (taken == 0 && made == 0) {
                return Ok((used, written, false));
            }
        }
    }
}

#[cfg(feature = "deflate")]
impl DeflateStream {
    fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        if self.ended {
            return if input.is_empty() { Ok((0, 0)) } else { Err(Decoder::trailing(input.len())) };
        }

        let mut used = 0;

        if self.inflater.is_none() {
            let wanted = (self.head.len() - self.held).min(input.len());
            self.head[self.held..self.held + wanted].copy_from_slice(&input[..wanted]);
            self.held += wanted;
            used = wanted;

            if self.held < self.head.len() {
                return Ok((used, 0));
            }

            self.inflater = Some(flate2::Decompress::new(Compression::zlib_header(&self.head)));
        }

        let Some(inflater) = &mut self.inflater else {
            return Ok((used, 0));
        };

        let mut written = 0;

        if self.fed < self.held {
            let (taken, made, ended) = Decoder::inflate(inflater, &self.head[self.fed..self.held], out)?;
            self.fed += taken;
            self.ended = ended;
            written = made;

            if ended {
                let left = self.held - self.fed + input.len() - used;
                return if left == 0 { Ok((input.len(), written)) } else { Err(Decoder::trailing(left)) };
            }

            if self.fed < self.held {
                return Ok((used, written));
            }
        }

        let (taken, made, ended) = Decoder::inflate(inflater, &input[used..], &mut out[written..])?;
        used += taken;
        written += made;
        self.ended = ended;

        if ended && used < input.len() {
            return Err(Decoder::trailing(input.len() - used));
        }

        Ok((used, written))
    }
}

#[cfg(feature = "gzip")]
impl GzipMembers {
    /// The two octets every member opens with (RFC 1952 §2.3.1).
    const MAGIC: [u8; 2] = [0x1f, 0x8b];
    /// The one compression method RFC 1952 defines, deflate.
    const DEFLATE: u8 = 8;

    fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        let (mut used, mut written) = (0, 0);

        loop {
            let rest = &input[used..];

            match self.phase {
                GzipPhase::Body => {
                    let window = &mut out[written..];
                    let (taken, made, ended) = Decoder::inflate(&mut self.inflater, rest, window)?;
                    self.content.update(&window[..made]);
                    used += taken;
                    written += made;

                    if !ended {
                        return Ok((used, written));
                    }

                    self.phase = GzipPhase::Trailer { got: 0 };
                }
                _ if rest.is_empty() => return Ok((used, written)),
                phase => used += self.header(phase, rest)?,
            }
        }
    }

    /// Reads what of a member's header, trailer or the gap between members
    /// `rest` holds, and says how many octets it took.
    fn header(&mut self, phase: GzipPhase, rest: &[u8]) -> Result<usize, Error> {
        match phase {
            GzipPhase::Between => {
                self.phase = GzipPhase::Header { got: 0 };
                Ok(0)
            }
            GzipPhase::Header { got } => {
                let taken = self.gather(got, 10, rest);
                if got + taken < 10 {
                    self.phase = GzipPhase::Header { got: got + taken };
                    return Ok(taken);
                }

                let header = self.fixed;
                if header[..2] != Self::MAGIC {
                    return Err(Error::coding("a gzip member does not start with its magic number"));
                }
                if header[2] != Self::DEFLATE {
                    return Err(Error::coding(format_args!("gzip compression method {} is not deflate", header[2])));
                }
                if header[3] & Decoder::GZIP_RESERVED != 0 {
                    return Err(Error::coding("a gzip header sets a reserved flag"));
                }

                self.flags = header[3];
                self.header = flate2::Crc::new();
                self.header.update(&header);
                self.phase = self.after(Decoder::GZIP_FEXTRA);
                Ok(taken)
            }
            GzipPhase::ExtraLength { got } => {
                let taken = self.gather(got, 2, rest);
                self.header.update(&rest[..taken]);
                self.phase = match got + taken {
                    2 => GzipPhase::Extra { left: usize::from(u16::from_le_bytes([self.fixed[0], self.fixed[1]])) },
                    got => GzipPhase::ExtraLength { got },
                };
                Ok(taken)
            }
            GzipPhase::Extra { left } => {
                let taken = left.min(rest.len());
                self.header.update(&rest[..taken]);
                self.phase = match left - taken {
                    0 => self.after(Decoder::GZIP_FNAME),
                    left => GzipPhase::Extra { left },
                };
                Ok(taken)
            }
            GzipPhase::Name | GzipPhase::Comment => {
                let (taken, ended) = match crate::helpers::scan::Scan::find(rest, 0) {
                    Some(at) => (at + 1, true),
                    None => (rest.len(), false),
                };
                self.header.update(&rest[..taken]);
                if ended {
                    self.phase = self.after(if phase == GzipPhase::Name { Decoder::GZIP_FCOMMENT } else { Decoder::GZIP_FHCRC });
                }
                Ok(taken)
            }
            GzipPhase::HeaderCheck { got } => {
                let taken = self.gather(got, 2, rest);
                if got + taken < 2 {
                    self.phase = GzipPhase::HeaderCheck { got: got + taken };
                    return Ok(taken);
                }

                // RFC 1952 §2.3.1: the two least significant octets of the
                // CRC-32 of every header octet before it.
                if u16::from_le_bytes([self.fixed[0], self.fixed[1]]) != self.header.sum() as u16 {
                    return Err(Error::coding("a gzip header fails its CRC"));
                }

                self.phase = GzipPhase::Body;
                Ok(taken)
            }
            GzipPhase::Trailer { got } => {
                let taken = self.gather(got, 8, rest);
                if got + taken < 8 {
                    self.phase = GzipPhase::Trailer { got: got + taken };
                    return Ok(taken);
                }

                let crc = u32::from_le_bytes([self.fixed[0], self.fixed[1], self.fixed[2], self.fixed[3]]);
                let size = u32::from_le_bytes([self.fixed[4], self.fixed[5], self.fixed[6], self.fixed[7]]);

                if crc != self.content.sum() {
                    return Err(Error::coding("a gzip member fails its CRC-32"));
                }
                // ISIZE is the length modulo 2^32 (RFC 1952 §2.3.1).
                if size != self.content.amount() {
                    return Err(Error::coding("a gzip member is not the length its trailer gives"));
                }

                self.content.reset();
                self.inflater.reset(false);
                self.phase = GzipPhase::Between;
                Ok(taken)
            }
            GzipPhase::Body => Ok(0),
        }
    }

    /// Copies up to `wanted - got` octets of `rest` into the fixed part being
    /// gathered, after the `got` already there, and says how many it took.
    fn gather(&mut self, got: usize, wanted: usize, rest: &[u8]) -> usize {
        let taken = (wanted - got).min(rest.len());
        self.fixed[got..got + taken].copy_from_slice(&rest[..taken]);
        taken
    }

    /// The phase that reads the first optional part of the header at or after
    /// `flag` that the member carries, or the body when none is left.
    ///
    /// The optional parts come in the order RFC 1952 §2.3 gives them:
    /// `FEXTRA`, `FNAME`, `FCOMMENT`, then `FHCRC`.
    fn after(&self, flag: u8) -> GzipPhase {
        let order = [
            (Decoder::GZIP_FEXTRA, GzipPhase::ExtraLength { got: 0 }),
            (Decoder::GZIP_FNAME, GzipPhase::Name),
            (Decoder::GZIP_FCOMMENT, GzipPhase::Comment),
            (Decoder::GZIP_FHCRC, GzipPhase::HeaderCheck { got: 0 }),
        ];
        let from = order.iter().position(|(bit, _)| *bit == flag).unwrap_or(order.len());

        order[from..].iter().find(|(bit, _)| self.flags & bit != 0).map_or(GzipPhase::Body, |(_, phase)| *phase)
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder").field("coding", &self.coding).field("max", &self.max).field("produced", &self.produced).finish_non_exhaustive()
    }
}

/// Why a body would not encode or decode.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The coding was [`Compression::Auto`], which names nothing to code in.
    Settled,
    /// The coding's codec was left out of this build: its Cargo feature
    /// ([`Compression::feature`]) is off.
    Unavailable(Compression),
    /// The decoded body would pass the ceiling it was given.
    TooLarge(u64),
    /// The stream will not decode, or the encoder failed.
    Coding(String),
}

impl Error {
    /// Wraps a failure from one of the codecs underneath.
    pub fn coding(error: impl fmt::Display) -> Self {
        Self::Coding(error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settled => write!(f, "the content coding was never settled"),
            Self::Unavailable(coding) => write!(f, "the {coding} coding is not built in (enable the `{}` feature)", coding.feature().unwrap_or_default()),
            Self::TooLarge(max) => write!(f, "the decoded body exceeds {max} octets"),
            Self::Coding(reason) => write!(f, "the content coding failed: {reason}"),
        }
    }
}

impl std::error::Error for Error {}
