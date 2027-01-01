//! Punycode (RFC 3492): a non-ASCII label written in ASCII.
//!
//! IDNA writes a host label outside ASCII as `xn--` followed by this
//! encoding, which is the form hosts arrive in on the wire and in a public
//! suffix list. Only encoding is here; nothing in the crate needs to decode.

/// Punycode (RFC 3492), the encoding IDNA writes a non-ASCII label in after
/// its `xn--` prefix.
pub struct Punycode;

impl Punycode {
    /// RFC 3492 §5 parameter values for Punycode.
    pub const BASE: u32 = 36;
    /// RFC 3492 §5.
    pub const T_MIN: u32 = 1;
    /// RFC 3492 §5.
    pub const T_MAX: u32 = 26;
    /// RFC 3492 §5.
    pub const SKEW: u32 = 38;
    /// RFC 3492 §5.
    pub const DAMP: u32 = 700;
    /// RFC 3492 §5.
    pub const INITIAL_BIAS: u32 = 72;
    /// RFC 3492 §5.
    pub const INITIAL_N: u32 = 0x80;

    /// RFC 3492 §6.1, bias adaptation.
    pub fn adapt(delta: u32, points: u32, first: bool) -> u32 {
        let mut delta = if first { delta / Self::DAMP } else { delta / 2 };
        delta += delta / points;

        let mut k = 0;
        while delta > ((Self::BASE - Self::T_MIN) * Self::T_MAX) / 2 {
            delta /= Self::BASE - Self::T_MIN;
            k += Self::BASE;
        }

        k + (Self::BASE - Self::T_MIN + 1) * delta / (delta + Self::SKEW)
    }

    /// The basic code point for a digit value, lowercase (RFC 3492 §5).
    pub fn digit(value: u32) -> char {
        match value {
            0..=25 => char::from(b'a' + value as u8),
            _ => char::from(b'0' + (value - 26) as u8),
        }
    }

    /// Encodes `input` (RFC 3492 §6.3), without the `xn--` prefix.
    ///
    /// `None` when a count overflows, which RFC 3492 §6.4 says to report
    /// rather than wrap; no label of a real host comes near it.
    pub fn encode(input: &str) -> Option<String> {
        let points: Vec<u32> = input.chars().map(u32::from).collect();
        let mut output: String = input.chars().filter(char::is_ascii).collect();

        let basic = output.len() as u32;
        let mut handled = basic;
        if basic > 0 {
            output.push('-');
        }

        let (mut n, mut delta, mut bias) = (Self::INITIAL_N, 0u32, Self::INITIAL_BIAS);
        let total = points.len() as u32;

        while handled < total {
            let m = points.iter().copied().filter(|point| *point >= n).min()?;
            delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
            n = m;

            for point in &points {
                if *point < n {
                    delta = delta.checked_add(1)?;
                }

                if *point == n {
                    let mut q = delta;
                    let mut k = Self::BASE;

                    loop {
                        let t = if k <= bias {
                            Self::T_MIN
                        } else if k >= bias + Self::T_MAX {
                            Self::T_MAX
                        } else {
                            k - bias
                        };
                        if q < t {
                            break;
                        }
                        output.push(Self::digit(t + (q - t) % (Self::BASE - t)));
                        q = (q - t) / (Self::BASE - t);
                        k += Self::BASE;
                    }

                    output.push(Self::digit(q));
                    bias = Self::adapt(delta, handled + 1, handled == basic);
                    delta = 0;
                    handled += 1;
                }
            }

            delta = delta.checked_add(1)?;
            n = n.checked_add(1)?;
        }

        Some(output)
    }
}
