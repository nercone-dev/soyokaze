//! The value types a configuration is written in: durations, sizes, and
//! settings that a route can switch off.
//!
//! Each reads either a plain number or a string with a unit, so that
//! `timeout = 30`, `timeout = "30s"` and `timeout = "500ms"` all say what
//! they appear to say, and a unit that is not recognized is an error rather
//! than a silent multiplication.

use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};

/// A duration in seconds.
///
/// Written as a number of seconds (`30`, `0.25`) or as a string with one
/// unit: `ms`, `s`, `m`, `h` or `d` (`"250ms"`, `"30s"`, `"5m"`, `"1h"`,
/// `"365d"`). Negative, infinite and NaN durations are refused.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct Seconds(pub f64);

impl Seconds {
    /// The units [`Seconds::parse`] reads, longest suffix first so that
    /// `ms` is not read as `s`.
    pub const UNITS: [(&'static str, f64); 5] = [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0), ("d", 86_400.0)];

    /// Reads a duration written with a unit, such as `"30s"`.
    ///
    /// # Errors
    ///
    /// Returns a message naming what was wrong: no unit, an unknown unit, a
    /// number that does not parse, or a value that is negative or not finite.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        for (unit, scale) in Self::UNITS {
            if let Some(number) = text.strip_suffix(unit) {
                let value: f64 = number.trim().parse().map_err(|_| format!("{text:?} is not a duration such as \"30s\" or \"250ms\""))?;
                return Self::checked(value * scale);
            }
        }
        Err(format!("{text:?} has no unit; write a number of seconds or a string such as \"30s\", \"250ms\", \"5m\", \"1h\" or \"7d\""))
    }

    /// `value` as a duration, refused when it is negative or not finite.
    ///
    /// # Errors
    ///
    /// Returns a message saying why the value was refused.
    pub fn checked(value: f64) -> Result<Self, String> {
        if !value.is_finite() || value < 0.0 {
            return Err(format!("{value} is not a duration: it must be finite and not negative"));
        }
        Ok(Self(value))
    }

    /// The duration as a [`std::time::Duration`].
    pub fn duration(self) -> std::time::Duration {
        std::time::Duration::from_secs_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for Seconds {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecondsVisitor;

        impl Visitor<'_> for SecondsVisitor {
            type Value = Seconds;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a number of seconds or a duration such as \"30s\"")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Seconds, E> {
                Seconds::checked(value as f64).map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Seconds, E> {
                Seconds::checked(value as f64).map_err(E::custom)
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Seconds, E> {
                Seconds::checked(value).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Seconds, E> {
                Seconds::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(SecondsVisitor)
    }
}

/// A size in octets.
///
/// Written as a number of octets (`1048576`) or as a string with one unit:
/// `B`, the decimal `KB`, `MB`, `GB` and the binary `KiB`, `MiB`, `GiB`
/// (`"64KiB"`, `"10MB"`). Units are case-sensitive, so `mb` (millibits, if
/// anything) is an error rather than a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Size(pub u64);

impl Size {
    /// The units [`Size::parse`] reads, longest suffix first so that `KiB`
    /// is not read as `B`.
    pub const UNITS: [(&'static str, u64); 7] =
        [("KiB", 1 << 10), ("MiB", 1 << 20), ("GiB", 1 << 30), ("KB", 1_000), ("MB", 1_000_000), ("GB", 1_000_000_000), ("B", 1)];

    /// Reads a size written with a unit, such as `"64KiB"`.
    ///
    /// # Errors
    ///
    /// Returns a message naming what was wrong: no unit, an unknown unit, a
    /// number that does not parse, or a size too large for 64 bits.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        for (unit, scale) in Self::UNITS {
            if let Some(number) = text.strip_suffix(unit) {
                let value: u64 = number.trim().parse().map_err(|_| format!("{text:?} is not a size such as \"64KiB\" or \"10MB\""))?;
                return value.checked_mul(scale).map(Self).ok_or_else(|| format!("{text:?} is too large"));
            }
        }
        Err(format!("{text:?} has no unit; write a number of octets or a string such as \"512B\", \"64KiB\" or \"10MB\""))
    }
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SizeVisitor;

        impl Visitor<'_> for SizeVisitor {
            type Value = Size;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a number of octets or a size such as \"64KiB\"")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Size, E> {
                u64::try_from(value).map(Size).map_err(|_| E::custom(format!("{value} is not a size: it is negative")))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Size, E> {
                Ok(Size(value))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Size, E> {
                Size::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(SizeVisitor)
    }
}

/// A setting a route can turn off: either `false`, or the table that
/// configures it.
///
/// A route inherits each option of its server unless it sets the option
/// itself (see `RouteOptions::inherit`); `false` is how a route says that an
/// option its server sets does not apply to it. `true` is refused, since a
/// setting that is on needs its table to say how.
#[derive(Debug, Clone, PartialEq)]
pub enum Switch<T> {
    /// Turned off.
    Off,
    /// Turned on, configured so.
    On(T),
}

impl<T> Switch<T> {
    /// The setting, when it is on.
    pub fn on(&self) -> Option<&T> {
        match self {
            Self::Off => None,
            Self::On(value) => Some(value),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Switch<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SwitchVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for SwitchVisitor<T> {
            type Value = Switch<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("false, or a table configuring the setting")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Switch<T>, E> {
                match value {
                    false => Ok(Switch::Off),
                    true => Err(E::custom("`true` says nothing about how; write the setting's table, or `false` to turn it off")),
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Switch<T>, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Switch::On)
            }
        }

        deserializer.deserialize_any(SwitchVisitor(std::marker::PhantomData))
    }
}
