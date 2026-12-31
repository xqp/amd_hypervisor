//! The log filter a boot goes with: a base level for every record and,
//! optionally, one target raised or lowered to its own level.
//!
//! The owner writes it in the loader's settings file, and it travels to the
//! hypervisor image in the handoff so the logger can apply it before the first
//! record. A target is matched as a prefix of a record's target, so `vtpm`
//! names every record from that crate.

use core::{
    fmt::{self, Display, Formatter},
    str,
};

/// A log level, as the filter names one.
///
/// Encoded as a non-zero byte so that an all-zero [`LogFilter`] reads as "no
/// filter chosen" rather than as a level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Level {
    /// Nothing is logged.
    Off = 1,
    /// Errors only.
    Error = 2,
    /// Warnings and errors.
    Warn = 3,
    /// The default: progress, warnings and errors.
    Info = 4,
    /// Everything `Info` carries, and the per-command and per-exit traces.
    Debug = 5,
    /// Everything there is.
    Trace = 6,
}

impl Level {
    /// What the settings file calls it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// The level a name spells, if it spells one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "off" => Self::Off,
            "error" => Self::Error,
            "warn" => Self::Warn,
            "info" => Self::Info,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => return None,
        })
    }

    /// The level a stored byte holds, if it holds one.
    #[must_use]
    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Off,
            2 => Self::Error,
            3 => Self::Warn,
            4 => Self::Info,
            5 => Self::Debug,
            6 => Self::Trace,
            _ => return None,
        })
    }
}

/// Longest target name the filter carries. A module path is shorter.
pub const TARGET_LEN: usize = 24;

/// A base level for every record and, optionally, one target with its own
/// level.
///
/// The all-zero value is "no filter chosen": the image keeps its built-in
/// default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct LogFilter {
    /// The base level as [`Level`]'s byte, or zero for "no filter chosen".
    base: u8,
    /// The target's level as [`Level`]'s byte, or zero for "no target".
    target_level: u8,
    /// The target name, NUL-padded; empty where there is no target.
    target: [u8; TARGET_LEN],
}

impl LogFilter {
    /// A filter with `base` for every record and, where `target` is given, a
    /// module prefix raised or lowered to its own level.
    ///
    /// `None` if the target name is empty, longer than [`TARGET_LEN`], or holds
    /// a NUL — none of which a module path does.
    #[must_use]
    pub fn new(base: Level, target: Option<(&str, Level)>) -> Option<Self> {
        let mut filter = Self {
            base: base as u8,
            target_level: 0,
            target: [0; TARGET_LEN],
        };
        if let Some((name, level)) = target {
            let bytes = name.as_bytes();
            if name.is_empty() || bytes.len() > TARGET_LEN || bytes.contains(&0) {
                return None;
            }
            filter.target[..bytes.len()].copy_from_slice(bytes);
            filter.target_level = level as u8;
        }
        Some(filter)
    }

    /// The base level, or `None` where no filter was chosen.
    #[must_use]
    pub const fn base(self) -> Option<Level> {
        Level::from_byte(self.base)
    }

    /// The target prefix and its level, where the filter raises one.
    #[must_use]
    pub fn target(&self) -> Option<(&str, Level)> {
        let level = Level::from_byte(self.target_level)?;
        let end = self
            .target
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(TARGET_LEN);
        let name = str::from_utf8(&self.target[..end]).ok()?;
        (!name.is_empty()).then_some((name, level))
    }

    /// The filter a settings value spells: a base level, then optionally a
    /// `target=level` word.
    ///
    /// `None` if the base level is missing or unknown, the target word has no
    /// level, the name does not fit, or more than one target is given.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let mut words = value.split_whitespace();
        let base = Level::parse(words.next()?)?;
        let target = match words.next() {
            Some(word) => {
                let (name, level) = word.split_once('=')?;
                Some((name, Level::parse(level)?))
            }
            None => None,
        };
        if words.next().is_some() {
            return None;
        }
        Self::new(base, target)
    }
}

impl Display for LogFilter {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Some(base) = self.base() else {
            return Ok(());
        };
        f.write_str(base.name())?;
        if let Some((name, level)) = self.target() {
            write!(f, " {name}={}", level.name())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! A filter reads back as it was written, and a target names a prefix.

    extern crate std;

    use std::string::ToString;

    use super::{Level, LogFilter};

    #[test]
    fn a_base_only_filter_round_trips() {
        let filter = LogFilter::parse("info").unwrap();
        assert_eq!(filter.base(), Some(Level::Info));
        assert_eq!(filter.target(), None);
        assert_eq!(filter.to_string(), "info");
    }

    #[test]
    fn a_filter_with_a_target_round_trips() {
        let filter = LogFilter::parse("info vtpm=debug").unwrap();
        assert_eq!(filter.base(), Some(Level::Info));
        assert_eq!(filter.target(), Some(("vtpm", Level::Debug)));
        assert_eq!(filter.to_string(), "info vtpm=debug");
    }

    #[test]
    fn the_unchosen_filter_is_empty() {
        let filter = LogFilter::default();
        assert_eq!(filter.base(), None);
        assert_eq!(filter.target(), None);
        assert_eq!(filter.to_string(), "");
    }

    #[test]
    fn malformed_values_are_rejected() {
        for value in [
            "",
            "loud",
            "info vtpm",
            "info vtpm=loud",
            "info a=debug b=trace",
        ] {
            assert_eq!(LogFilter::parse(value), None, "{value:?} should not parse");
        }
    }

    #[test]
    fn an_over_long_target_is_rejected() {
        let name = "a".repeat(super::TARGET_LEN + 1);
        assert_eq!(
            LogFilter::new(Level::Info, Some((&name, Level::Debug))),
            None
        );
    }
}
