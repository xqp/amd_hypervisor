//! The choice made in the menu, as it is kept between boots.
//!
//! A text file somebody can also write by hand, one `name = value` to a line:
//!
//! ```text
//! guest = windows 7c0c3b8e-5f0c-4a59-8f0a-3d5b8f3f6f21
//! avic = on
//! pmu = off
//! ```
//!
//! Lines that are empty or start with `#` say nothing. A line that is not
//! understood is logged and passed over: a slip in one must not cost the rest,
//! and never the boot.

use core::fmt::{self, Display, Formatter};

use handoff::{LogFilter, Switches};
use log::warn;
use thiserror::Error;
use uefi_raw::Guid;

/// An operating system the loader knows how to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Windows, by its boot manager.
    Windows,
    /// Ubuntu, by its shim.
    Ubuntu,
    /// Whatever the Limine boot loader starts.
    Limine,
}

impl Kind {
    /// Every one of them, in the order the menu lists them.
    pub const ALL: [Self; 3] = [Self::Windows, Self::Ubuntu, Self::Limine];

    /// What the menu calls it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Windows => "Windows Boot Manager",
            Self::Ubuntu => "Ubuntu",
            Self::Limine => "Limine",
        }
    }

    /// What the file calls it.
    const fn name(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Ubuntu => "ubuntu",
            Self::Limine => "limine",
        }
    }
}

/// One operating system a machine has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guest {
    /// Which one it is.
    pub kind: Kind,
    /// The partition its boot loader is on, where that has an identifier.
    pub partition: Option<Guid>,
}

impl Display for Guest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.name())?;
        self.partition
            .map_or(Ok(()), |partition| write!(f, " {partition}"))
    }
}

/// What was chosen the last time the menu was used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Saved {
    /// The guest to start, or `None` for the one the loader was built for.
    pub guest: Option<Guest>,
    /// The switches turned off. What is not named in the file is on, which is
    /// how the image was built.
    pub off: Switches,
    /// The log filter this boot goes with, or the unchosen default where the
    /// file names none, in which case the image keeps its built-in level.
    pub log: LogFilter,
}

/// Why no guest can be started without somebody choosing one.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Unresolved {
    /// The machine does not have it.
    #[error("no such guest was found")]
    Missing,
    /// The machine has it more than once.
    #[error("more than one such guest was found")]
    Ambiguous,
}

impl Saved {
    /// The choice `text` holds.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut saved = Self::default();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if saved.take(line).is_none() {
                warn!("menu: passing over a setting that means nothing: {line}");
            }
        }
        saved
    }

    /// Takes one line in, or answers `None` if it means nothing.
    fn take(&mut self, line: &str) -> Option<()> {
        let (name, value) = line.split_once('=')?;
        let (name, value) = (name.trim(), value.trim());
        if name == "guest" {
            self.guest = Some(guest(value)?);
            return Some(());
        }
        if name == "log" {
            self.log = LogFilter::parse(value)?;
            return Some(());
        }
        let switch = Switches::all().iter().find(|&each| key(each) == name)?;
        self.off.set(
            switch,
            match value {
                "on" => false,
                "off" => true,
                _ => return None,
            },
        );
        Some(())
    }

    /// Which of `guests` to start, `built_for` being the one the loader was
    /// built for: the one that was chosen, or that one where none was or the
    /// chosen one is gone.
    ///
    /// # Errors
    ///
    /// [`Unresolved`] if that is none of them, or more than one.
    pub fn resolve(&self, guests: &[Guest], built_for: Kind) -> Result<usize, Unresolved> {
        if let Some(chosen) = self.guest {
            let found = only(guests, |guest| {
                guest.kind == chosen.kind
                    && (chosen.partition.is_none() || guest.partition == chosen.partition)
            });
            if found != Err(Unresolved::Missing) {
                return found;
            }
            warn!("menu: the chosen guest is gone: {chosen}");
        }
        only(guests, |guest| guest.kind == built_for)
    }
}

impl Display for Saved {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(guest) = self.guest {
            writeln!(f, "guest = {guest}")?;
        }
        for switch in Switches::all().iter() {
            let value = if self.off.contains(switch) {
                "off"
            } else {
                "on"
            };
            writeln!(f, "{} = {value}", key(switch))?;
        }
        if self.log.base().is_some() {
            writeln!(f, "log = {}", self.log)?;
        }
        Ok(())
    }
}

/// The one of `guests` that `is` answers for.
fn only(guests: &[Guest], is: impl Fn(&Guest) -> bool) -> Result<usize, Unresolved> {
    let mut found = guests
        .iter()
        .enumerate()
        .filter(|(_, guest)| is(guest))
        .map(|(index, _)| index);
    let first = found.next().ok_or(Unresolved::Missing)?;
    match found.next() {
        None => Ok(first),
        Some(_) => Err(Unresolved::Ambiguous),
    }
}

/// The guest `value` names.
fn guest(value: &str) -> Option<Guest> {
    let mut words = value.split_whitespace();
    let name = words.next()?;
    let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name)?;
    let partition = words.next().map(Guid::try_parse).transpose().ok()?;
    words.next().is_none().then_some(Guest { kind, partition })
}

/// What the file calls one switch.
const fn key(switch: Switches) -> &'static str {
    match switch {
        Switches::AVIC => "avic",
        Switches::PMU => "pmu",
        Switches::NESTED => "nested",
        Switches::VTPM => "vtpm",
        Switches::XHCI => "xhci",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    //! The file reads back as what was written, a slip costs only its own line,
    //! and a guest is only ever started when it is clear which one is meant.

    use alloc::string::ToString;

    use handoff::{LogFilter, Switches};
    use uefi_raw::{Guid, guid};

    use super::{Guest, Kind, Saved, Unresolved, key};

    const FIRST: Guid = guid!("7c0c3b8e-5f0c-4a59-8f0a-3d5b8f3f6f21");
    const SECOND: Guid = guid!("11111111-2222-3333-4444-555555555555");

    /// A guest of `kind` on `partition`.
    const fn on(kind: Kind, partition: Guid) -> Guest {
        Guest {
            kind,
            partition: Some(partition),
        }
    }

    #[test]
    fn every_switch_has_a_name_of_its_own() {
        for switch in Switches::all().iter() {
            assert!(!key(switch).is_empty());
            assert_eq!(
                Switches::all()
                    .iter()
                    .filter(|&other| key(other) == key(switch))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn a_choice_reads_back_as_it_was_written() {
        for guest in [
            None,
            Some(on(Kind::Limine, FIRST)),
            Some(Guest {
                kind: Kind::Windows,
                partition: None,
            }),
        ] {
            for log in [
                LogFilter::default(),
                LogFilter::parse("debug").unwrap(),
                LogFilter::parse("info vtpm=debug").unwrap(),
            ] {
                let saved = Saved {
                    guest,
                    off: Switches::PMU | Switches::XHCI,
                    log,
                };
                assert_eq!(Saved::parse(&saved.to_string()), saved);
            }
        }
    }

    #[test]
    fn a_line_that_means_nothing_costs_only_itself() {
        let text = "# by hand\n\nguest = beos\nguest = windows nonsense\navic = maybe\n\
                    turbo = on\nnested\n  pmu=off  \r\nlog = loud\n";
        assert_eq!(
            Saved::parse(text),
            Saved {
                guest: None,
                off: Switches::PMU,
                log: LogFilter::default(),
            }
        );
    }

    #[test]
    fn without_a_choice_the_guest_the_loader_was_built_for_is_started() {
        let guests = [on(Kind::Windows, FIRST), on(Kind::Ubuntu, SECOND)];
        let saved = Saved::default();
        assert_eq!(saved.resolve(&guests, Kind::Ubuntu), Ok(1));
        assert_eq!(
            saved.resolve(&guests, Kind::Limine),
            Err(Unresolved::Missing)
        );
    }

    #[test]
    fn a_partition_tells_two_guests_of_a_kind_apart() {
        let guests = [on(Kind::Windows, FIRST), on(Kind::Windows, SECOND)];
        let chosen = |partition| Saved {
            guest: Some(Guest {
                kind: Kind::Windows,
                partition,
            }),
            off: Switches::empty(),
            log: LogFilter::default(),
        };
        assert_eq!(chosen(Some(SECOND)).resolve(&guests, Kind::Ubuntu), Ok(1));
        assert_eq!(
            chosen(None).resolve(&guests, Kind::Ubuntu),
            Err(Unresolved::Ambiguous)
        );
    }

    #[test]
    fn a_chosen_guest_that_is_gone_gives_way_to_the_one_built_for() {
        let saved = Saved {
            guest: Some(on(Kind::Limine, FIRST)),
            off: Switches::empty(),
            log: LogFilter::default(),
        };
        assert_eq!(
            saved.resolve(&[on(Kind::Windows, SECOND)], Kind::Windows),
            Ok(0)
        );
    }
}
