use std::{fmt, str::FromStr};

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};
use uuid::{NoContext, Timestamp as UuidTimestamp, Uuid};

/// Time-ordered event identifier (UUID v7), so the creation day is recoverable
/// from the id alone.
///
/// The inner UUID is always v7: every constructor path enforces it (`new_at`
/// generates v7; `FromStr` and `Deserialize`, which goes through `FromStr`,
/// reject other versions). The field is private, so `day()` cannot panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct EventId(Uuid);

#[derive(Debug)]
pub enum EventIdError {
    Parse(uuid::Error),
    NotV7,
}

impl fmt::Display for EventIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "invalid event id: {e}"),
            Self::NotV7 => f.write_str("invalid event id: not a UUID v7"),
        }
    }
}

impl std::error::Error for EventIdError {}

impl EventId {
    /// A fresh v7 id whose embedded timestamp is `at`.
    pub fn new_at(at: Timestamp) -> Self {
        let secs = at.as_second().max(0) as u64;
        let ts = UuidTimestamp::from_unix(NoContext, secs, at.subsec_nanosecond().max(0) as u32);
        Self(Uuid::new_v7(ts))
    }

    /// UTC calendar day embedded in the id.
    ///
    /// `None` when the 48-bit millisecond timestamp is beyond jiff's range
    /// (year 9999): such an id parses as a valid v7 but names no real day.
    pub fn day(&self) -> Option<Date> {
        let (secs, nanos) = self.0.get_timestamp()?.to_unix();
        let ts = Timestamp::new(i64::try_from(secs).ok()?, i32::try_from(nanos).ok()?).ok()?;
        Some(TimeZone::UTC.to_datetime(ts).date())
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl TryFrom<String> for EventId {
    type Error = EventIdError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl FromStr for EventId {
    type Err = EventIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let u = Uuid::parse_str(s).map_err(EventIdError::Parse)?;
        if u.get_version_num() != 7 {
            return Err(EventIdError::NotV7);
        }
        Ok(Self(u))
    }
}

/// Stable process identity across pid reuse: `{boot_id[..8]}-{pid}-{start_ns}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityId(String);

impl EntityId {
    /// Uses the first 8 characters of `boot_id`, or all of it when shorter.
    pub fn new(boot_id: &str, pid: u32, start_ns: u64) -> Self {
        let end = boot_id
            .char_indices()
            .nth(8)
            .map_or(boot_id.len(), |(i, _)| i);
        Self(format!("{}-{pid}-{start_ns}", &boot_id[..end]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
