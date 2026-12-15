//! The userspace half of the in-kernel watchdog: `HEARTBEAT[0]` holds the
//! `CLOCK_BOOTTIME` ns of the daemon's last beat, and the kernel's
//! `enforcing()` treats a beat older than `CONFIG[HEARTBEAT_TIMEOUT_NS]` as a
//! dead daemon and falls open.

use std::io;
use std::sync::Mutex;

use aya::maps::{Array, MapData};

use crate::clock::boottime_ns;

/// Beat interval. The daemon's main loop calls [`Heartbeat::beat`] this often.
pub const INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

pub struct Heartbeat {
    map: Mutex<Array<MapData, u64>>,
}

impl Heartbeat {
    pub fn new(map: Array<MapData, u64>) -> Self {
        Self {
            map: Mutex::new(map),
        }
    }

    /// Writes the current `CLOCK_BOOTTIME` ns into `HEARTBEAT[0]` and
    /// returns it.
    pub fn beat(&self) -> io::Result<u64> {
        let now = boottime_ns()?;
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        map.set(0, &now, 0).map_err(io::Error::other)?;
        Ok(now)
    }
}
