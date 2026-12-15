//! `trueroot enforce rearm`: clears the boot assessment's observe-only
//! latch (W1 Task 12).

use crate::boot_assess;
use crate::config::Config;

/// Exit 0 once the state is cleared; [`super::EXIT_PERMISSION`] when it
/// cannot be written for lack of permission, [`super::EXIT_ERROR`] otherwise.
pub fn rearm(cfg: &Config) -> u8 {
    let path = cfg.state_dir.join(boot_assess::STATE_FILE);
    match boot_assess::rearm(&path) {
        Ok(()) => {
            println!(
                "boot assessment cleared ({}); restart the daemon to arm enforcement",
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("trueroot: writing {}: {e}", path.display());
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                super::EXIT_PERMISSION
            } else {
                super::EXIT_ERROR
            }
        }
    }
}
