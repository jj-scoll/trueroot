//! The sweep's view of the filesystem: which directories to walk, and the
//! regular files under them.

use std::path::{Path, PathBuf};

use super::files::Entry;
use super::opener::HangFs;
use super::rules::path_is_excluded;

/// A directory more than this many levels below a watch directory is not
/// entered.
pub const MAX_DEPTH: usize = 16;

/// The directories `av_watch_dirs` names: `~` and `~/x` once per home, an
/// absolute path as it is. Anything else is ignored with a warning.
/// Duplicates are dropped.
pub fn expand_watch_dirs(dirs: &[String], homes: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    for dir in dirs {
        if dir == "~" {
            homes.iter().cloned().for_each(&mut add);
        } else if let Some(rest) = dir.strip_prefix("~/") {
            homes.iter().map(|h| h.join(rest)).for_each(&mut add);
        } else if Path::new(dir).is_absolute() {
            add(PathBuf::from(dir));
        } else {
            log::warn!("av_watch_dirs: {dir:?} is neither absolute nor under ~; ignored");
        }
    }
    out
}

/// Calls `f` for every regular file under `root`. Symlinks are not
/// followed (`root` itself included), nothing under `excluded` or on a
/// hang-prone mount is touched, and directories below [`MAX_DEPTH`] are
/// left alone. What cannot be read is passed over. `list` gives the contents
/// of a directory ([`super::files::list`]), and ends the walk with `false`.
pub fn walk(
    root: &Path,
    excluded: &[PathBuf],
    hang: &HangFs,
    mut list: impl FnMut(&Path, &mut dyn FnMut(Entry)) -> bool,
    mut f: impl FnMut(&Path, &Entry),
) {
    let mut dirs = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        // Asked before the directory is read: listing a dead network mount
        // is what must not happen.
        if path_is_excluded(&dir, excluded) || hang.is_hang(&dir) {
            continue;
        }
        let goes_on = list(&dir, &mut |entry| {
            let path = dir.join(&entry.name);
            if !entry.is_dir {
                if !path_is_excluded(&path, excluded) {
                    f(&path, &entry);
                }
            } else if depth < MAX_DEPTH {
                dirs.push((path, depth + 1));
            }
        });
        if !goes_on {
            return;
        }
    }
}
