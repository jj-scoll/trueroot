//! How a [`crate::CompiledPolicy`] is written down for another process of this
//! program.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use trueroot_common::InodeKey;

/// A path, whatever bytes a user has put in it: one char each.
#[derive(Serialize, Deserialize)]
struct Raw(String);

impl From<&Path> for Raw {
    fn from(path: &Path) -> Self {
        let bytes = path.as_os_str().as_bytes().iter();
        Self(bytes.map(|&b| char::from(b)).collect())
    }
}

impl Raw {
    fn path<E: Error>(self) -> Result<PathBuf, E> {
        let bytes: Result<Vec<u8>, _> = self.0.chars().map(u8::try_from).collect();
        Ok(OsString::from_vec(bytes.map_err(E::custom)?).into())
    }
}

/// For `#[serde(with)]` on one path.
pub mod path {
    use super::*;

    pub fn serialize<S: Serializer>(path: &Path, s: S) -> Result<S::Ok, S::Error> {
        Raw::from(path).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        Raw::deserialize(d)?.path()
    }
}

/// The same on a list.
pub mod paths {
    use super::*;

    pub fn serialize<S: Serializer>(paths: &[PathBuf], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(paths.iter().map(|path| Raw::from(path.as_path())))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
        let raw = Vec::<Raw>::deserialize(d)?.into_iter();
        raw.map(Raw::path).collect()
    }
}

/// The same on a path that may be missing.
pub(crate) mod option {
    use super::*;

    pub fn serialize<S: Serializer>(path: &Option<PathBuf>, s: S) -> Result<S::Ok, S::Error> {
        path.as_deref().map(Raw::from).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
        Option::<Raw>::deserialize(d)?.map(Raw::path).transpose()
    }
}

/// The same on paths with their keys.
pub(crate) mod keyed {
    use super::*;

    pub fn serialize<S: Serializer>(rows: &[(InodeKey, PathBuf)], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(
            rows.iter()
                .map(|(key, path)| (key, Raw::from(path.as_path()))),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(InodeKey, PathBuf)>, D::Error> {
        let rows = Vec::<(InodeKey, Raw)>::deserialize(d)?.into_iter();
        rows.map(|(key, raw)| Ok((key, raw.path()?))).collect()
    }
}

/// One of the texts this program has in it. Not `&'static str` in a field,
/// which `serde` would borrow from what it reads.
pub(crate) type Text = &'static str;

/// Reads a [`Text`].
pub(crate) fn text<'de, D: Deserializer<'de>>(d: D) -> Result<Text, D::Error> {
    let text = String::deserialize(d)?;
    let known = [
        "OBJ_CLASS",
        "DIR_CLASS",
        "NAMED",
        crate::check::NOT_COVERED,
        crate::check::OF_ANOTHER_RULE,
    ];
    let known = known.into_iter().find(|known| *known == text);
    known.ok_or_else(|| D::Error::custom(format!("unknown text {text:?}")))
}
