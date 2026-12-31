//! Folder markers: a small hidden file in each folder that says when it was
//! scanned and what was in it.
//!
//! NOTE(2026-12-31, alvonellos): wanted to see on the drive itself what has been
//! scanned, without keeping that in memory: a hidden file per folder with a hash
//! of the hashes of its files and of the roots of its subfolders.
//!
//! NOTE(2026-12-31, Claude): a marker is a hint for people and never a reason to
//! skip a file, because malware can write a marker as easily as we can. Only the
//! ledger decides what is known. For the same reason:
//!
//! * markers are written only when asked for, since a scan otherwise only reads;
//! * a file that merely has the right name is never overwritten or removed;
//! * the scan passes over a file only if it is exactly a marker, which has room
//!   for nothing but numbers and one hash. Anything else is scanned as usual.
//!
//! Names are hashed relative to their folder, so a flash drive keeps the same
//! roots when another computer gives it another letter.

use crate::error::{Error, Result};
use crate::hashing::{hex, unhex};
use crate::index::{Index, file_leaf};
use crate::merkle::{Builder, Node, leaf};
use crate::meta::{Millis, open_regular};
use crate::paths::{decode, encode, tidy};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, MAIN_SEPARATOR, Path, PathBuf};

/// The name of every marker.
pub const FILE_NAME: &str = ".glorfindel";

/// Far more than any marker needs.
const MAX_BYTES: u64 = 512;

/// What one marker says.
///
/// ```
/// use glorfindel_core::marker::Marker;
/// let marker = Marker { scanned: 5, files: 2, unreadable: 0, root: [7; 32] };
/// assert_eq!(Marker::parse(&marker.to_text()), Some(marker));
/// assert_eq!(Marker::parse("#!/bin/sh"), None);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marker {
    /// When the scan finished.
    pub scanned: Millis,
    /// Files in this folder and everything below it.
    pub files: u64,
    /// How many of those could not be read. They are unknown.
    pub unreadable: u64,
    /// Merkle root over the files and the roots of the subfolders.
    pub root: Node,
}

impl Marker {
    /// The contents of the file.
    pub fn to_text(&self) -> String {
        format!(
            "glorfindel folder marker 1\nscanned {}\nfiles {}\nunreadable {}\nroot {}\n",
            self.scanned,
            self.files,
            self.unreadable,
            hex(&self.root)
        )
    }

    /// Read a marker. Even one extra space makes it something else.
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines().skip(1);
        let mut value = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(' ');
        let marker = Self {
            scanned: value("scanned")?.parse().ok()?,
            files: value("files")?.parse().ok()?,
            unreadable: value("unreadable")?.parse().ok()?,
            root: unhex(value("root")?)?.try_into().ok()?,
        };
        // Comparing with our own writing also checks the first line, and leaves
        // no room to hide anything in odd spellings of a number.
        (marker.to_text() == text).then_some(marker)
    }

    /// The same contents, whenever they were scanned.
    fn same_contents(&self, other: &Self) -> bool {
        (self.root, self.files, self.unreadable) == (other.root, other.files, other.unreadable)
    }
}

/// What is at the place where a folder's marker belongs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing.
    Nothing,
    /// A marker. Whether it tells the truth is another matter.
    Marker(Marker),
    /// Something else with the same name. It is left alone.
    Other,
}

/// Look for a marker in `folder`.
pub fn find(folder: &Path) -> Found {
    let path = folder.join(FILE_NAME);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Found::Nothing,
        Err(_) => return Found::Other,
    };
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Found::Other;
    }
    let mut text = String::new();
    let read = open_regular(&path).and_then(|f| f.take(MAX_BYTES + 1).read_to_string(&mut text));
    match read.ok().and_then(|_| Marker::parse(&text)) {
        Some(marker) => Found::Marker(marker),
        None => Found::Other,
    }
}

/// Whether `path` is a genuine marker file, which a scan may pass over.
pub fn is_marker(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == FILE_NAME)
        && path
            .parent()
            .is_some_and(|folder| matches!(find(folder), Found::Marker(_)))
}

/// Folders where one more file could do harm: programs on a Mac are signed as a
/// whole folder, and Git's own folder is Git's.
///
/// ```
/// use glorfindel_core::marker::delicate;
/// use std::path::Path;
/// assert!(delicate(Path::new("/Applications/Safari.app/Contents")));
/// assert!(!delicate(Path::new("/home/me/Downloads")));
/// ```
pub fn delicate(folder: &Path) -> bool {
    const BUNDLES: [&str; 8] = [
        "app",
        "appex",
        "bundle",
        "framework",
        "kext",
        "pkg",
        "plugin",
        "xpc",
    ];
    folder.components().any(|part| {
        let Component::Normal(name) = part else {
            return false;
        };
        let ending = Path::new(name).extension().and_then(|e| e.to_str());
        name == ".git" || ending.is_some_and(|e| BUNDLES.iter().any(|b| b.eq_ignore_ascii_case(e)))
    })
}

/// A folder whose files are still being added up.
struct Open {
    /// Its path with a separator at the end.
    prefix: String,
    tree: Builder,
    files: u64,
    unreadable: u64,
}

impl Open {
    fn new(prefix: String) -> Self {
        Self {
            prefix,
            tree: Builder::default(),
            files: 0,
            unreadable: 0,
        }
    }
}

/// Work out what the marker of `top` and of each folder below it should say,
/// from what is recorded. Subfolders come before the folder that holds them.
///
/// NOTE(2026-12-31, Claude): records come sorted by path, so everything in one
/// folder comes together, and only the folders on the way down to the current
/// file are in memory. Names that are not valid text are stored in another form
/// and sort elsewhere. Their folders get no marker, which is better than a
/// marker that leaves a file out.
pub fn each_folder(
    index: &Index,
    top: &Path,
    scanned: Millis,
    mut visit: impl FnMut(&Path, Marker) -> Result<()>,
) -> Result<()> {
    let mut prefix = encode(top);
    if !prefix.ends_with(MAIN_SEPARATOR) {
        prefix.push(MAIN_SEPARATOR);
    }
    let mut odd: HashSet<PathBuf> = HashSet::new();
    index.each_file("\u{1}", |path, _| {
        let path = decode(path);
        odd.extend(path.ancestors().skip(1).map(Path::to_owned));
        Ok(())
    })?;
    let mut close = |open: Open, parent: Option<&mut Open>| {
        let marker = Marker {
            scanned,
            files: open.files,
            unreadable: open.unreadable,
            root: open.tree.root(),
        };
        if let Some(parent) = parent {
            let name = open.prefix[parent.prefix.len()..].trim_end_matches(MAIN_SEPARATOR);
            parent.tree.push(folder_leaf(name, &marker.root));
            parent.files += open.files;
            parent.unreadable += open.unreadable;
        }
        // Collecting drops the separator at the end, except in "/" and "C:\".
        let path: PathBuf = Path::new(&open.prefix).components().collect();
        if odd.contains(&path) {
            return Ok(());
        }
        visit(&path, marker)
    };
    let mut open = vec![Open::new(prefix.clone())];
    index.each_file(&prefix, |path, sha256| {
        while open.len() > 1 && open.last().is_some_and(|o| !path.starts_with(&o.prefix)) {
            if let Some(done) = open.pop() {
                close(done, open.last_mut())?;
            }
        }
        let start = open.last().map_or(0, |o| o.prefix.len());
        for (at, _) in path[start..].match_indices(MAIN_SEPARATOR) {
            open.push(Open::new(path[..=start + at].to_owned()));
        }
        if let Some(folder) = open.last_mut() {
            let name = &path[folder.prefix.len()..];
            folder.tree.push(file_leaf(name, sha256));
            folder.files += 1;
            folder.unreadable += u64::from(sha256.is_none());
        }
        Ok(())
    })?;
    while let Some(done) = open.pop() {
        let empty = done.files == 0;
        // Only `top` can be empty. It may not be a folder at all.
        if !empty {
            close(done, open.last_mut())?;
        }
    }
    Ok(())
}

/// The Merkle leaf for a subfolder. The first byte sequence can't start a file's
/// leaf, which begins with the length of a name, so the two can't be confused.
fn folder_leaf(name: &str, root: &Node) -> Node {
    let mut data = u64::MAX.to_le_bytes().to_vec();
    data.extend(name.as_bytes());
    data.extend(root);
    leaf(&data)
}

/// What [`write()`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Written {
    /// Folders that now have an up-to-date marker.
    pub marked: u64,
    /// Folders left out because they were not allowed.
    pub left_out: u64,
    /// Folders where it did not work, for example for lack of rights, or
    /// because another file has the name.
    pub failed: u64,
}

/// Put a marker in `top` and every folder below it that holds recorded files.
/// `allowed` can refuse a folder. [`delicate`] folders are always left out.
///
/// NOTE(2026-12-31, Claude; found in review): a folder that was scanned earlier
/// may have been replaced by a link since. Its recorded files can still be
/// reached through the link, so each folder must be at its true location, or a
/// marker would end up somewhere that was never scanned.
pub fn write(
    index: &Index,
    top: &Path,
    scanned: Millis,
    allowed: impl Fn(&Path) -> bool,
) -> Result<Written> {
    let mut done = Written::default();
    each_folder(index, top, scanned, |folder, marker| {
        let moved = tidy(folder).is_ok_and(|real| real != folder);
        if moved || delicate(folder) || !allowed(folder) {
            done.left_out += 1;
        } else if put(folder, &marker).is_ok() {
            done.marked += 1;
        } else {
            done.failed += 1;
        }
        Ok(())
    })?;
    Ok(done)
}

fn put(folder: &Path, marker: &Marker) -> Result<()> {
    let path = folder.join(FILE_NAME);
    match find(folder) {
        Found::Nothing => {}
        Found::Marker(old) if old == *marker => return Ok(()),
        Found::Marker(_) => fs::remove_file(&path).map_err(|e| Error::io(&path, e))?,
        Found::Other => return Err(Error::io(&path, ErrorKind::AlreadyExists.into())),
    }
    let mut options = fs::OpenOptions::new();
    // Fails if anything is there, even a link, so that a link planted in the
    // meantime can't make us write to another file.
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const HIDDEN: u32 = 2;
        options.attributes(HIDDEN);
    }
    let written = options
        .open(&path)
        .and_then(|mut file| file.write_all(marker.to_text().as_bytes()));
    written.map_err(|e| Error::io(&path, e))
}

/// How a folder's marker compares with what is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    /// It has the root that the records give.
    Same,
    /// It has another root: files were scanned since, or someone changed it.
    Different,
    /// There is no marker.
    Missing,
    /// Another file has the marker's name.
    Other,
}

/// Compare the markers in `top` and below with what is recorded.
pub fn check(index: &Index, top: &Path, mut visit: impl FnMut(&Path, Match)) -> Result<()> {
    each_folder(index, top, 0, |folder, expected| {
        let result = match find(folder) {
            Found::Marker(marker) if marker.same_contents(&expected) => Match::Same,
            Found::Marker(_) => Match::Different,
            Found::Nothing => Match::Missing,
            Found::Other => Match::Other,
        };
        visit(folder, result);
        Ok(())
    })
}

/// Take out every marker in `top` and below, without following links. Folders
/// in `exclude` are not entered. Returns how many were removed, and how many
/// times it failed: a marker that stayed, or a folder that could not be read and
/// may still hold some.
pub fn remove(top: &Path, exclude: &[PathBuf]) -> (u64, u64) {
    let (mut removed, mut failed) = (0, 0);
    let mut folders = vec![top.to_owned()];
    while let Some(folder) = folders.pop() {
        if exclude.contains(&folder) {
            continue;
        }
        if matches!(find(&folder), Found::Marker(_)) {
            match fs::remove_file(folder.join(FILE_NAME)) {
                Ok(()) => removed += 1,
                Err(_) => failed += 1,
            }
        }
        let Ok(entries) = fs::read_dir(&folder) else {
            failed += 1;
            continue;
        };
        for entry in entries {
            match entry.and_then(|entry| Ok((entry.file_type()?, entry.path()))) {
                Ok((kind, path)) if kind.is_dir() => folders.push(path),
                Ok(_) => {}
                Err(_) => failed += 1,
            }
        }
    }
    (removed, failed)
}

#[cfg(test)]
mod tests;
