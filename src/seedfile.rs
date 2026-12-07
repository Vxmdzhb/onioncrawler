//! The crawl's seed file (`crawl --seeds`), as the admin page sees and edits
//! it through the search server.
//!
//! The crawl reads the file at the start of every run and queues each line's
//! URL again, so a seed stays a seed until its line goes. Lines are kept as
//! written: comments stay, an edit rewrites the file whole and atomically.
//! Files past [`SEED_FILE_EDIT_MAX`] are listed but not edited here; they are
//! curated lists, kept by hand.

use std::path::Path;

use crate::canonical::canonicalize;

/// The biggest seed file the admin page edits.
pub const SEED_FILE_EDIT_MAX: u64 = 4 << 20;

/// The most seeds one listing reads.
pub const SEED_LIST_MAX: usize = 20_000;

/// What an edit did.
#[derive(Debug, PartialEq, Eq)]
pub enum Edit {
    /// The file changed.
    Done,
    /// Nothing to do: already there, or not there.
    Unchanged,
    /// Not an onion or i2p URL.
    Invalid,
    /// The file is too big to edit here.
    TooBig,
}

/// The seeds in the file: its non-comment, non-blank lines, trimmed, at most
/// [`SEED_LIST_MAX`]. A missing file has none.
#[must_use]
pub fn list(path: &Path) -> Vec<String> {
    let Ok(text) = read(path) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .take(SEED_LIST_MAX)
        .map(str::to_string)
        .collect()
}

fn read(path: &Path) -> std::io::Result<String> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > SEED_FILE_EDIT_MAX => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "too big",
        )),
        Ok(_) => std::fs::read_to_string(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

fn canon(raw: &str, allow_i2p: bool) -> Option<String> {
    canonicalize(raw.trim(), None, false, allow_i2p).map(|c| c.url)
}

fn same(line: &str, url: &str, allow_i2p: bool) -> bool {
    let seed = line.split('#').next().unwrap_or("").trim();
    !seed.is_empty() && (seed == url || canon(seed, allow_i2p).as_deref() == Some(url))
}

/// Add `url` as a line, unless the file already has it.
///
/// # Errors
/// The filesystem's.
pub fn add(path: &Path, url: &str, allow_i2p: bool) -> std::io::Result<Edit> {
    let Some(url) = canon(url, allow_i2p) else {
        return Ok(Edit::Invalid);
    };
    let mut text = match read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Ok(Edit::TooBig),
        Err(e) => return Err(e),
    };
    if text.lines().any(|l| same(l, &url, allow_i2p)) {
        return Ok(Edit::Unchanged);
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&url);
    text.push('\n');
    crawlcore::atomicfile::write_atomic(path, text.as_bytes())?;
    Ok(Edit::Done)
}

/// Take out every line that is `url` (as written, or in canonical form).
///
/// # Errors
/// The filesystem's.
pub fn remove(path: &Path, url: &str, allow_i2p: bool) -> std::io::Result<Edit> {
    let url = canon(url, allow_i2p).unwrap_or_else(|| url.trim().to_string());
    if url.is_empty() {
        return Ok(Edit::Invalid);
    }
    let text = match read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Ok(Edit::TooBig),
        Err(e) => return Err(e),
    };
    let kept: Vec<&str> = text.lines().filter(|l| !same(l, &url, allow_i2p)).collect();
    if kept.len() == text.lines().count() {
        return Ok(Edit::Unchanged);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    crawlcore::atomicfile::write_atomic(path, out.as_bytes())?;
    Ok(Edit::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

    #[test]
    fn add_list_and_remove_keep_the_comments() {
        let dir = std::env::temp_dir().join(format!("onion-seedfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("seeds.txt");
        assert!(list(&f).is_empty(), "a missing file has no seeds");
        std::fs::write(&f, "# my seeds\nhttp://b234567abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu.onion/ # B\n").unwrap();
        assert_eq!(
            add(&f, &format!("http://{}/", A.to_uppercase()), false).unwrap(),
            Edit::Done
        );
        assert_eq!(
            add(&f, &format!("http://{A}/"), false).unwrap(),
            Edit::Unchanged
        );
        assert_eq!(
            add(&f, "https://example.com/", false).unwrap(),
            Edit::Invalid
        );
        let seeds = list(&f);
        assert_eq!(seeds.len(), 2, "{seeds:?}");
        assert_eq!(seeds[1], format!("http://{A}/"));
        assert_eq!(
            remove(&f, &format!("http://{A}/"), false).unwrap(),
            Edit::Done
        );
        assert_eq!(
            remove(&f, &format!("http://{A}/"), false).unwrap(),
            Edit::Unchanged
        );
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.starts_with("# my seeds\n") && text.contains("# B"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
