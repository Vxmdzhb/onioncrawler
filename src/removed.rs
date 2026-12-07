//! What the admin took out of the onion index, kept beside it as
//! `<db>.removed`.
//!
//! One rule per line, `#` comments allowed:
//!
//! ```text
//! host abc…xyz.onion              # the host: its pages, and never crawled again
//! url  http://abc…xyz.onion/page  # one page (canonical form)
//! ```
//!
//! The search server writes it (`POST /remove`, `POST /allow`) and takes a
//! removal out of what it answers at once. The crawl, which holds the store
//! for its whole run, reads it as it starts and every few seconds after, and
//! deletes the pages from the store it saves. So a removal holds even while a
//! crawl runs, which a `/purge` (it needs the store) can't. Taking a line off
//! the list brings the host or page back on a later crawl.
//!
//! [`Store::apply_removals`](crate::store::Store::apply_removals) does the
//! work on a store.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::canonical::canonicalize;
use crate::onion::normalize_host;

/// The file's size limit: a list an admin keeps by hand.
pub const REMOVED_MAX_BYTES: u64 = 512 * 1024;

/// The removed hosts and pages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// Normalised hosts.
    pub hosts: BTreeSet<String>,
    /// Canonical URLs.
    pub urls: BTreeSet<String>,
}

/// What kind of rule a line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A host.
    Host,
    /// One page.
    Url,
}

/// A host as the list keeps it, or `None` when it isn't an onion or i2p host
/// name (so a line can't hold anything else).
#[must_use]
pub fn clean_host(raw: &str) -> Option<String> {
    let h = normalize_host(raw);
    let ok = !h.is_empty()
        && h.len() <= 255
        && (h.ends_with(".onion") || h.ends_with(".i2p"))
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !h.starts_with('.')
        && !h.contains("..");
    ok.then_some(h)
}

/// A page's URL as the list keeps it (the crawler's canonical form).
#[must_use]
pub fn clean_url(raw: &str) -> Option<String> {
    canonicalize(raw.trim(), None, true, true).map(|c| c.url)
}

impl Removed {
    /// Parse the file's text; lines that aren't rules are skipped.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut x = Removed::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next(), parts.next()) {
                (Some("host"), Some(h), None) => {
                    x.add(Kind::Host, h);
                }
                (Some("url"), Some(u), None) => {
                    x.add(Kind::Url, u);
                }
                _ => {}
            }
        }
        x
    }

    /// The file's text: hosts, then pages, sorted, one per line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out =
            String::from("# Taken out of the onion index by the admin (Admin → Engines).\n");
        for h in &self.hosts {
            out.push_str("host ");
            out.push_str(h);
            out.push('\n');
        }
        for u in &self.urls {
            out.push_str("url ");
            out.push_str(u);
            out.push('\n');
        }
        out
    }

    /// Whether nothing is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.urls.is_empty()
    }

    /// Add a rule; `false` if the value isn't an onion host or URL.
    pub fn add(&mut self, kind: Kind, value: &str) -> bool {
        match kind {
            Kind::Host => clean_host(value).is_some_and(|h| {
                self.hosts.insert(h);
                true
            }),
            Kind::Url => clean_url(value).is_some_and(|u| {
                self.urls.insert(u);
                true
            }),
        }
    }

    /// Remove a rule; `true` if it was there.
    pub fn remove(&mut self, kind: Kind, value: &str) -> bool {
        match kind {
            Kind::Host => clean_host(value).is_some_and(|h| self.hosts.remove(&h)),
            Kind::Url => {
                clean_url(value).is_some_and(|u| self.urls.remove(&u)) || self.urls.remove(value)
            }
        }
    }
}

/// `<db>.removed`.
#[must_use]
pub fn path_for(db: &str) -> PathBuf {
    PathBuf::from(format!("{db}.removed"))
}

/// The file's text; empty when it is missing, unreadable or too big.
#[must_use]
pub fn read_text(db: &str) -> String {
    let path = path_for(db);
    match std::fs::metadata(&path) {
        Ok(m) if m.len() <= REMOVED_MAX_BYTES => std::fs::read_to_string(&path).unwrap_or_default(),
        _ => String::new(),
    }
}

/// Read `<db>.removed`.
#[must_use]
pub fn load(db: &str) -> Removed {
    Removed::parse(&read_text(db))
}

/// Write `<db>.removed` whole (atomically).
///
/// # Errors
/// The filesystem's, or `InvalidData` past [`REMOVED_MAX_BYTES`].
pub fn save(db: &str, list: &Removed) -> std::io::Result<()> {
    let text = list.to_text();
    if text.len() as u64 > REMOVED_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the list is full",
        ));
    }
    crawlcore::atomicfile::write_atomic(path_for(db), text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

    #[test]
    fn only_onion_hosts_and_urls_go_in() {
        let mut x = Removed::default();
        assert!(x.add(Kind::Host, &A.to_uppercase()));
        assert!(!x.add(Kind::Host, "example.com"));
        assert!(!x.add(Kind::Host, "a b.onion"));
        assert!(x.add(Kind::Url, &format!("http://{A}/page")));
        assert!(!x.add(Kind::Url, "javascript:alert(1)"));
        assert!(!x.add(Kind::Url, "https://example.com/"));
        let back = Removed::parse(&format!("{}\nnonsense\nhost evil.com\n", x.to_text()));
        assert_eq!(back, x);
        assert!(back.hosts.contains(A));
        let mut y = back;
        assert!(y.remove(Kind::Host, A));
        assert!(!y.remove(Kind::Host, A));
        assert!(y.remove(Kind::Url, &format!("http://{A}/page")));
        assert!(y.is_empty());
    }

    #[test]
    fn saved_beside_the_store() {
        let dir = std::env::temp_dir().join(format!("onion-removed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("crawl.db").to_string_lossy().to_string();
        assert!(load(&db).is_empty());
        let mut x = Removed::default();
        x.add(Kind::Host, A);
        save(&db, &x).unwrap();
        assert_eq!(load(&db), x);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
