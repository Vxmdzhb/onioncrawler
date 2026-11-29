//! Seeds submitted while another process is writing the store.
//!
//! The store has one writer at a time ([`crawlcore::storefile::WriterLease`]),
//! and a crawl holds that lease for its whole run, which can last hours. A
//! `POST /add` arriving meanwhile used to be refused with a 503, so seeds could
//! only be queued between two crawls.
//!
//! Now such a seed is checked against the published store (duplicates,
//! blocklists and caps, as for any submission), then appended to a small file
//! beside the store, `<db>.inbox`. Whoever holds the lease next takes the seeds
//! in: the crawl, every few seconds while it runs and when it starts; or the
//! search server, on its next write. A seed is therefore never lost and is
//! crawled in the current run when the crawler is busy.
//!
//! One seed per line, `P <url>` for a public submission and `A <url>` for an
//! admin one, so the caps a public seed is held to still apply when it is taken
//! in. Appends and drains hold an exclusive lock on the file itself.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The most bytes the inbox may hold. Past this, submissions are refused with
/// "queue full" until the next writer drains it, so a flood of public seeds
/// during a long crawl cannot fill the disk.
pub const MAX_INBOX_BYTES: u64 = 1 << 20;

/// The longest URL kept; longer lines are dropped as garbage.
pub const MAX_URL_LEN: usize = 2048;

/// A seed waiting in the inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    /// Submitted with the admin token: no public caps.
    pub trusted: bool,
    pub url: String,
}

/// The inbox of one store.
#[derive(Clone, Debug)]
pub struct Inbox {
    path: PathBuf,
}

/// Why an append was refused.
#[derive(Debug)]
pub enum AppendError {
    /// The inbox is at [`MAX_INBOX_BYTES`].
    Full,
    Io(io::Error),
}

impl From<io::Error> for AppendError {
    fn from(e: io::Error) -> Self {
        AppendError::Io(e)
    }
}

impl Inbox {
    /// The inbox beside `db`: `crawl.db` → `crawl.db.inbox`.
    #[must_use]
    pub fn for_store(db: impl AsRef<Path>) -> Self {
        let db = db.as_ref();
        let mut name = db.file_name().unwrap_or_default().to_os_string();
        name.push(".inbox");
        Inbox {
            path: db.with_file_name(name),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&self.path)
    }

    /// Append seeds. All of them or none: refused whole when they would take
    /// the file past [`MAX_INBOX_BYTES`].
    ///
    /// # Errors
    /// [`AppendError::Full`], or the filesystem's error.
    pub fn append(&self, trusted: bool, urls: &[String]) -> Result<(), AppendError> {
        let mut text = String::new();
        for u in urls {
            let u = u.trim();
            if u.is_empty() || u.len() > MAX_URL_LEN || u.contains(['\n', '\r']) {
                continue;
            }
            text.push_str(if trusted { "A " } else { "P " });
            text.push_str(u);
            text.push('\n');
        }
        if text.is_empty() {
            return Ok(());
        }
        let mut file = self.open()?;
        file.lock()?;
        let len = file.metadata()?.len();
        if len + text.len() as u64 > MAX_INBOX_BYTES {
            return Err(AppendError::Full);
        }
        file.write_all(text.as_bytes())?;
        file.sync_data()?;
        Ok(())
    }

    /// Take every waiting seed out of the inbox. The caller holds the store's
    /// writer lease and puts them in the store it then writes.
    ///
    /// If the caller crashes before writing, the seeds are lost; they were
    /// only ever suggestions, and the submitter was told "queued", not
    /// "crawled".
    ///
    /// # Errors
    /// The filesystem's error. A missing inbox is empty, not an error.
    pub fn drain(&self) -> io::Result<Vec<Queued>> {
        let mut file = match OpenOptions::new().read(true).write(true).open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        file.lock()?;
        file.seek(SeekFrom::Start(0))?;
        let mut out = Vec::new();
        for line in BufReader::new(&file).lines() {
            let line = line?;
            let (trusted, url) = match line.split_once(' ') {
                Some(("A", u)) => (true, u),
                Some(("P", u)) => (false, u),
                _ => continue,
            };
            if !url.is_empty() && url.len() <= MAX_URL_LEN {
                out.push(Queued {
                    trusted,
                    url: url.to_string(),
                });
            }
        }
        file.set_len(0)?;
        file.sync_data()?;
        Ok(out)
    }

    /// How many bytes are waiting, 0 when there is no inbox.
    #[must_use]
    pub fn pending_bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map_or(0, |m| m.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oc-inbox-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("crawl.db")
    }

    #[test]
    fn sits_beside_the_store() {
        let i = Inbox::for_store("/data/onion/crawl.db");
        assert_eq!(i.path(), Path::new("/data/onion/crawl.db.inbox"));
    }

    #[test]
    fn append_then_drain_round_trips_and_empties() {
        let i = Inbox::for_store(tmp("rt"));
        i.append(false, &["http://a.onion/".into(), "  ".into()])
            .unwrap();
        i.append(true, &["http://b.onion/x".into()]).unwrap();
        let got = i.drain().unwrap();
        assert_eq!(
            got,
            vec![
                Queued {
                    trusted: false,
                    url: "http://a.onion/".into()
                },
                Queued {
                    trusted: true,
                    url: "http://b.onion/x".into()
                },
            ]
        );
        assert!(i.drain().unwrap().is_empty());
        assert_eq!(i.pending_bytes(), 0);
    }

    #[test]
    fn a_missing_inbox_is_empty() {
        let i = Inbox::for_store(tmp("missing"));
        assert!(i.drain().unwrap().is_empty());
    }

    #[test]
    fn line_breaks_cannot_smuggle_a_trusted_seed() {
        let i = Inbox::for_store(tmp("smuggle"));
        i.append(false, &["http://a.onion/\nA http://evil.onion/".into()])
            .unwrap();
        assert!(i.drain().unwrap().is_empty());
    }

    #[test]
    fn refuses_past_the_size_cap() {
        let i = Inbox::for_store(tmp("full"));
        let long = format!("http://a.onion/{}", "x".repeat(MAX_URL_LEN - 20));
        let batch: Vec<String> = std::iter::repeat_n(long, 200).collect();
        let mut accepted = 0;
        loop {
            match i.append(false, &batch) {
                Ok(()) => accepted += 1,
                Err(AppendError::Full) => break,
                Err(AppendError::Io(e)) => panic!("{e}"),
            }
        }
        assert!(accepted > 0);
        assert!(i.pending_bytes() <= MAX_INBOX_BYTES);
    }
}
