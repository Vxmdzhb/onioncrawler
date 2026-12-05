//! Operator-configurable abuse filtering (REQUIRED, not optional).
//!
//! Four lists, shipped empty for the operator to fill: a **host** blocklist
//! (onion addresses never to index), a **keyword** blocklist (if any keyword
//! appears in a page's title/text the page is dropped), a **media** blocklist
//! (one hex SHA-256 per line; a downloaded media resource whose bytes hash to a
//! listed digest drops the page — the Ahmia-grade media-hash path), and a
//! **pattern** list of regular expressions ([`crate::pattern`]), each looking
//! at a page's title and text, or only at one of them, its URL or its host
//! (see [`PatternScope`]). A fifth, **host_md5s**, holds Ahmia-format
//! `md5(onion_domain)` digests so an operator can subscribe to a published
//! banned-domain hash list without ever holding the plaintext onion addresses.
//!
//! Operators of any legitimate onion search index MUST configure this to exclude
//! abusive material, in particular CSAM. `abuse.page_blocked` is on the hot path:
//! it is checked on every page before it can be stored, and a hit means the page
//! is never indexed.
//!
//! Ported from the Python `abuse.py`; cross-checked byte-identical in
//! `tests/xcheck_abuse.rs`. Hashing comes from the shared [`crawlcore::hash`].

use crate::onion::normalize_host;
use crate::pattern::RegexSet;
use crawlcore::hash::{md5, sha256, to_hex};
use std::collections::HashSet;
use std::sync::Arc;

/// How much of a page's text the patterns read: the first MiB. Matching is
/// linear, but a crawler fetching a page of many megabytes should not spend
/// all its time there; what abuse material a page carries is near its top.
pub const MAX_PATTERN_SCAN: usize = 1 << 20;

/// Where a pattern of the pattern list looks. An entry names it with a prefix
/// (`url:\.php\?id=`); one without a prefix looks at the title and the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternScope {
    /// The title and the text (`page:`, or no prefix).
    Page,
    /// The title only (`title:`).
    Title,
    /// The text only (`text:`).
    Text,
    /// The page's URL (`url:`).
    Url,
    /// The onion host (`host:`): a matching host is not crawled at all, like
    /// one on the host list.
    Host,
}

impl PatternScope {
    const PREFIXED: [Self; 5] = [Self::Page, Self::Title, Self::Text, Self::Url, Self::Host];

    /// The prefix that names the scope.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Page => "page:",
            Self::Title => "title:",
            Self::Text => "text:",
            Self::Url => "url:",
            Self::Host => "host:",
        }
    }

    /// An entry's scope and its pattern.
    #[must_use]
    pub fn split(entry: &str) -> (Self, &str) {
        for scope in Self::PREFIXED {
            let p = scope.prefix();
            if entry.len() >= p.len()
                && entry.is_char_boundary(p.len())
                && entry[..p.len()].eq_ignore_ascii_case(p)
            {
                return (scope, &entry[p.len()..]);
            }
        }
        (Self::Page, entry)
    }
}

/// The pattern list, compiled: one program per scope.
#[derive(Debug, Clone, Default)]
struct Patterns {
    page: RegexSet,
    title: RegexSet,
    text: RegexSet,
    url: RegexSet,
    host: RegexSet,
}

impl Patterns {
    fn is_empty(&self) -> bool {
        self.page.is_empty()
            && self.title.is_empty()
            && self.text.is_empty()
            && self.url.is_empty()
            && self.host.is_empty()
    }
}

/// The first [`MAX_PATTERN_SCAN`] bytes of `s`, cut on a character boundary.
fn scan_head(s: &str) -> &str {
    if s.len() <= MAX_PATTERN_SCAN {
        return s;
    }
    let mut end = MAX_PATTERN_SCAN;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// An operator-configured abuse filter over host / keyword / media / host-md5
/// blocklists.
#[derive(Debug, Clone, Default)]
pub struct AbuseFilter {
    hosts: HashSet<String>,     // normalized onion hosts
    keywords: Vec<String>,      // lowercased, in configured order
    media: HashSet<String>,     // lowercase hex sha256 digests
    host_md5s: HashSet<String>, // lowercase hex md5(onion_domain) digests
    patterns: Arc<Patterns>,    // the pattern list, compiled per scope
}

/// `strip().lower()` — the normalized form of a hex digest line.
fn norm_hash(h: &str) -> String {
    h.trim().to_lowercase()
}

/// The keyword-boundary class: `[0-9a-z]` under `re.IGNORECASE` — i.e. ASCII
/// alphanumeric. (Note: unlike `\b`, `_` is NOT a boundary char here, matching
/// the Python `(?<![0-9a-z])…(?![0-9a-z])` pattern.)
fn is_boundary_word(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Whether *kw* (already lowercased) occurs in *hay* bounded by non-alphanumeric
/// chars on both sides, case-insensitively — the Python `_compile_kw` regex.
fn keyword_matches(kw: &str, hay_lower: &str) -> bool {
    if kw.is_empty() {
        return false;
    }
    let hb = hay_lower.as_bytes();
    let klen = kw.len();
    let mut start = 0;
    while let Some(rel) = hay_lower[start..].find(kw) {
        let i = start + rel;
        let end = i + klen;
        let before_ok = i == 0 || !is_boundary_word(hb[i - 1]);
        let after_ok = end >= hb.len() || !is_boundary_word(hb[end]);
        if before_ok && after_ok {
            return true;
        }
        // Advance one CHARACTER, not one byte: `i + 1` lands inside a multi-byte
        // code point whenever the keyword starts with a non-ASCII char (the
        // shipped lists are not ASCII-only), and re-slicing there panics —
        // taking the crawl worker, and with one worker the whole crawl's
        // unsaved work, down. Overlapping starts are still allowed.
        start = i + hay_lower[i..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

impl AbuseFilter {
    /// Build a filter from the four raw lists (blank/whitespace entries dropped).
    #[must_use]
    pub fn new(
        hosts: &[String],
        keywords: &[String],
        media_hashes: &[String],
        host_md5s: &[String],
    ) -> Self {
        AbuseFilter {
            hosts: hosts
                .iter()
                .filter(|h| !h.trim().is_empty())
                .map(|h| normalize_host(h))
                .collect(),
            keywords: keywords
                .iter()
                .filter(|k| !k.trim().is_empty())
                .map(|k| k.to_lowercase())
                .collect(),
            media: media_hashes
                .iter()
                .filter(|h| !h.trim().is_empty())
                .map(|h| norm_hash(h))
                .collect(),
            host_md5s: host_md5s
                .iter()
                .filter(|h| !h.trim().is_empty())
                .map(|h| norm_hash(h))
                .collect(),
            patterns: Arc::default(),
        }
    }

    /// The filter with the pattern list `entries` too (see [`PatternScope`]).
    /// An entry that does not compile is left out; [`invalid_patterns`] says
    /// which and why.
    #[must_use]
    pub fn with_patterns(mut self, entries: &[String]) -> Self {
        let mut by_scope: [Vec<&str>; 5] = Default::default();
        for e in entries {
            let (scope, p) = PatternScope::split(e.trim());
            if !p.is_empty() {
                by_scope[scope as usize].push(p);
            }
        }
        let set = |v: &[&str]| RegexSet::lenient(v).0;
        self.patterns = Arc::new(Patterns {
            page: set(&by_scope[PatternScope::Page as usize]),
            title: set(&by_scope[PatternScope::Title as usize]),
            text: set(&by_scope[PatternScope::Text as usize]),
            url: set(&by_scope[PatternScope::Url as usize]),
            host: set(&by_scope[PatternScope::Host as usize]),
        });
        self
    }

    /// Whether the filter holds any pattern.
    #[must_use]
    pub fn has_patterns(&self) -> bool {
        !self.patterns.is_empty()
    }

    /// Whether some `host:` pattern is configured.
    #[must_use]
    pub fn has_host_patterns(&self) -> bool {
        !self.patterns.host.is_empty()
    }

    /// The `host:` pattern *host* matches, if any.
    #[must_use]
    pub fn host_pattern_hit(&self, host: &str) -> Option<String> {
        self.patterns
            .host
            .find(&normalize_host(host))
            .map(|p| format!("{}{p}", PatternScope::Host.prefix()))
    }

    /// The pattern a page matches, if any, as its list entry.
    #[must_use]
    pub fn pattern_hit(&self, url: &str, title: &str, text: &str) -> Option<String> {
        let p = &self.patterns;
        if p.is_empty() {
            return None;
        }
        let text = scan_head(text);
        let tagged = |scope: PatternScope, hit: Option<&str>| {
            hit.map(|h| match scope {
                PatternScope::Page => h.to_string(),
                s => format!("{}{h}", s.prefix()),
            })
        };
        tagged(
            PatternScope::Url,
            (!url.is_empty()).then(|| p.url.find(url)).flatten(),
        )
        .or_else(|| tagged(PatternScope::Title, p.title.find(title)))
        .or_else(|| tagged(PatternScope::Text, p.text.find(text)))
        .or_else(|| tagged(PatternScope::Page, p.page.find(title)))
        .or_else(|| tagged(PatternScope::Page, p.page.find(text)))
    }

    // -- host ---------------------------------------------------------------

    /// True iff *host* is on the explicit host blocklist or its `md5(domain)` is
    /// on the Ahmia-format `host_md5s` list.
    #[must_use]
    pub fn host_blocked(&self, host: &str) -> bool {
        let h = normalize_host(host);
        if self.hosts.contains(&h) {
            return true;
        }
        if !self.host_md5s.is_empty() && self.host_md5s.contains(&Self::host_md5(&h)) {
            return true;
        }
        !self.patterns.host.is_empty() && self.patterns.host.find(&h).is_some()
    }

    /// Ahmia's ban key: `md5` hex of the normalized onion host (an interop
    /// format, not a security hash).
    #[must_use]
    pub fn host_md5(host: &str) -> String {
        to_hex(&md5(normalize_host(host).as_bytes()))
    }

    /// Our explicit host blocklist, republished in Ahmia's `md5(domain)` format
    /// (sorted) so others can subscribe to it.
    #[must_use]
    pub fn banned_host_md5s(&self) -> Vec<String> {
        let mut v: Vec<String> = self.hosts.iter().map(|h| Self::host_md5(h)).collect();
        v.sort();
        v
    }

    // -- content ------------------------------------------------------------

    /// Return the first configured keyword that appears in any of *texts*, or
    /// `None`.
    #[must_use]
    pub fn content_hit(&self, texts: &[&str]) -> Option<String> {
        let hay: String = texts
            .iter()
            .filter(|t| !t.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        if hay.is_empty() {
            return None;
        }
        let hay_lower = hay.to_lowercase();
        self.keywords
            .iter()
            .find(|kw| keyword_matches(kw, &hay_lower))
            .cloned()
    }

    /// Return a reason string if the page must be dropped, else `None`.
    #[must_use]
    pub fn page_blocked(&self, host: &str, title: &str, text: &str) -> Option<String> {
        self.page_blocked_at("", host, title, text)
    }

    /// [`page_blocked`](Self::page_blocked) for the page at `url`, which the
    /// `url:` patterns look at (an empty `url` skips them).
    #[must_use]
    pub fn page_blocked_at(
        &self,
        url: &str,
        host: &str,
        title: &str,
        text: &str,
    ) -> Option<String> {
        if self.host_blocked(host) {
            return Some(match self.host_pattern_hit(host) {
                Some(p) if !self.hosts.contains(&normalize_host(host)) => {
                    format!("blocked-pattern:{p}")
                }
                _ => format!("blocked-host:{}", normalize_host(host)),
            });
        }
        if let Some(kw) = self.content_hit(&[title, text]) {
            return Some(format!("blocked-keyword:{kw}"));
        }
        self.pattern_hit(url, title, text)
            .map(|p| format!("blocked-pattern:{p}"))
    }

    // -- media --------------------------------------------------------------

    /// Whether any media blocklist is configured.
    #[must_use]
    pub fn has_media_blocklist(&self) -> bool {
        !self.media.is_empty()
    }

    /// SHA-256 hex digest of raw media bytes (the media blocklist key).
    #[must_use]
    pub fn hash_media(data: &[u8]) -> String {
        to_hex(&sha256(data))
    }

    /// True iff *hash_hex* (a hex sha256) is on the media blocklist.
    #[must_use]
    pub fn media_blocked(&self, hash_hex: &str) -> bool {
        if hash_hex.is_empty() || self.media.is_empty() {
            return false;
        }
        self.media.contains(&norm_hash(hash_hex))
    }

    /// Hash *data* and return the offending hex digest if blocklisted, else
    /// `None`. A no-op (returns `None`) when no media blocklist is configured.
    #[must_use]
    pub fn media_bytes_blocked(&self, data: &[u8]) -> Option<String> {
        if self.media.is_empty() || data.is_empty() {
            return None;
        }
        let h = Self::hash_media(data);
        self.media.contains(&h).then_some(h)
    }

    /// The configured host blocklist entries (normalised), sorted. Like
    /// [`keywords`](Self::keywords) and [`media_hashes`](Self::media_hashes), so a
    /// front end can tell an empty filter from a configured one (the CLI refuses
    /// to crawl with no abuse filtering at all).
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        let mut v: Vec<String> = self.hosts.iter().cloned().collect();
        v.sort();
        v
    }

    /// The configured keywords (lowercased, in order).
    #[must_use]
    pub fn keywords(&self) -> &[String] {
        &self.keywords
    }

    /// The media blocklist digests, sorted.
    #[must_use]
    pub fn media_hashes(&self) -> Vec<String> {
        let mut v: Vec<String> = self.media.iter().cloned().collect();
        v.sort();
        v
    }
}

/// Read a blocklist file: one entry per line, `#` starts a comment, blank lines
/// dropped. Returns an empty list if *path* is missing or unreadable.
#[must_use]
pub fn read_list_file(path: &str) -> Vec<String> {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    contents
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            (!line.is_empty()).then(|| line.to_string())
        })
        .collect()
}

/// Read the pattern list: one entry per line, blank lines and lines starting
/// with `#` dropped. A `#` further on is part of the pattern.
#[must_use]
pub fn read_pattern_file(path: &str) -> Vec<String> {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    contents.lines().filter_map(pattern_line).collect()
}

fn pattern_line(line: &str) -> Option<String> {
    let line = line.trim();
    (!line.is_empty() && !line.starts_with('#')).then(|| line.to_string())
}

/// One of the operator's own lists, as [`BlocklistFiles`] edits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// Onion hosts never to index.
    Host,
    /// Keywords that drop a page wherever they appear in its title or text.
    Keyword,
    /// Hex SHA-256 digests of media files.
    Media,
    /// Regular expressions, each with its [`PatternScope`].
    Pattern,
}

impl ListKind {
    /// `host` | `keyword` | `media`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "host" => Some(Self::Host),
            "keyword" => Some(Self::Keyword),
            "media" => Some(Self::Media),
            "pattern" => Some(Self::Pattern),
            _ => None,
        }
    }

    /// The name [`parse`](Self::parse) takes.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Keyword => "keyword",
            Self::Media => "media",
            Self::Pattern => "pattern",
        }
    }

    /// The form an entry of this list is stored in, or why `value` cannot be
    /// one: a host is a v3 (or v2) onion address, normalised; a keyword is 2 to
    /// 100 characters on one line, lowercased; a media entry is 64 hex digits,
    /// lowercased; a pattern is one line not starting with `#`, its scope
    /// prefix (if any) lowercased, `page:` dropped. Whether a pattern compiles
    /// is [`check`](Self::check)'s business, so one that no longer does can
    /// still be taken off the list.
    ///
    /// # Errors
    /// A short reason, for the admin page to show.
    pub fn normalize(self, value: &str) -> Result<String, String> {
        let v = value.trim();
        if v.is_empty() {
            return Err("empty".into());
        }
        if self == Self::Pattern {
            if v.contains(['\n', '\r']) {
                return Err("one line".into());
            }
            if v.starts_with('#') {
                return Err("a pattern cannot start with '#' (write \\# for the character)".into());
            }
            let (scope, p) = PatternScope::split(v);
            let p = p.trim();
            if p.is_empty() {
                return Err("the pattern is empty".into());
            }
            return Ok(match scope {
                PatternScope::Page => p.to_string(),
                s => format!("{}{p}", s.prefix()),
            });
        }
        if v.contains(['\n', '\r', '#']) {
            return Err("one line, without '#'".into());
        }
        match self {
            Self::Host => {
                // An address may be pasted as a URL: keep its host.
                let bare = v.split_once("://").map_or(v, |(_, rest)| rest);
                let bare = bare.split(['/', '?']).next().unwrap_or("");
                let host = normalize_host(bare);
                if crate::onion::is_onion_host(&host, true) {
                    Ok(host)
                } else {
                    Err("not an onion address".into())
                }
            }
            Self::Keyword => {
                let n = v.chars().count();
                if (2..=100).contains(&n) {
                    Ok(v.to_lowercase())
                } else {
                    Err("a keyword is 2 to 100 characters".into())
                }
            }
            Self::Media => {
                if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(v.to_ascii_lowercase())
                } else {
                    Err("a media entry is a SHA-256: 64 hex digits".into())
                }
            }
            Self::Pattern => unreachable!("handled above"),
        }
    }

    /// Whether `entry` (as [`normalize`](Self::normalize) gives it) may go on
    /// the list: a pattern must compile, and must not match an empty text —
    /// `a*` or `x?` would take every page out of the index.
    ///
    /// # Errors
    /// Why not, for the admin page to show.
    pub fn check(self, entry: &str) -> Result<(), String> {
        if self != Self::Pattern {
            return Ok(());
        }
        let (_, p) = PatternScope::split(entry);
        let set = RegexSet::new([p]).map_err(|e| e.to_string())?;
        if set.find("").is_some() {
            return Err("this pattern matches an empty text, so it would match every page".into());
        }
        Ok(())
    }
}

/// What [`BlocklistFiles::stamp`] gives: per file, its modification time and
/// size, or `None` when it is missing.
pub type ListsStamp = Vec<Option<(Option<std::time::SystemTime>, u64)>>;

/// The operator's own list files — hosts, keywords and media — which the
/// admin endpoints edit at run time (Admin → Blocklist). Each stays a plain
/// text file, one entry a line, `#` for comments, so it can still be edited by
/// hand; an edit rewrites it atomically and keeps its comments. Ahmia's
/// banned-host digests are not among them: that list is fetched, not kept.
#[derive(Debug, Clone, Default)]
pub struct BlocklistFiles {
    /// `--blocklist-hosts`.
    pub hosts: Option<std::path::PathBuf>,
    /// `--blocklist-keywords`.
    pub keywords: Option<std::path::PathBuf>,
    /// `--blocklist-media`.
    pub media: Option<std::path::PathBuf>,
    /// `--blocklist-host-md5`, read but never edited.
    pub host_md5: Option<std::path::PathBuf>,
    /// `--blocklist-patterns`.
    pub patterns: Option<std::path::PathBuf>,
}

impl BlocklistFiles {
    fn path(&self, kind: ListKind) -> Option<&std::path::Path> {
        match kind {
            ListKind::Host => self.hosts.as_deref(),
            ListKind::Keyword => self.keywords.as_deref(),
            ListKind::Media => self.media.as_deref(),
            ListKind::Pattern => self.patterns.as_deref(),
        }
    }

    /// Each file's modification time and size (`None`: missing), to tell
    /// when one has changed.
    #[must_use]
    pub fn stamp(&self) -> ListsStamp {
        [
            &self.hosts,
            &self.keywords,
            &self.media,
            &self.host_md5,
            &self.patterns,
        ]
        .iter()
        .map(|p| {
            p.as_deref()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| (m.modified().ok(), m.len()))
        })
        .collect()
    }

    /// Whether `kind`'s list has a file to edit.
    #[must_use]
    pub fn editable(&self, kind: ListKind) -> bool {
        self.path(kind).is_some()
    }

    /// `kind`'s entries, as stored (comments and blank lines left out).
    #[must_use]
    pub fn entries(&self, kind: ListKind) -> Vec<String> {
        let read = if kind == ListKind::Pattern {
            read_pattern_file
        } else {
            read_list_file
        };
        self.path(kind)
            .and_then(|p| p.to_str())
            .map(read)
            .unwrap_or_default()
    }

    /// The patterns on the list that do not compile (hand-edited, say), each
    /// with why: they are not in force.
    #[must_use]
    pub fn invalid_patterns(&self) -> Vec<(String, String)> {
        self.entries(ListKind::Pattern)
            .into_iter()
            .filter_map(|e| ListKind::Pattern.check(&e).err().map(|why| (e, why)))
            .collect()
    }

    /// How many digests the fetched Ahmia list holds.
    #[must_use]
    pub fn host_md5_count(&self) -> usize {
        self.host_md5
            .as_deref()
            .and_then(|p| p.to_str())
            .map_or(0, |p| read_list_file(p).len())
    }

    /// Add `value` to `kind`'s list. `Ok(false)` when it was already there.
    ///
    /// # Errors
    /// Why `value` is not a valid entry, or the list has no file, or the
    /// file could not be written.
    pub fn add(&self, kind: ListKind, value: &str) -> Result<bool, String> {
        let entry = kind.normalize(value)?;
        kind.check(&entry)?;
        let path = self.path(kind).ok_or("this list has no file")?;
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if Self::lines_hold(&text, kind, &entry) {
            return Ok(false);
        }
        let mut out = text;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&entry);
        out.push('\n');
        crawlcore::atomicfile::write_atomic(path, out.as_bytes()).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Take `value` off `kind`'s list (every line holding it). `Ok(false)` when
    /// it was not there.
    ///
    /// # Errors
    /// Why `value` is not a valid entry, or the list has no file, or the
    /// file could not be written.
    pub fn remove(&self, kind: ListKind, value: &str) -> Result<bool, String> {
        let entry = kind.normalize(value)?;
        let path = self.path(kind).ok_or("this list has no file")?;
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut removed = false;
        let mut out = String::with_capacity(text.len());
        for line in text.lines() {
            if Self::line_is(line, kind, &entry) {
                removed = true;
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        if removed {
            crawlcore::atomicfile::write_atomic(path, out.as_bytes()).map_err(|e| e.to_string())?;
        }
        Ok(removed)
    }

    /// The filter the files make now.
    #[must_use]
    pub fn filter(&self) -> AbuseFilter {
        let s = |p: &Option<std::path::PathBuf>| {
            p.as_deref().and_then(|p| p.to_str()).map(str::to_string)
        };
        load_abuse_filter(
            s(&self.hosts).as_deref(),
            s(&self.keywords).as_deref(),
            s(&self.media).as_deref(),
            s(&self.host_md5).as_deref(),
        )
        .with_patterns(&self.entries(ListKind::Pattern))
    }

    fn line_is(line: &str, kind: ListKind, entry: &str) -> bool {
        let bare = if kind == ListKind::Pattern {
            pattern_line(line).unwrap_or_default()
        } else {
            line.split('#').next().unwrap_or("").trim().to_string()
        };
        !bare.is_empty() && kind.normalize(&bare).is_ok_and(|n| n == entry)
    }

    fn lines_hold(text: &str, kind: ListKind, entry: &str) -> bool {
        text.lines().any(|l| Self::line_is(l, kind, entry))
    }
}

/// Load an [`AbuseFilter`] from the four optional list-file paths.
#[must_use]
pub fn load_abuse_filter(
    hosts_path: Option<&str>,
    keywords_path: Option<&str>,
    media_path: Option<&str>,
    host_md5_path: Option<&str>,
) -> AbuseFilter {
    let read = |p: Option<&str>| p.map(read_list_file).unwrap_or_default();
    AbuseFilter::new(
        &read(hosts_path),
        &read(keywords_path),
        &read(media_path),
        &read(host_md5_path),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn onion(c: char) -> String {
        format!("{}.onion", c.to_string().repeat(56))
    }

    #[test]
    fn keyword_boundaries() {
        let f = AbuseFilter::new(&[], &["scam".into()], &[], &[]);
        assert!(f.content_hit(&["this is a SCAM!"]).is_some()); // case-insensitive, punctuation boundary
        assert!(f.content_hit(&["x_scam_y"]).is_some()); // '_' is a boundary here
        assert!(f.content_hit(&["scamper ahead"]).is_none()); // 'scamper' not a hit
        assert!(f.content_hit(&["descamisado"]).is_none());
    }

    #[test]
    fn list_files_add_remove_keep_comments() {
        let dir = std::env::temp_dir().join(format!("oc-lists-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts.txt");
        let keywords = dir.join("keywords.txt");
        std::fs::write(&hosts, "# my hosts\n").unwrap();
        let files = BlocklistFiles {
            hosts: Some(hosts.clone()),
            keywords: Some(keywords.clone()),
            media: None,
            host_md5: None,
            patterns: None,
        };
        let a = onion('a');
        assert_eq!(files.add(ListKind::Host, &a.to_uppercase()), Ok(true));
        assert_eq!(
            files.add(ListKind::Host, &format!("http://{a}/x")),
            Ok(false)
        );
        assert_eq!(files.add(ListKind::Keyword, "Bad Word"), Ok(true));
        assert!(files.add(ListKind::Host, "example.com").is_err());
        assert!(files.add(ListKind::Keyword, "x").is_err());
        assert!(files.add(ListKind::Keyword, "two\nlines").is_err());
        assert!(files.add(ListKind::Media, &"a".repeat(64)).is_err()); // no file
        assert!(files.filter().host_blocked(&a));
        assert!(files.filter().content_hit(&["a bad word here"]).is_some());
        assert_eq!(files.entries(ListKind::Host), vec![a.clone()]);
        assert!(std::fs::read_to_string(&hosts)
            .unwrap()
            .starts_with("# my hosts\n"));
        assert_eq!(files.remove(ListKind::Host, &a), Ok(true));
        assert_eq!(files.remove(ListKind::Host, &a), Ok(false));
        assert!(!files.filter().host_blocked(&a));
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), "# my hosts\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn patterns_look_where_their_scope_says() {
        let f = AbuseFilter::default().with_patterns(&[
            r"\bfree\s+money\b".into(),
            r"url:/(?:wp-admin|phpmyadmin)/".into(),
            "title:^shop".into(),
            "TEXT:#\\d{4}".into(),
            "host:^bad".into(),
            "(".into(), // does not compile: left out
        ]);
        assert!(f.has_patterns() && f.has_host_patterns());
        let host = "ok.onion";
        let hit = |url: &str, title: &str, text: &str| f.page_blocked_at(url, host, title, text);
        assert_eq!(
            hit("", "Get FREE   money", ""),
            Some(r"blocked-pattern:\bfree\s+money\b".to_string())
        );
        assert_eq!(hit("", "", "no freemoney"), None);
        assert_eq!(
            hit("http://ok.onion/wp-admin/x", "", ""),
            Some("blocked-pattern:url:/(?:wp-admin|phpmyadmin)/".to_string())
        );
        // the URL is not looked at when the caller has none
        assert_eq!(f.page_blocked(host, "", "/wp-admin/"), None);
        assert!(hit("", "Shop now", "").is_some());
        assert_eq!(hit("", "", "shop now"), None);
        assert!(hit("", "", "order #1234").is_some());
        assert_eq!(hit("", "order #1234", ""), None);
        assert!(f.host_blocked("BADhost.onion"));
        assert_eq!(
            f.page_blocked("badhost.onion", "", ""),
            Some("blocked-pattern:host:^bad".to_string())
        );
        assert!(!f.host_blocked("goodbad.onion"));
    }

    #[test]
    fn pattern_entries() {
        let k = ListKind::Pattern;
        assert_eq!(k.normalize("  Page:abc "), Ok("abc".to_string()));
        assert_eq!(k.normalize("URL:x#y"), Ok("url:x#y".to_string()));
        assert!(k.normalize("#x").is_err());
        assert!(k.normalize("host:").is_err());
        assert!(k.check("a(").is_err());
        assert!(k.check("url:a?").is_err()); // matches every page
        assert!(k.check("url:a").is_ok());
        assert!(ListKind::Keyword.normalize("a#b").is_err());

        let dir = std::env::temp_dir().join(format!("oc-patterns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("patterns.txt");
        std::fs::write(&path, "# mine\n  \nfoo#1\n").unwrap();
        let files = BlocklistFiles {
            patterns: Some(path.clone()),
            ..BlocklistFiles::default()
        };
        assert_eq!(files.entries(k), vec!["foo#1".to_string()]);
        assert_eq!(files.add(k, "title:bar"), Ok(true));
        assert_eq!(files.add(k, "TITLE:bar"), Ok(false));
        assert!(files
            .filter()
            .page_blocked("x.onion", "a bar", "")
            .is_some());
        assert!(files
            .filter()
            .page_blocked("x.onion", "", "FOO#1")
            .is_some());
        assert_eq!(files.remove(k, "foo#1"), Ok(true));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "# mine\n  \ntitle:bar\n"
        );
        assert!(files.invalid_patterns().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_and_media() {
        let a = onion('a');
        let f = AbuseFilter::new(std::slice::from_ref(&a), &[], &["ABC123".into()], &[]);
        assert!(f.host_blocked(&format!("{a}:9050"))); // normalized (port stripped)
        assert!(!f.host_blocked(&onion('b')));
        assert!(f.media_blocked("abc123")); // normalized lowercase
        assert!(!f.media_blocked(""));
        assert_eq!(f.media_bytes_blocked(b""), None); // empty data
    }
}

#[cfg(test)]
mod audit_regression {
    use super::*;

    /// `start = i + 1` lands inside a multi-byte code point whenever the keyword
    /// starts with a non-ASCII character, and re-slicing there PANICS — taking
    /// the crawl worker down, and with a single worker the whole crawl's unsaved
    /// work with it. The shipped blocklists are not ASCII-only.
    #[test]
    fn a_non_ascii_keyword_never_panics_the_scan() {
        let f = AbuseFilter::new(
            &[],
            &[
                "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}".to_string(), // Cyrillic
                "\u{4f60}\u{597d}".to_string(),                           // Han
                "caf\u{e9}".to_string(),                                  // Latin-1 tail
                "\u{1f600}".to_string(),                                  // astral
            ],
            &[],
            &[],
        );
        // The advance only runs when the keyword IS found but the word-boundary
        // check rejects that occurrence — so each haystack puts an ASCII
        // alphanumeric immediately before a real match. `start = i + 1` then
        // lands inside the keyword's leading multi-byte character.
        for hay in [
            "x\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}",
            "7\u{4f60}\u{597d}",
            "z\u{1f600}",
            "a\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}",
        ] {
            let _ = f.content_hit(&[hay]); // must not panic
        }
        // …and the filter still actually matches.
        assert!(f
            .content_hit(&["a \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} b"])
            .is_some());
        assert!(f.content_hit(&["nothing here"]).is_none());
    }
}
