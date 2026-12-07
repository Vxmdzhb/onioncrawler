//! Full-text search over the stored page bodies — a dependency-free
//! reimplementation of the Python store's SQLite/FTS5 `bm25` search.
//!
//! The Python reference delegates to FTS5 (`bm25(search_index, 10.0, 1.0)` +
//! `snippet()`); the stdlib has no FTS5, so this is a hand-rolled inverted-index
//! **BM25** the way `torrentds`'s search is built — **behaviourally faithful, not
//! bit-identical**. It reproduces what matters: the **title-10× / body-1×** field
//! weighting, implicit-AND term matching with quoted **phrase** support, the
//! host / language / date **filters**, the **facets** (top hosts + languages),
//! near-duplicate **collapse** (by `cluster_id` or SimHash distance), the
//! optional **authority** blend, and the hidden-host exclusion
//! (`blocked` / `dead` never appear). Ranking is BM25 negated (lower = better),
//! matching the Python `ORDER BY rank ASC`.
//!
//! The index is rebuilt transiently per query from the stored bodies (the store
//! already retains them); a persistent incremental index is a future
//! optimisation. Tokenisation is Unicode-aware (alphanumeric runs, lowercased),
//! shared by the index and the query so matching is self-consistent.

use std::collections::{HashMap, HashSet};

use super::mirrors::{path_of, scheme_of};
use super::{MirrorStatus, Store, HIDDEN_STATES};
use crate::simhash::hamming;

const TITLE_WEIGHT: f64 = 10.0;
const BODY_WEIGHT: f64 = 1.0;
const K1: f64 = 1.2;
const B: f64 = 0.75;

/// Hard cap on the distinct terms one query is scored with.
///
/// Every stage below is O(terms × docs) — the document-frequency pass scans the
/// whole corpus once per term, and BM25 then scans each candidate once per term
/// — and all of it runs while `SearchServer` holds the store `Mutex`, so the cost
/// is not paid by the requester alone: every other request, including `/health`,
/// waits behind it. The query arrives in a request line the serving layer caps
/// at 64 KiB, which is room for roughly eight thousand distinct words, i.e. a
/// single `GET /search?q=…` could ask for ~8000 full-corpus scans. Thirty-two
/// terms is already far past any real query (the reference's own FTS5 default
/// column limit is well under it); past that we score the first 32 and ignore
/// the rest, which loosens the implicit AND slightly rather than stalling.
pub const MAX_QUERY_TERMS: usize = 32;

/// Hard cap on quoted phrases in one query. Each phrase costs its own
/// `contains_run` sweep of every candidate's title and body, and unlike terms
/// phrases are not deduplicated, so `"a" "a" "a" …` repeated a thousand times is
/// a thousand sweeps of the corpus.
pub const MAX_QUERY_PHRASES: usize = 8;

/// Search parameters. [`SearchOpts::default`] mirrors the Python defaults
/// (`limit=10`, no filters, no collapse, `simhash_threshold=3`).
#[derive(Clone, Debug)]
pub struct SearchOpts {
    pub limit: usize,
    pub offset: usize,
    pub host: Option<String>,
    pub since: Option<f64>,
    pub until: Option<f64>,
    pub lang: Option<String>,
    /// Only pages of this kind ([`crate::category`]).
    pub category: Option<String>,
    pub authority_weight: f64,
    pub collapse: bool,
    pub simhash_threshold: u32,
}

impl Default for SearchOpts {
    fn default() -> Self {
        SearchOpts {
            limit: 10,
            offset: 0,
            host: None,
            since: None,
            until: None,
            lang: None,
            category: None,
            authority_weight: 0.0,
            collapse: false,
            simhash_threshold: 3,
        }
    }
}

/// One search result row.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub url: String,
    pub title: Option<String>,
    pub host: String,
    pub fetched_at: Option<f64>,
    pub last_seen: Option<f64>,
    pub lang: Option<String>,
    pub snippet: String,
    pub rank: f64,
    /// The page's kind, if one stands out ([`crate::category`]).
    pub category: Option<&'static str>,
    /// With [`SearchOpts::collapse`]: the URLs of the same page on other
    /// addresses, at most [`MAX_MIRRORS`]. When the host belongs to a mirror set
    /// the site vouches for, its other vouched-for addresses come first (the
    /// primary, then by liveness), whether or not their copy was crawled; then
    /// any other copies found, best-ranked first.
    pub mirrors: Vec<String>,
    /// The host's place in its mirror set, if it is in one.
    pub mirror_status: Option<MirrorStatus>,
    /// The set's primary, when it isn't this host.
    pub mirror_of: Option<String>,
    /// With [`SearchOpts::collapse`]: copies of this page on addresses the
    /// site's own `/mirrors.txt` doesn't vouch for (likely phishing clones).
    pub clones: Vec<String>,
}

/// The most mirrors listed under one result.
pub const MAX_MIRRORS: usize = 50;

/// A ranked page window plus the raw match total (before collapse).
#[derive(Clone, Debug, PartialEq)]
pub struct SearchResults {
    pub hits: Vec<SearchHit>,
    pub total: usize,
    /// Whether a next page has results. Not the same as `offset + limit <
    /// total` once mirrors are grouped: ten matches may be one result.
    pub more: bool,
}

/// Facet counts for a query: the overall match total plus the top hosts and
/// languages among the matches.
#[derive(Clone, Debug, PartialEq)]
pub struct Facets {
    pub total: usize,
    pub hosts: Vec<(String, usize)>,
    pub langs: Vec<(String, usize)>,
}

/// Tokenize like the index: maximal Unicode-alphanumeric runs, lowercased.
fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() {
            cur.extend(c.to_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parse a raw query into quoted phrases + loose terms (both tokenized). A
/// phrase is the token sequence inside a pair of double quotes; everything else
/// contributes loose terms.
fn parse_query(q: &str) -> (Vec<Vec<String>>, Vec<String>) {
    let mut phrases = Vec::new();
    let mut remainder = String::new();
    let mut in_quote = false;
    let mut buf = String::new();
    for c in q.chars() {
        if c == '"' {
            if in_quote {
                let toks = tokenize(&buf);
                if !toks.is_empty() {
                    phrases.push(toks);
                }
                buf.clear();
            }
            in_quote = !in_quote;
        } else if in_quote {
            buf.push(c);
        } else {
            remainder.push(c);
        }
    }
    // an unterminated quote's contents fall back to loose terms
    if in_quote && !buf.is_empty() {
        remainder.push(' ');
        remainder.push_str(&buf);
    }
    (phrases, tokenize(&remainder))
}

/// True if `needle` appears as a consecutive run in `haystack`.
fn contains_run(haystack: &[String], needle: &[String]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    (0..=last).any(|i| &haystack[i..i + needle.len()] == needle)
}

/// A doc tokenized into its two fields, kept for the duration of one query.
/// A ranked group: the page shown, then the other copies as (url, host).
struct Group<'a> {
    rank: f64,
    doc: &'a Doc<'a>,
    mirrors: Vec<(String, String)>,
    clones: Vec<(String, String)>,
}

/// A page of ranked groups.
type Window<'a> = Vec<Group<'a>>;

struct Doc<'a> {
    page: &'a super::PageRow,
    title: Vec<String>,
    body: Vec<String>,
}

impl Store {
    /// Ranked full-text search. Returns the page window plus the raw match total
    /// (before collapse). An empty / punctuation-only query yields no hits.
    #[must_use]
    pub fn search(&self, query: &str, opts: &SearchOpts) -> SearchResults {
        let (mut phrases, loose) = parse_query(query);
        phrases.truncate(MAX_QUERY_PHRASES);
        // every query token (phrase tokens + loose terms), unique, for matching
        // + BM25; a non-empty query that tokenizes to nothing matches nothing.
        let mut terms: Vec<String> = loose.clone();
        for ph in &phrases {
            terms.extend(ph.iter().cloned());
        }
        if terms.is_empty() {
            return SearchResults {
                hits: Vec::new(),
                total: 0,
                more: false,
            };
        }
        let mut seen = HashSet::new();
        terms.retain(|t| seen.insert(t.clone()));
        // Bounded before anything walks the corpus with it — see MAX_QUERY_TERMS.
        terms.truncate(MAX_QUERY_TERMS);

        // The searchable corpus: pages not on a hidden-state host.
        let docs: Vec<Doc> = self
            .pages
            .values()
            .filter(|p| !self.host_hidden(&p.host))
            .map(|p| Doc {
                page: p,
                title: tokenize(p.title.as_deref().unwrap_or("")),
                body: tokenize(p.body.as_deref().unwrap_or("")),
            })
            .collect();
        let n = docs.len();
        if n == 0 {
            return SearchResults {
                hits: Vec::new(),
                total: 0,
                more: false,
            };
        }

        // Candidates FIRST: pass the filters AND contain every term, with phrases
        // appearing consecutively in the title or the body.
        //
        // This runs before the corpus statistics on purpose. The `all` here
        // short-circuits on a doc's first missing term, but the document-frequency
        // pass below cannot short-circuit anything — it visits every doc once per
        // term no matter what. So for the query that costs the most (many terms,
        // matching nothing — `?q=` full of junk words), doing the cheap
        // short-circuiting pass first means the expensive one never runs at all.
        let candidates: Vec<&Doc> = docs
            .iter()
            .filter(|d| self.passes_filters(d.page, opts))
            .filter(|d| {
                terms
                    .iter()
                    .all(|t| d.title.iter().any(|x| x == t) || d.body.iter().any(|x| x == t))
                    && phrases
                        .iter()
                        .all(|ph| contains_run(&d.title, ph) || contains_run(&d.body, ph))
            })
            .collect();
        if candidates.is_empty() {
            return SearchResults {
                hits: Vec::new(),
                total: 0,
                more: false,
            };
        }

        // Corpus stats for BM25: per-term document frequency + per-field avg len.
        // Over the whole corpus (not the candidates) — that is what makes `idf`
        // mean anything.
        let df: HashMap<&str, f64> = terms
            .iter()
            .map(|t| {
                let c = docs
                    .iter()
                    .filter(|d| d.title.iter().any(|x| x == t) || d.body.iter().any(|x| x == t))
                    .count() as f64;
                (t.as_str(), c)
            })
            .collect();
        let avg_title =
            (docs.iter().map(|d| d.title.len()).sum::<usize>() as f64 / n as f64).max(1.0);
        let avg_body =
            (docs.iter().map(|d| d.body.len()).sum::<usize>() as f64 / n as f64).max(1.0);

        let mut scored: Vec<(f64, &Doc)> = candidates
            .into_iter()
            .map(|d| {
                (
                    self.bm25(d, &terms, &df, n as f64, avg_title, avg_body, opts),
                    d,
                )
            })
            .collect();
        let total = scored.len();

        // Rank ascending (lower BM25 = better); tie-break newest, then id.
        scored.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.1.page
                        .last_seen
                        .partial_cmp(&a.1.page.last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.1.page.id.cmp(&a.1.page.id))
        });

        let (window, more): (Window, bool) = if opts.collapse {
            self.collapse(scored, opts)
        } else {
            let more = opts.offset.saturating_add(opts.limit) < scored.len();
            let window = scored
                .into_iter()
                .skip(opts.offset)
                .take(opts.limit)
                .map(|(rank, doc)| Group {
                    rank,
                    doc,
                    mirrors: Vec::new(),
                    clones: Vec::new(),
                })
                .collect();
            (window, more)
        };

        let hits = window
            .into_iter()
            .map(|g| {
                let d = g.doc;
                let status = self.mirror_status(&d.page.host);
                let mirrors = if opts.collapse {
                    self.mirror_urls(d.page, g.mirrors)
                } else {
                    Vec::new()
                };
                SearchHit {
                    url: d.page.url.clone(),
                    title: d.page.title.clone(),
                    host: d.page.host.clone(),
                    fetched_at: d.page.fetched_at,
                    last_seen: d.page.last_seen,
                    lang: d.page.lang.clone(),
                    snippet: snippet(&d.body, &terms),
                    rank: g.rank,
                    category: page_category(d.page),
                    mirrors,
                    mirror_status: status.map(|(st, _)| st),
                    mirror_of: status
                        .map(|(_, p)| p.to_string())
                        .filter(|p| *p != d.page.host),
                    clones: g
                        .clones
                        .into_iter()
                        .map(|(u, _)| u)
                        .take(MAX_MIRRORS)
                        .collect(),
                }
            })
            .collect();
        SearchResults { hits, total, more }
    }

    /// Facet counts for a query: total matches + the top `top` hosts and
    /// languages among them.
    #[must_use]
    pub fn search_facets(
        &self,
        query: &str,
        host: Option<&str>,
        since: Option<f64>,
        until: Option<f64>,
        lang: Option<&str>,
        top: usize,
    ) -> Facets {
        // Reuse `search` with a wide window to enumerate every match once.
        let opts = SearchOpts {
            limit: usize::MAX,
            offset: 0,
            host: host.map(str::to_string),
            since,
            until,
            lang: lang.map(str::to_string),
            category: None,
            authority_weight: 0.0,
            collapse: false,
            simhash_threshold: 3,
        };
        let res = self.search(query, &opts);
        let mut host_counts: HashMap<String, usize> = HashMap::new();
        let mut lang_counts: HashMap<String, usize> = HashMap::new();
        for h in &res.hits {
            *host_counts.entry(h.host.clone()).or_insert(0) += 1;
            *lang_counts
                .entry(h.lang.clone().unwrap_or_else(|| "un".to_string()))
                .or_insert(0) += 1;
        }
        Facets {
            total: res.total,
            hosts: top_n(host_counts, top),
            langs: top_n(lang_counts, top),
        }
    }

    fn host_hidden(&self, host: &str) -> bool {
        self.get_host(host)
            .map(|h| HIDDEN_STATES.contains(&h.state.as_str()))
            .unwrap_or(false)
    }

    fn passes_filters(&self, p: &super::PageRow, opts: &SearchOpts) -> bool {
        if let Some(h) = &opts.host {
            if &p.host != h {
                return false;
            }
        }
        if let Some(s) = opts.since {
            if p.last_seen.is_none_or(|ls| ls < s) {
                return false;
            }
        }
        if let Some(u) = opts.until {
            if p.last_seen.is_none_or(|ls| ls > u) {
                return false;
            }
        }
        if let Some(l) = &opts.lang {
            if p.lang.as_deref() != Some(l.as_str()) {
                return false;
            }
        }
        if let Some(c) = &opts.category {
            if page_category(p) != Some(c.as_str()) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn bm25(
        &self,
        d: &Doc,
        terms: &[String],
        df: &HashMap<&str, f64>,
        n: f64,
        avg_title: f64,
        avg_body: f64,
        opts: &SearchOpts,
    ) -> f64 {
        let dl_title = d.title.len().max(1) as f64;
        let dl_body = d.body.len().max(1) as f64;
        let mut bm = 0.0;
        for t in terms {
            let dfi = *df.get(t.as_str()).unwrap_or(&0.0);
            let idf = ((n - dfi + 0.5) / (dfi + 0.5)).ln();
            let tf_t = d.title.iter().filter(|x| *x == t).count() as f64;
            let tf_b = d.body.iter().filter(|x| *x == t).count() as f64;
            // Per-field BM25 saturation, then the field-weighted sum — the same
            // shape as FTS5 `bm25(idx, 10.0, 1.0)`.
            let comp_t = TITLE_WEIGHT * (tf_t * (K1 + 1.0))
                / (tf_t + K1 * (1.0 - B + B * dl_title / avg_title));
            let comp_b = BODY_WEIGHT * (tf_b * (K1 + 1.0))
                / (tf_b + K1 * (1.0 - B + B * dl_body / avg_body));
            bm += idf * (comp_t + comp_b);
        }
        // FTS5 rank is the NEGATED bm25 (lower = better); blend host authority.
        let mut rank = -bm;
        if opts.authority_weight != 0.0 {
            let authority = self
                .get_host(&d.page.host)
                .map(|h| h.authority)
                .unwrap_or(0.0);
            rank -= opts.authority_weight * authority;
        }
        rank
    }

    /// Group near-duplicates in rank order: the best-ranked page of each group
    /// is the result, and the others are listed under it as its mirrors. Then
    /// apply offset/limit to the groups.
    ///
    /// Onion operators often publish one site under many addresses, so without
    /// this one query returns the same page ten times, once per address.
    fn collapse<'a>(
        &self,
        scored: Vec<(f64, &'a Doc<'a>)>,
        opts: &SearchOpts,
    ) -> (Window<'a>, bool) {
        let cap = (opts.offset + opts.limit.saturating_mul(4) + 20).min(1000);
        let clone = |h: &str| matches!(self.mirror_status(h), Some((MirrorStatus::Clone, _)));
        let mut kept: Vec<Group> = Vec::new();
        for (rank, d) in scored.into_iter().take(cap) {
            let found = kept.iter_mut().find(|g| {
                same_page(g.doc, d, opts.simhash_threshold) || self.same_set_path(g.doc, d)
            });
            let Some(g) = found else {
                kept.push(Group {
                    rank,
                    doc: d,
                    mirrors: Vec::new(),
                    clones: Vec::new(),
                });
                continue;
            };
            let copy = (d.page.url.clone(), d.page.host.clone());
            if clone(&d.page.host) && !clone(&g.doc.page.host) {
                g.clones.push(copy);
            } else if clone(&g.doc.page.host) && !clone(&d.page.host) {
                // the best match was a clone: show the real site's copy
                // instead, at the clone's rank, and file the clones under it
                g.clones
                    .push((g.doc.page.url.clone(), g.doc.page.host.clone()));
                let (c, m): (Vec<_>, Vec<_>) = g.mirrors.drain(..).partition(|(_, h)| clone(h));
                g.clones.extend(c);
                g.mirrors = m;
                g.doc = d;
            } else {
                g.mirrors.push(copy);
            }
            g.mirrors.truncate(MAX_MIRRORS);
            g.clones.truncate(MAX_MIRRORS);
        }
        let more = kept.len() > opts.offset.saturating_add(opts.limit);
        let window = kept
            .into_iter()
            .skip(opts.offset)
            .take(opts.limit)
            .collect();
        (window, more)
    }
}

impl Store {
    /// Whether two matches are the same path on two addresses of one mirror
    /// set.
    fn same_set_path(&self, a: &Doc, b: &Doc) -> bool {
        a.page.host != b.page.host
            && path_of(&a.page.url) == path_of(&b.page.url)
            && self
                .mirror_set_index(&a.page.host)
                .is_some_and(|i| self.mirror_set_index(&b.page.host) == Some(i))
    }

    /// The addresses listed under a result: the page's path on every other
    /// address the site vouches for (when `page`'s host is one of them), then
    /// the copies found.
    fn mirror_urls(&self, page: &super::PageRow, found: Vec<(String, String)>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(set) = self.mirror_set(&page.host) {
            if set.member(&page.host).is_some_and(|m| m.status.trusted()) {
                let (scheme, path) = (scheme_of(&page.url), path_of(&page.url));
                for m in set.trusted().filter(|m| m.host != page.host) {
                    out.push(format!("{scheme}://{}{path}", m.host));
                }
            }
        }
        for (url, _) in found {
            if !out.contains(&url) && url != page.url {
                out.push(url);
            }
        }
        out.truncate(MAX_MIRRORS);
        out
    }
}

/// Whether two matches are the same page: the same dedup cluster, near-identical
/// text (simhash within `threshold` bits), or the same title at the same path
/// on another address. The last catches mirrors whose text differs a little,
/// typically because every page links to its own address.
fn same_page(a: &Doc, b: &Doc, threshold: u32) -> bool {
    if a.page.cluster_id.is_some() && a.page.cluster_id == b.page.cluster_id {
        return true;
    }
    if let (Some(x), Some(y)) = (a.page.simhash, b.page.simhash) {
        if x != 0 && y != 0 && hamming(x as u64, y as u64) <= threshold {
            return true;
        }
    }
    if a.page.host == b.page.host {
        return false;
    }
    let title = |d: &Doc| -> String {
        d.page
            .title
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let (ta, tb) = (title(a), title(b));
    ta.chars().count() >= 4 && ta == tb && path_of(&a.page.url) == path_of(&b.page.url)
}

/// Build a `<mark>`-highlighted snippet around the first body match (≈14-token
/// window), matching the Python `snippet(...,'<mark>','</mark>','…',14)` intent.
fn snippet(body: &[String], terms: &[String]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let want: HashSet<&str> = terms.iter().map(String::as_str).collect();
    let first = body.iter().position(|t| want.contains(t.as_str()));
    let center = first.unwrap_or(0);
    let start = center.saturating_sub(7);
    let end = (start + 14).min(body.len());
    let parts: Vec<String> = body[start..end]
        .iter()
        .map(|t| {
            if want.contains(t.as_str()) {
                format!("<mark>{t}</mark>")
            } else {
                t.clone()
            }
        })
        .collect();
    let mut s = String::new();
    if start > 0 {
        s.push('…');
    }
    s.push_str(&parts.join(" "));
    if end < body.len() {
        s.push('…');
    }
    s
}

fn top_n(counts: HashMap<String, usize>, top: usize) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    // count DESC, then key ASC for a stable, deterministic order
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(top);
    v
}

fn page_category(p: &super::PageRow) -> Option<&'static str> {
    crate::category::of(
        p.title.as_deref().unwrap_or(""),
        &p.url,
        p.body.as_deref().unwrap_or(""),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    /// Store a page on `host` (ensuring the host exists first).
    fn sp(s: &mut Store, url: &str, host: &str, title: &str, body: &str) {
        s.ensure_host(host, 1.0);
        s.store_page(
            url,
            host,
            Some(title),
            Some(body),
            Some(url),
            Some(200),
            Some("text/html"),
            None,
            1.0,
            false,
            None,
            None,
            None,
        );
    }

    fn urls(r: &SearchResults) -> Vec<&str> {
        r.hits.iter().map(|h| h.url.as_str()).collect()
    }

    #[test]
    fn and_semantics_and_ranking() {
        let mut s = Store::new();
        sp(&mut s, "u1", "h.onion", "alpha", "widget in the body here");
        sp(&mut s, "u2", "h.onion", "widget", "alpha beta gamma delta");
        // filler docs so idf(widget) stays positive (df=2 of 5)
        sp(
            &mut s,
            "u3",
            "h.onion",
            "zeta",
            "nothing relevant here at all",
        );
        sp(
            &mut s,
            "u4",
            "h.onion",
            "eta",
            "unrelated words fill the corpus",
        );
        sp(
            &mut s,
            "u5",
            "h.onion",
            "theta",
            "more filler text for stats",
        );

        let r = s.search("widget", &SearchOpts::default());
        assert_eq!(r.total, 2);
        // u2 has "widget" in the TITLE (10× weight) → ranks first
        assert_eq!(urls(&r)[0], "u2");

        // AND: both terms must be present
        let r = s.search("widget alpha", &SearchOpts::default());
        let got: Vec<&str> = urls(&r);
        assert!(got.contains(&"u1")); // has widget(body)+alpha(title)
        assert!(got.contains(&"u2")); // has widget(title)+alpha(body)
        assert_eq!(r.total, 2);

        // a term present nowhere → no matches
        assert_eq!(s.search("nonexistentterm", &SearchOpts::default()).total, 0);
    }

    #[test]
    fn phrase_requires_adjacency() {
        let mut s = Store::new();
        sp(&mut s, "adj", "h.onion", "t", "the quick brown fox runs");
        sp(&mut s, "split", "h.onion", "t", "the quick red brown fox");
        let r = s.search("\"quick brown\"", &SearchOpts::default());
        assert_eq!(urls(&r), vec!["adj"]);
    }

    #[test]
    fn empty_and_punctuation_match_nothing() {
        let mut s = Store::new();
        sp(&mut s, "u1", "h.onion", "hello", "world");
        assert_eq!(s.search("", &SearchOpts::default()).total, 0);
        assert_eq!(s.search("   ", &SearchOpts::default()).total, 0);
        assert_eq!(s.search("!!! ---", &SearchOpts::default()).total, 0);
    }

    #[test]
    fn filters_by_the_kind_of_site() {
        let mut s = Store::new();
        sp(
            &mut s,
            "http://f.onion/forum/1",
            "f.onion",
            "Widget forum topics",
            "widget talk, 3 replies",
        );
        sp(
            &mut s,
            "http://w.onion/wiki/Widget",
            "w.onion",
            "Widget wiki",
            "widget article",
        );
        sp(
            &mut s,
            "http://p.onion/notes",
            "p.onion",
            "Notes",
            "a widget",
        );
        let only = |c: &str| {
            let r = s.search(
                "widget",
                &SearchOpts {
                    category: Some(c.to_string()),
                    ..SearchOpts::default()
                },
            );
            r.hits
                .iter()
                .map(|h| (h.url.clone(), h.category))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            only("forum"),
            [("http://f.onion/forum/1".to_string(), Some("forum"))]
        );
        assert_eq!(
            only("wiki"),
            [("http://w.onion/wiki/Widget".to_string(), Some("wiki"))]
        );
        assert!(only("market").is_empty());
        let all = s.search("widget", &SearchOpts::default());
        assert_eq!(all.total, 3);
        assert!(all.hits.iter().any(|h| h.category.is_none()));
    }

    #[test]
    fn filters_by_host_and_lang_and_date() {
        let mut s = Store::new();
        sp(&mut s, "a", "a.onion", "t", "widget alpha");
        sp(&mut s, "b", "b.onion", "t", "widget beta");
        // host filter
        let r = s.search(
            "widget",
            &SearchOpts {
                host: Some("a.onion".to_string()),
                ..SearchOpts::default()
            },
        );
        assert_eq!(urls(&r), vec!["a"]);
        // lang filter (force a lang on one page)
        if let Some(p) = s.pages.get_mut(&1) {
            p.lang = Some("en".to_string());
        }
        let r = s.search(
            "widget",
            &SearchOpts {
                lang: Some("en".to_string()),
                ..SearchOpts::default()
            },
        );
        assert_eq!(urls(&r), vec!["a"]);
        // since filter (last_seen is 1.0 for both) → since=2.0 excludes all
        let r = s.search(
            "widget",
            &SearchOpts {
                since: Some(2.0),
                ..SearchOpts::default()
            },
        );
        assert_eq!(r.total, 0);
    }

    #[test]
    fn hidden_host_states_excluded() {
        let mut s = Store::new();
        sp(&mut s, "ok", "good.onion", "t", "widget alpha");
        sp(&mut s, "bad", "bad.onion", "t", "widget beta");
        s.set_host_state("bad.onion", "blocked", Some("abuse"));
        let r = s.search("widget", &SearchOpts::default());
        assert_eq!(urls(&r), vec!["ok"]);
    }

    #[test]
    fn collapse_drops_near_duplicates() {
        let mut s = Store::new();
        let base = "the quick brown fox jumps over the lazy dog in the meadow every morning today";
        sp(&mut s, "p1", "h.onion", "t", base);
        sp(
            &mut s,
            "p2",
            "h.onion",
            "t",
            &base.replace("meadow", "field"),
        );
        // both contain "quick"; without collapse → 2 hits, with collapse → 1
        let plain = s.search("quick", &SearchOpts::default());
        assert_eq!(plain.total, 2);
        let collapsed = s.search(
            "quick",
            &SearchOpts {
                collapse: true,
                simhash_threshold: 8,
                ..SearchOpts::default()
            },
        );
        assert_eq!(collapsed.hits.len(), 1);
        assert_eq!(collapsed.total, 2); // total is the pre-collapse count
    }

    #[test]
    fn facets_count_hosts_and_langs() {
        let mut s = Store::new();
        sp(&mut s, "a", "a.onion", "t", "widget one");
        sp(&mut s, "b", "a.onion", "t", "widget two");
        sp(&mut s, "c", "b.onion", "t", "widget three");
        let f = s.search_facets("widget", None, None, None, None, 10);
        assert_eq!(f.total, 3);
        assert_eq!(f.hosts[0], ("a.onion".to_string(), 2)); // most matches first
    }

    #[test]
    fn snippet_highlights_match_and_limit_offset() {
        let mut s = Store::new();
        sp(
            &mut s,
            "u1",
            "h.onion",
            "t",
            "lorem ipsum widget dolor sit amet consectetur",
        );
        let r = s.search("widget", &SearchOpts::default());
        assert!(r.hits[0].snippet.contains("<mark>widget</mark>"));
        // limit/offset windowing
        for i in 0..5 {
            sp(
                &mut s,
                &format!("p{i}"),
                "h.onion",
                "t",
                "widget filler content number",
            );
        }
        let page1 = s.search(
            "widget",
            &SearchOpts {
                limit: 2,
                offset: 0,
                ..SearchOpts::default()
            },
        );
        let page2 = s.search(
            "widget",
            &SearchOpts {
                limit: 2,
                offset: 2,
                ..SearchOpts::default()
            },
        );
        assert_eq!(page1.hits.len(), 2);
        assert_eq!(page2.hits.len(), 2);
        assert!(page1.total >= 6);
        // windows are disjoint
        let u1: Vec<&str> = urls(&page1);
        let u2: Vec<&str> = urls(&page2);
        assert!(u1.iter().all(|x| !u2.contains(x)));
    }

    #[test]
    fn authority_weight_breaks_ties() {
        let mut s = Store::new();
        sp(&mut s, "lo", "low.onion", "t", "widget alpha beta");
        sp(&mut s, "hi", "high.onion", "t", "widget alpha beta");
        // identical content ⇒ identical bm25; authority should lift "high.onion"
        s.ensure_host("high.onion", 1.0);
        if let Some(h) = s.hosts.get_mut("high.onion") {
            h.authority = 1.0;
        }
        let r = s.search(
            "widget",
            &SearchOpts {
                authority_weight: 5.0,
                ..SearchOpts::default()
            },
        );
        assert_eq!(urls(&r)[0], "hi");
    }

    /// Scoring is O(terms × docs) under the serving layer's store lock, so the
    /// number of terms has to be bounded: a 64 KiB `?q=` could otherwise carry
    /// ~8000 distinct words, each costing a full sweep of the corpus.
    #[test]
    fn query_terms_are_capped() {
        let mut s = Store::new();
        sp(&mut s, "a", "h.onion", "t", "widget alpha beta gamma delta");
        // A query of MAX_QUERY_TERMS words the doc has, plus one it does not.
        // Uncapped this is an implicit AND that the doc fails; capped, the 33rd
        // term is never scored, so the doc still matches — which is exactly how
        // we can observe the cap from outside.
        let mut q: Vec<String> = (0..MAX_QUERY_TERMS).map(|i| format!("t{i}")).collect();
        q.push("widget".to_string());
        let body = format!("widget {}", q.join(" "));
        sp(&mut s, "b", "h.onion", "t", &body);

        let mut over = q.clone();
        over.push("nosuchtermanywhere".to_string());
        assert_eq!(over.len(), MAX_QUERY_TERMS + 2);
        let r = s.search(&over.join(" "), &SearchOpts::default());
        assert_eq!(urls(&r), vec!["b"], "capped query should still match b");

        // Under the cap the AND is enforced in full: the same query minus enough
        // words to fit finds nothing, because the absent term is now scored.
        let under: Vec<String> = (0..MAX_QUERY_TERMS - 1)
            .map(|i| q[i].clone())
            .chain(std::iter::once("nosuchtermanywhere".to_string()))
            .collect();
        assert_eq!(under.len(), MAX_QUERY_TERMS);
        let r = s.search(&under.join(" "), &SearchOpts::default());
        assert!(r.hits.is_empty(), "{:?}", urls(&r));

        // Phrases are capped the same way and for the same reason.
        let phrases = "\"alpha beta\" ".repeat(MAX_QUERY_PHRASES + 40);
        let r = s.search(&phrases, &SearchOpts::default());
        assert_eq!(urls(&r), vec!["a"]);
    }

    /// A query that matches nothing must not pay for corpus statistics.
    #[test]
    fn no_candidates_skips_the_corpus_statistics_pass() {
        let mut s = Store::new();
        for i in 0..200 {
            sp(
                &mut s,
                &format!("p{i}"),
                "h.onion",
                "title words here",
                "widget alpha beta gamma delta epsilon zeta eta theta iota",
            );
        }
        // Every term is absent, so the candidate set is empty on the first pass
        // and the document-frequency sweep (MAX_QUERY_TERMS × 200 docs) is
        // skipped entirely.
        let junk: Vec<String> = (0..MAX_QUERY_TERMS).map(|i| format!("zzq{i}")).collect();
        let r = s.search(&junk.join(" "), &SearchOpts::default());
        assert_eq!(r.total, 0);
        assert!(r.hits.is_empty());
        // and a hit-bearing query is unaffected by the reordering
        let r = s.search("widget alpha", &SearchOpts::default());
        assert_eq!(r.total, 200);
    }
}
