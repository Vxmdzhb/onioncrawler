//! Mirror sets: the addresses that serve one site.
//!
//! Onion sites run under several addresses at once, for load and because
//! addresses get knocked offline. Phishers copy them: the same pages under an
//! address of their own, with their own payment details. This module groups the
//! addresses the crawler has seen into *sets* and says, for each member, whether
//! the site itself vouches for it.
//!
//! Two things put two addresses in the same set:
//!
//! - **a declaration**: one lists the other in its `/mirrors.txt` (the format
//!   the onion directories use: one address or URL per line, `#` comments, and
//!   anything else on a line ignored, so a PGP clearsigned list parses too);
//! - **the same front page**: their `/` pages are in one SimHash cluster, have
//!   the same SimHash, the same content hash, or one was dropped as an exact
//!   duplicate of the other. A front page that dozens of unrelated addresses
//!   share (a web server's default page) is ignored, as is a near-empty one.
//!
//! Inside a set, the **root** is, among the members that publish a list, the
//! one most other members list, then the one with the most authority, then the
//! oldest. The members the site vouches
//! for are the root and everything reachable from it along `/mirrors.txt`
//! entries: the root lists B, B lists C, so all three are the site. Anything
//! else in the set copies the site without the site listing it:
//!
//! - when the root publishes a list, such a member is a [`MirrorStatus::Clone`],
//!   the likely phishing copy;
//! - when it doesn't, nobody vouches for anyone, and the others are
//!   [`MirrorStatus::Unverified`].
//!
//! A clone cannot vouch for itself: listing itself, or listing the real site,
//! puts it in the set but not on the path from the root. A ring of clones that
//! list each other and not the site is the case this can get wrong: the ring
//! gains the votes. Such a set is marked **contested** (a member that isn't
//! vouched for publishes a list that never reaches the root), and an operator
//! can **pin** the right root, which then wins whatever the votes say.
//!
//! Among the vouched-for members, the one that is up and was seen up most
//! recently is the **primary**: the crawler fetches only its pages (and every
//! member's front page, for liveness), and search shows the others as its
//! mirrors. When the primary goes down, the next one takes over.

use std::collections::{HashMap, HashSet, VecDeque};

use super::{HostRow, Store};
use crate::onion::{is_onion_host, normalize_host};

/// The most addresses read from one `/mirrors.txt`.
pub const MIRRORS_TXT_MAX_HOSTS: usize = 64;

/// How long a fetched `/mirrors.txt` is trusted before it is fetched again.
pub const MIRROR_LIST_TTL: f64 = 86_400.0;

/// A front page shared by more addresses than this is a default page, not a
/// site, and joins nothing.
const CONTENT_GROUP_MAX_HOSTS: usize = 32;

/// A front page with less text than this (in bytes) joins nothing.
const MIN_ROOT_TEXT: usize = 120;

/// Frontier status of a parked row: a page of a vouched-for mirror that is not
/// the primary. It is never leased, and goes back to `queued` when its host
/// becomes the primary or leaves the set.
pub const STATUS_MIRROR: &str = "mirror";

/// One host's `/mirrors.txt`, as last fetched.
#[derive(Clone, Debug, PartialEq)]
pub struct MirrorList {
    pub fetched_at: f64,
    /// Whether a usable list was there (HTTP 200, plain text, one address or
    /// more). An absent list still records when it was looked for.
    pub present: bool,
    pub hosts: Vec<String>,
}

/// What a member is to its set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MirrorStatus {
    /// The vouched-for member the crawler fetches and search shows.
    Primary,
    /// Vouched for by the site, standing by.
    Mirror,
    /// Copies the site, but the site's list doesn't include it.
    Clone,
    /// In a set whose root publishes no list, so nobody vouches for anyone.
    Unverified,
}

impl MirrorStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            MirrorStatus::Primary => "primary",
            MirrorStatus::Mirror => "mirror",
            MirrorStatus::Clone => "clone",
            MirrorStatus::Unverified => "unverified",
        }
    }

    /// Whether the site vouches for this member.
    #[must_use]
    pub fn trusted(self) -> bool {
        matches!(self, MirrorStatus::Primary | MirrorStatus::Mirror)
    }
}

/// One address of a set.
#[derive(Clone, Debug, PartialEq)]
pub struct MirrorMember {
    pub host: String,
    pub status: MirrorStatus,
    pub up: bool,
    pub last_ok: Option<f64>,
    /// How many other members list it.
    pub listed_by: usize,
    /// Whether it publishes a `/mirrors.txt`.
    pub publishes_list: bool,
    /// Whether an operator pinned it as the site.
    pub pinned: bool,
}

/// The addresses of one site.
#[derive(Clone, Debug, PartialEq)]
pub struct MirrorSet {
    /// The primary first (or the root, in an undeclared set), then the other
    /// vouched-for members, then the rest; each group up first, then by when
    /// it was last seen up.
    pub members: Vec<MirrorMember>,
    /// Whether the root publishes a list, which is what makes clones clones.
    pub declared: bool,
    /// Whether an operator pinned a member as the site.
    pub pinned: bool,
    /// Whether a member the site doesn't vouch for publishes a list that never
    /// reaches the root: two groups each claiming to be the site. Worth a look.
    pub contested: bool,
}

impl MirrorSet {
    /// The address shown for the set: the primary, or the root of an
    /// undeclared set.
    #[must_use]
    pub fn primary(&self) -> &str {
        &self.members[0].host
    }

    #[must_use]
    pub fn member(&self, host: &str) -> Option<&MirrorMember> {
        self.members.iter().find(|m| m.host == host)
    }

    /// The vouched-for members, primary first.
    pub fn trusted(&self) -> impl Iterator<Item = &MirrorMember> {
        self.members.iter().filter(|m| m.status.trusted())
    }

    #[must_use]
    pub fn clones(&self) -> usize {
        self.members
            .iter()
            .filter(|m| m.status == MirrorStatus::Clone)
            .count()
    }
}

/// The sets, derived from the store and rebuilt by
/// [`Store::compute_mirror_sets`]; never written to the snapshot.
#[derive(Clone, Debug, Default)]
pub(super) struct MirrorIndex {
    sets: Vec<MirrorSet>,
    of: HashMap<String, usize>,
    /// Vouched-for members that aren't the primary: their pages other than
    /// `/` wait as [`STATUS_MIRROR`].
    parked: HashSet<String>,
}

/// The addresses in a `/mirrors.txt` body, or `None` when it isn't a list.
///
/// Each line may hold a bare address or a URL; the first token that is a v3
/// onion address counts and the rest of the line is ignored. An HTML page (a
/// site that answers every path with its front page) is not a list, however
/// many addresses it links to.
#[must_use]
pub fn parse_mirror_list(body: &str) -> Option<Vec<String>> {
    let head = body.trim_start().get(..512).unwrap_or(body.trim_start());
    let lower = head.to_ascii_lowercase();
    if lower.starts_with('<') || lower.contains("<html") || lower.contains("<!doctype") {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("");
        let found = line.split_whitespace().find_map(host_of_token);
        if let Some(h) = found {
            if !out.contains(&h) {
                out.push(h);
                if out.len() >= MIRRORS_TXT_MAX_HOSTS {
                    break;
                }
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// `http://x.onion/path`, `x.onion:80` or `x.onion` → `x.onion`, if it is a v3
/// onion address.
fn host_of_token(token: &str) -> Option<String> {
    let t = token.trim_matches(|c: char| c == '<' || c == '>' || c == '"' || c == '\'');
    let rest = t.split_once("://").map_or(t, |(_, r)| r);
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let h = normalize_host(host);
    (h.len() == 62 && is_onion_host(&h, false)).then_some(h)
}

/// A URL without its scheme and host: `http://x.onion/a?b` → `/a?b`.
pub(super) fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    match rest.find('/') {
        Some(i) => &rest[i..],
        None => "/",
    }
}

/// A URL's scheme: `http` unless it says otherwise.
pub(super) fn scheme_of(url: &str) -> &str {
    url.split_once("://").map_or("http", |(s, _)| s)
}

/// Union-find over host names.
#[derive(Default)]
struct Groups {
    parent: HashMap<String, String>,
}

impl Groups {
    fn find(&mut self, h: &str) -> String {
        let mut x = h.to_string();
        let mut path = Vec::new();
        loop {
            let p = self
                .parent
                .entry(x.clone())
                .or_insert_with(|| x.clone())
                .clone();
            if p == x {
                break;
            }
            path.push(x);
            x = p;
        }
        for y in path {
            self.parent.insert(y, x.clone());
        }
        x
    }

    fn union(&mut self, a: &str, b: &str) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            // the smaller name roots the group, so the result doesn't depend
            // on the order the edges came in
            if ra < rb {
                self.parent.insert(rb, ra);
            } else {
                self.parent.insert(ra, rb);
            }
        }
    }
}

/// Up first, then last seen up most recently, then by name.
fn liveness_order(a: &MirrorMember, b: &MirrorMember) -> std::cmp::Ordering {
    b.up.cmp(&a.up)
        .then_with(|| {
            b.last_ok
                .unwrap_or(f64::MIN)
                .partial_cmp(&a.last_ok.unwrap_or(f64::MIN))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .then_with(|| a.host.cmp(&b.host))
}

impl Store {
    /// Whether `host`'s `/mirrors.txt` should be fetched: never looked for, or
    /// looked for more than [`MIRROR_LIST_TTL`] ago.
    #[must_use]
    pub fn mirror_list_due(&self, host: &str, now: f64) -> bool {
        self.mirror_lists
            .get(host)
            .is_none_or(|l| l.fetched_at + MIRROR_LIST_TTL <= now)
    }

    /// Record a fetched `/mirrors.txt` (`None`: there was no usable list).
    pub fn save_mirror_list(&mut self, host: &str, hosts: Option<Vec<String>>, now: f64) {
        let host = normalize_host(host);
        let present = hosts.is_some();
        self.mirror_lists.insert(
            host,
            MirrorList {
                fetched_at: now,
                present,
                hosts: hosts.unwrap_or_default(),
            },
        );
    }

    /// `host`'s last fetched `/mirrors.txt`.
    #[must_use]
    pub fn mirror_list(&self, host: &str) -> Option<&MirrorList> {
        self.mirror_lists.get(host)
    }

    /// Record that `host`'s front page was dropped as an exact copy of a page
    /// on `original` (the dedup in [`Store::store_page`] keeps no page for it).
    pub(super) fn record_root_dup(&mut self, host: &str, original: &str) {
        if host != original {
            self.root_dups
                .insert(host.to_string(), original.to_string());
        }
    }

    /// Pin `host` as the root of its set (or unpin it): the operator's answer
    /// to a contested set. Takes effect at once.
    pub fn pin_mirror_root(&mut self, host: &str, on: bool) {
        let host = normalize_host(host);
        if on {
            self.mirror_pins.insert(host);
        } else {
            self.mirror_pins.remove(&host);
        }
        self.compute_mirror_sets();
    }

    /// The set `host` belongs to.
    #[must_use]
    pub fn mirror_set(&self, host: &str) -> Option<&MirrorSet> {
        let host = normalize_host(host);
        self.mirror_index
            .of
            .get(&host)
            .and_then(|&i| self.mirror_index.sets.get(i))
    }

    /// The position of `host`'s set in [`Store::mirror_sets`].
    pub(super) fn mirror_set_index(&self, host: &str) -> Option<usize> {
        self.mirror_index.of.get(host).copied()
    }

    /// Every set, the biggest first.
    #[must_use]
    pub fn mirror_sets(&self) -> &[MirrorSet] {
        &self.mirror_index.sets
    }

    /// `host`'s status in its set and the set's primary.
    #[must_use]
    pub fn mirror_status(&self, host: &str) -> Option<(MirrorStatus, &str)> {
        let set = self.mirror_set(host)?;
        let m = set.member(&normalize_host(host))?;
        Some((m.status, set.primary()))
    }

    /// Whether `host` is a vouched-for mirror standing by, whose pages other
    /// than `/` are not crawled.
    #[must_use]
    pub fn mirror_parked(&self, host: &str) -> bool {
        self.mirror_index.parked.contains(host)
    }

    /// Rebuild the sets, then park the pages of the vouched-for mirrors that
    /// aren't the primary and unpark everything else. Returns the number of
    /// sets. The crawler calls it at the start and end of each run.
    pub fn compute_mirror_sets(&mut self) -> usize {
        self.rebuild_mirror_index();
        self.apply_mirror_parking();
        self.mirror_index.sets.len()
    }

    /// Rebuild the sets without touching the frontier (what `restore` does).
    pub(super) fn rebuild_mirror_index(&mut self) {
        let excluded = |hosts: &HashMap<String, HostRow>, h: &str| {
            hosts
                .get(h)
                .is_some_and(|r| r.state == "blocked" || r.state == "trapped")
        };
        let mut groups = Groups::default();

        // declarations
        let mut lists: Vec<(&String, &MirrorList)> = self
            .mirror_lists
            .iter()
            .filter(|(h, l)| l.present && !excluded(&self.hosts, h))
            .collect();
        lists.sort_by(|a, b| a.0.cmp(b.0));
        for (h, l) in &lists {
            for y in &l.hosts {
                if y != *h && !excluded(&self.hosts, y) {
                    groups.union(h, y);
                }
            }
        }

        // the same front page
        let mut by_key: HashMap<String, Vec<&str>> = HashMap::new();
        for p in self.pages.values() {
            if path_of(&p.url) != "/" || excluded(&self.hosts, &p.host) {
                continue;
            }
            if p.body.as_deref().map_or(0, str::len) < MIN_ROOT_TEXT {
                continue;
            }
            if let Some(c) = p.cluster_id {
                by_key.entry(format!("c{c}")).or_default().push(&p.host);
            }
            if let Some(s) = p.simhash.filter(|&s| s != 0) {
                by_key.entry(format!("s{s}")).or_default().push(&p.host);
            }
            if let Some(h) = p.content_hash.as_deref().filter(|h| !h.is_empty()) {
                by_key.entry(format!("h{h}")).or_default().push(&p.host);
            }
        }
        let mut keyed: Vec<(String, Vec<&str>)> = by_key.into_iter().collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, mut hosts) in keyed {
            hosts.sort_unstable();
            hosts.dedup();
            if hosts.len() < 2 || hosts.len() > CONTENT_GROUP_MAX_HOSTS {
                continue;
            }
            for h in &hosts[1..] {
                groups.union(hosts[0], h);
            }
        }
        let mut dups: Vec<(&String, &String)> = self.root_dups.iter().collect();
        dups.sort();
        for (h, orig) in dups {
            if !excluded(&self.hosts, h) && !excluded(&self.hosts, orig) {
                groups.union(h, orig);
            }
        }

        // components with two members or more
        let names: Vec<String> = groups.parent.keys().cloned().collect();
        let mut comps: HashMap<String, Vec<String>> = HashMap::new();
        for h in names {
            let r = groups.find(&h);
            comps.entry(r).or_default().push(h);
        }
        let mut sets: Vec<MirrorSet> = comps
            .into_values()
            .filter(|c| c.len() > 1)
            .map(|c| self.build_set(c))
            .collect();
        sets.sort_by(|a, b| {
            b.members
                .len()
                .cmp(&a.members.len())
                .then_with(|| a.primary().cmp(b.primary()))
        });

        let mut of = HashMap::new();
        let mut parked = HashSet::new();
        for (i, s) in sets.iter().enumerate() {
            for m in &s.members {
                of.insert(m.host.clone(), i);
                if m.status == MirrorStatus::Mirror {
                    parked.insert(m.host.clone());
                }
            }
        }
        self.mirror_index = MirrorIndex { sets, of, parked };
    }

    fn build_set(&self, mut hosts: Vec<String>) -> MirrorSet {
        hosts.sort();
        let in_set: HashSet<&str> = hosts.iter().map(String::as_str).collect();
        let list_of = |h: &str| -> Option<&Vec<String>> {
            self.mirror_lists
                .get(h)
                .filter(|l| l.present)
                .map(|l| &l.hosts)
        };
        // who lists whom, inside the set
        let mut listed_by: HashMap<&str, Vec<&str>> = HashMap::new();
        for h in &hosts {
            if let Some(l) = list_of(h) {
                for y in l {
                    if y != h && in_set.contains(y.as_str()) {
                        listed_by.entry(y.as_str()).or_default().push(h.as_str());
                    }
                }
            }
        }
        let votes = |h: &str| listed_by.get(h).map_or(0, Vec::len);
        // A vote counts double when the voter is itself listed by someone: a
        // ring of fresh clones listing each other counts once per member, the
        // site's own mirrors listing each other twice.
        let weight = |h: &str| -> usize {
            listed_by.get(h).map_or(0, |vs| {
                vs.iter().map(|v| if votes(v) > 0 { 2 } else { 1 }).sum()
            })
        };
        // what a member's lists reach, inside the set, itself included
        let reach = |from: &str| -> HashSet<String> {
            let mut seen: HashSet<String> = HashSet::from([from.to_string()]);
            let mut queue: VecDeque<String> = VecDeque::from([from.to_string()]);
            while let Some(x) = queue.pop_front() {
                if let Some(l) = list_of(&x) {
                    for y in l {
                        if in_set.contains(y.as_str()) && seen.insert(y.clone()) {
                            queue.push_back(y.clone());
                        }
                    }
                }
            }
            seen
        };
        let row = |h: &str| self.hosts.get(h);
        let pinned_here: Vec<&String> = hosts
            .iter()
            .filter(|h| self.mirror_pins.contains(h.as_str()))
            .collect();
        // A pin says "this address is the site". The root has to publish a
        // list to vouch for anyone, so a pinned address that publishes none
        // hands the pin to the publishers whose lists reach it.
        let pin = |h: &str| -> u8 {
            if list_of(h).is_none() {
                return 0;
            }
            if self.mirror_pins.contains(h) {
                return 2;
            }
            let r = reach(h);
            u8::from(pinned_here.iter().any(|p| r.contains(p.as_str())))
        };
        let root = hosts
            .iter()
            .max_by(|a, b| {
                pin(a)
                    .cmp(&pin(b))
                    // a member that publishes a list can vouch; one that
                    // doesn't would leave the whole set undeclared
                    .then_with(|| list_of(a).is_some().cmp(&list_of(b).is_some()))
                    // with no list anywhere, a pin still names the root
                    .then_with(|| {
                        self.mirror_pins
                            .contains(a.as_str())
                            .cmp(&self.mirror_pins.contains(b.as_str()))
                    })
                    .then_with(|| weight(a).cmp(&weight(b)))
                    .then_with(|| {
                        let (x, y) = (
                            row(a).map_or(0.0, |r| r.authority),
                            row(b).map_or(0.0, |r| r.authority),
                        );
                        x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| {
                        // older wins: a smaller first_seen is "greater" here
                        let (x, y) = (
                            row(a).and_then(|r| r.first_seen).unwrap_or(f64::MAX),
                            row(b).and_then(|r| r.first_seen).unwrap_or(f64::MAX),
                        );
                        y.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| b.cmp(a))
            })
            .cloned()
            .unwrap_or_default();
        let declared = list_of(&root).is_some();
        let pinned = !pinned_here.is_empty();

        // vouched for: reachable from the root along list entries
        let trusted: HashSet<String> = if declared {
            reach(&root)
        } else {
            HashSet::from([root.clone()])
        };
        let contested = declared
            && hosts
                .iter()
                .filter(|h| !trusted.contains(*h) && list_of(h).is_some())
                .any(|h| !reach(h).contains(&root));

        let mut members: Vec<MirrorMember> = hosts
            .iter()
            .map(|h| {
                let r = row(h);
                MirrorMember {
                    host: h.clone(),
                    status: if trusted.contains(h) {
                        MirrorStatus::Mirror
                    } else if declared {
                        MirrorStatus::Clone
                    } else {
                        MirrorStatus::Unverified
                    },
                    // a listed address never fetched isn't known to be up
                    up: r.is_some_and(|r| r.up && r.last_ok.is_some() && r.state != "dead"),
                    last_ok: r.and_then(|r| r.last_ok),
                    listed_by: votes(h),
                    publishes_list: list_of(h).is_some(),
                    pinned: self.mirror_pins.contains(h.as_str()),
                }
            })
            .collect();
        if declared {
            members.sort_by(|a, b| {
                b.status
                    .trusted()
                    .cmp(&a.status.trusted())
                    .then_with(|| liveness_order(a, b))
            });
        } else {
            // nobody vouched for: the root stays first, so the set keeps one
            // name however the members' liveness moves
            members.sort_by(|a, b| {
                (b.host == root)
                    .cmp(&(a.host == root))
                    .then_with(|| liveness_order(a, b))
            });
        }
        if declared {
            members[0].status = MirrorStatus::Primary;
        } else if let Some(m) = members.first_mut() {
            m.status = MirrorStatus::Unverified;
        }
        MirrorSet {
            members,
            declared,
            pinned,
            contested,
        }
    }

    /// Park the frontier rows of vouched-for mirrors standing by (all but `/`)
    /// and return every other parked row to the queue.
    pub(super) fn apply_mirror_parking(&mut self) {
        let parked = &self.mirror_index.parked;
        for row in self.frontier.values_mut() {
            let wait = parked.contains(&row.host) && path_of(&row.url) != "/";
            if wait && row.status == "queued" {
                row.status = STATUS_MIRROR.to_string();
            } else if !wait && row.status == STATUS_MIRROR {
                row.status = "queued".to_string();
                row.lease_expires = 0.0;
            }
        }
    }

    /// Purge every address of `host`'s set (or `host` alone, outside a set):
    /// pages deleted, hosts blocked so they are never crawled again. Returns
    /// each host with the number of pages removed.
    pub fn purge_mirror_set(&mut self, host: &str) -> Vec<(String, usize)> {
        let host = normalize_host(host);
        let hosts: Vec<String> = match self.mirror_set(&host) {
            Some(set) => set.members.iter().map(|m| m.host.clone()).collect(),
            None => vec![host],
        };
        let out = hosts
            .into_iter()
            .map(|h| {
                let n = self.purge_host(&h);
                (h, n)
            })
            .collect();
        self.compute_mirror_sets();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn onion(c: char) -> String {
        format!("{}.onion", c.to_string().repeat(56))
    }

    #[test]
    fn parses_bare_hosts_urls_comments_and_clearsigned() {
        let (a, b, c) = (onion('a'), onion('b'), onion('c'));
        let body = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n# our mirrors\nhttp://{a}/\n{b}:80 primary\n  https://{c}/x  # third\nnot an address\nhttp://{a}/again\n-----BEGIN PGP SIGNATURE-----\niQIzBAEBCgAdFiEE\n-----END PGP SIGNATURE-----\n"
        );
        assert_eq!(parse_mirror_list(&body), Some(vec![a, b, c]));
    }

    #[test]
    fn html_and_empty_bodies_are_not_lists() {
        let a = onion('a');
        assert_eq!(
            parse_mirror_list(&format!("<!DOCTYPE html><a href='http://{a}/'>x</a>")),
            None
        );
        assert_eq!(parse_mirror_list(&format!("  <html>{a}</html>")), None);
        assert_eq!(parse_mirror_list("nothing here\n"), None);
        assert_eq!(parse_mirror_list("http://example.com/\n"), None);
    }

    #[test]
    fn lists_are_capped() {
        let alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        let mut body = String::new();
        for x in alphabet.chars() {
            for y in alphabet.chars().take(3) {
                body.push_str(&format!("{x}{y}{}d.onion\n", "q".repeat(53)));
            }
        }
        assert_eq!(
            parse_mirror_list(&body).map(|l| l.len()),
            Some(MIRRORS_TXT_MAX_HOSTS)
        );
    }

    const BODY: &str = "Welcome to the Example Market. Browse vendors, read reviews, \
        and check out with escrow. Always verify the address against our mirror list \
        before you log in. Support is open every day.";

    /// A host whose front page carries `body`, seen up at `now`.
    fn site(s: &mut Store, host: &str, body: &str, now: f64) {
        s.ensure_host(host, now);
        s.store_page(
            &format!("http://{host}/"),
            host,
            Some("Example Market"),
            Some(body),
            Some(&format!("hash-{host}")),
            Some(200),
            Some("text/html"),
            Some(100),
            now,
            true,
            None,
            None,
            None,
        );
        s.record_fetch_up(host, now);
    }

    fn status(s: &Store, host: &str) -> Option<MirrorStatus> {
        s.mirror_status(host).map(|(st, _)| st)
    }

    fn queue(s: &mut Store, url: &str) {
        let c = crate::canonical::canonicalize(url, None, false, false).expect("url");
        s.enqueue(&c, 1, 0, crate::store::Caps::default(), 1.0, true);
    }

    fn frontier_status(s: &Store, url: &str) -> String {
        s.frontier
            .values()
            .find(|r| r.url == url)
            .map(|r| r.status.clone())
            .unwrap_or_default()
    }

    /// A lists A, B, C; B lists the same; D copies A's front page and lists
    /// A and itself.
    fn market() -> (Store, [String; 4]) {
        let [a, b, c, d] = ['a', 'b', 'c', 'd'].map(onion);
        let mut s = Store::new();
        site(&mut s, &a, BODY, 100.0);
        site(&mut s, &b, BODY, 300.0);
        site(&mut s, &c, BODY, 200.0);
        site(&mut s, &d, BODY, 400.0);
        let real = Some(vec![a.clone(), b.clone(), c.clone()]);
        s.save_mirror_list(&a, real.clone(), 1.0);
        s.save_mirror_list(&b, real, 1.0);
        s.save_mirror_list(&d, Some(vec![a.clone(), d.clone()]), 1.0);
        s.compute_mirror_sets();
        (s, [a, b, c, d])
    }

    #[test]
    fn the_site_vouches_for_its_list_and_a_copy_is_a_clone() {
        let (s, [a, b, c, d]) = market();
        assert_eq!(s.mirror_sets().len(), 1);
        let set = s.mirror_set(&a).expect("set");
        assert!(set.declared && !set.contested && !set.pinned);
        // the most recently seen up of the vouched-for members leads
        assert_eq!(set.primary(), b);
        assert_eq!(status(&s, &b), Some(MirrorStatus::Primary));
        assert_eq!(status(&s, &a), Some(MirrorStatus::Mirror));
        assert_eq!(status(&s, &c), Some(MirrorStatus::Mirror));
        // seen up last of all, but nobody the site trusts lists it
        assert_eq!(status(&s, &d), Some(MirrorStatus::Clone));
        assert_eq!(set.clones(), 1);
        let order: Vec<&str> = set.members.iter().map(|m| m.host.as_str()).collect();
        assert_eq!(order, vec![b.as_str(), c.as_str(), a.as_str(), d.as_str()]);
        assert_eq!(set.member(&a).map(|m| m.listed_by), Some(2));
    }

    #[test]
    fn without_a_list_nobody_is_vouched_for() {
        let [a, e] = ['a', 'e'].map(onion);
        let mut s = Store::new();
        site(&mut s, &a, BODY, 100.0);
        site(&mut s, &e, BODY, 200.0);
        site(&mut s, &onion('f'), "something else entirely, long enough to count as a front page of its own and not a copy of the market at all", 1.0);
        s.compute_mirror_sets();
        assert_eq!(s.mirror_sets().len(), 1);
        let set = s.mirror_set(&e).expect("set");
        assert!(!set.declared);
        assert_eq!(status(&s, &a), Some(MirrorStatus::Unverified));
        assert_eq!(status(&s, &e), Some(MirrorStatus::Unverified));
        assert!(s.mirror_set(&onion('f')).is_none());
        // nothing waits: with nobody vouched for, every copy is crawled
        assert!(!s.mirror_parked(&a) && !s.mirror_parked(&e));
    }

    #[test]
    fn short_or_widely_shared_front_pages_join_nothing() {
        let mut s = Store::new();
        site(&mut s, &onion('a'), "It works!", 1.0);
        site(&mut s, &onion('b'), "It works!", 1.0);
        s.compute_mirror_sets();
        assert!(s.mirror_sets().is_empty());
    }

    #[test]
    fn standing_by_mirrors_wait_and_the_next_takes_over() {
        let (mut s, [a, b, c, d]) = market();
        for h in [&a, &b, &c, &d] {
            queue(&mut s, &format!("http://{h}/page"));
        }
        // queued before the sets existed: parked on the next computation
        s.compute_mirror_sets();
        assert_eq!(frontier_status(&s, &format!("http://{b}/page")), "queued");
        assert_eq!(
            frontier_status(&s, &format!("http://{a}/page")),
            STATUS_MIRROR
        );
        assert_eq!(
            frontier_status(&s, &format!("http://{c}/page")),
            STATUS_MIRROR
        );
        // a clone is its own site to the crawler
        assert_eq!(frontier_status(&s, &format!("http://{d}/page")), "queued");
        // queued while parked: waits at once, but a front page never does
        queue(&mut s, &format!("http://{a}/other"));
        assert_eq!(
            frontier_status(&s, &format!("http://{a}/other")),
            STATUS_MIRROR
        );
        queue(&mut s, &format!("http://{c}/"));
        assert_eq!(frontier_status(&s, &format!("http://{c}/")), "queued");
        // the primary goes down: the vouched-for member seen up last takes over
        for t in 0..3 {
            s.record_fetch_down(&b, 500.0 + f64::from(t), 3);
        }
        s.compute_mirror_sets();
        assert_eq!(s.mirror_set(&a).map(MirrorSet::primary), Some(c.as_str()));
        assert_eq!(frontier_status(&s, &format!("http://{c}/page")), "queued");
        assert_eq!(
            frontier_status(&s, &format!("http://{b}/page")),
            STATUS_MIRROR
        );
        let (queued, _) = s.pending_summary(1.0);
        assert!(queued >= 3);
    }

    #[test]
    fn a_ring_of_clones_is_contested_until_pinned() {
        let [a, b] = ['a', 'b'].map(onion);
        let ring = ['p', 'q', 'r'].map(onion);
        let mut s = Store::new();
        site(&mut s, &a, BODY, 100.0);
        site(&mut s, &b, BODY, 100.0);
        for h in &ring {
            site(&mut s, h, BODY, 900.0);
            s.save_mirror_list(h, Some(ring.to_vec()), 1.0);
        }
        s.save_mirror_list(&a, Some(vec![a.clone(), b.clone()]), 1.0);
        s.save_mirror_list(&b, Some(vec![a.clone(), b.clone()]), 1.0);
        s.compute_mirror_sets();
        // the ring is bigger than the site's own list, so it wins the vote...
        let set = s.mirror_set(&a).expect("set");
        assert!(set.contested);
        assert_eq!(status(&s, &a), Some(MirrorStatus::Clone));
        // ...until the operator pins the site
        s.pin_mirror_root(&a, true);
        let set = s.mirror_set(&a).expect("set");
        assert!(set.pinned && set.contested);
        assert!(status(&s, &a).is_some_and(MirrorStatus::trusted));
        assert!(status(&s, &b).is_some_and(MirrorStatus::trusted));
        for h in &ring {
            assert_eq!(status(&s, h), Some(MirrorStatus::Clone));
        }
        // the pin survives a snapshot (checked below); pinning an address
        // that publishes no list hands the root to a list that reaches it
        let c = onion('c');
        site(&mut s, &c, BODY, 50.0);
        s.save_mirror_list(&a, Some(vec![a.clone(), b.clone(), c.clone()]), 1.0);
        s.pin_mirror_root(&a, false);
        s.pin_mirror_root(&c, true);
        let set = s.mirror_set(&a).expect("set");
        assert!(set.pinned && set.declared);
        assert!(set
            .member(&c)
            .is_some_and(|m| m.pinned && m.status.trusted()));
        assert!(status(&s, &a).is_some_and(MirrorStatus::trusted));
        s.pin_mirror_root(&c, false);
        s.pin_mirror_root(&a, true);
        let back = Store::restore(&s.snapshot()).expect("restore");
        assert!(back.mirror_set(&a).is_some_and(|x| x.pinned));
        s.pin_mirror_root(&a, false);
        assert!(!s.mirror_set(&a).expect("set").pinned);
    }

    #[test]
    fn an_exact_copy_of_a_front_page_joins_the_set() {
        let [a, b] = ['a', 'b'].map(onion);
        let mut s = Store::new();
        for h in [&a, &b] {
            s.ensure_host(h, 1.0);
            s.store_page(
                &format!("http://{h}/"),
                h,
                Some("t"),
                Some(BODY),
                Some("same-hash"),
                Some(200),
                Some("text/html"),
                Some(1),
                1.0,
                true,
                None,
                None,
                None,
            );
        }
        assert_eq!(s.page_count(), 1);
        s.compute_mirror_sets();
        assert!(s.mirror_set(&b).is_some_and(|x| x.member(&a).is_some()));
    }

    #[test]
    fn lists_and_sets_survive_a_snapshot_and_old_snapshots_restore() {
        let (s, [a, _, _, d]) = market();
        let back = Store::restore(&s.snapshot()).expect("restore");
        assert_eq!(back.mirror_sets(), s.mirror_sets());
        assert_eq!(back.mirror_list(&d), s.mirror_list(&d));
        assert_eq!(back.snapshot(), s.snapshot());
        // a version-1 blob: the same layout without the trailing sections
        let mut old = Store::new();
        site(&mut old, &a, BODY, 1.0);
        let mut v1 = old.snapshot();
        v1[0] = 1;
        v1.truncate(v1.len() - 3 * 8);
        let back = Store::restore(&v1).expect("v1 restores");
        assert_eq!(back.page_count(), 1);
        assert!(back.mirror_sets().is_empty());
    }

    #[test]
    fn purging_a_set_blocks_every_address() {
        let (mut s, [a, b, c, d]) = market();
        let purged = s.purge_mirror_set(&c);
        let hosts: Vec<&str> = purged.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(hosts.len(), 4);
        for h in [&a, &b, &c, &d] {
            assert!(hosts.contains(&h.as_str()));
            assert_eq!(s.get_host(h).map(|r| r.state.as_str()), Some("blocked"));
        }
        assert_eq!(s.page_count(), 0);
        assert!(s.mirror_sets().is_empty());
        // outside a set, only the host itself
        let e = onion('e');
        site(&mut s, &e, BODY, 1.0);
        assert_eq!(s.purge_mirror_set(&e), vec![(e.clone(), 1)]);
    }

    fn page(s: &mut Store, host: &str, path: &str, title: &str, body: &str) {
        s.store_page(
            &format!("http://{host}{path}"),
            host,
            Some(title),
            Some(body),
            Some(&format!("{host}{path}")),
            Some(200),
            Some("text/html"),
            Some(1),
            1.0,
            true,
            None,
            None,
            None,
        );
    }

    #[test]
    fn search_lists_the_vouched_for_addresses_and_files_clones_apart() {
        use crate::store::SearchOpts;
        let (mut s, [a, b, c, d]) = market();
        // the clone's copy of the guide says more about the query, so it ranks
        // first; the real one is on the primary
        page(
            &mut s,
            &d,
            "/guide",
            "Escrow guide",
            "escrow escrow escrow how to pay",
        );
        page(
            &mut s,
            &b,
            "/guide",
            "Escrow guide",
            "escrow how to pay safely",
        );
        let opts = SearchOpts {
            collapse: true,
            ..SearchOpts::default()
        };
        let r = s.search("escrow guide", &opts);
        assert_eq!(r.hits.len(), 1);
        let h = &r.hits[0];
        assert_eq!(h.host, b);
        assert_eq!(h.mirror_status, Some(MirrorStatus::Primary));
        assert_eq!(h.mirror_of, None);
        // the other vouched-for addresses, crawled or not, by liveness
        assert_eq!(
            h.mirrors,
            vec![format!("http://{c}/guide"), format!("http://{a}/guide")]
        );
        assert_eq!(h.clones, vec![format!("http://{d}/guide")]);

        // a page only the clone has stands alone, marked
        page(&mut s, &d, "/login", "Sign in", "sign in to your wallet");
        let r = s.search("wallet", &opts);
        assert_eq!(r.hits[0].mirror_status, Some(MirrorStatus::Clone));
        assert_eq!(r.hits[0].mirror_of.as_deref(), Some(b.as_str()));
        assert!(r.hits[0].mirrors.is_empty());

        // without collapse: marked, nothing grouped
        let r = s.search("escrow guide", &SearchOpts::default());
        assert_eq!(r.hits.len(), 2);
        assert!(r
            .hits
            .iter()
            .all(|h| h.mirrors.is_empty() && h.clones.is_empty()));
    }

    #[test]
    fn paths_and_schemes() {
        assert_eq!(path_of("http://x.onion/a?b"), "/a?b");
        assert_eq!(path_of("http://x.onion"), "/");
        assert_eq!(scheme_of("https://x.onion/"), "https");
        assert_eq!(scheme_of("x.onion/"), "http");
    }
}
