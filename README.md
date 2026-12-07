# onioncrawler

Darknet (.onion/.i2p) crawler: the anti-leak host gate expressed as a type, URL canonicalizer, language guess, SOCKS5 fetch, storage, no-JS search.

Part of the [astrx suite](https://github.com/Vxmdzhb/astrx-suite): one of its engines. The suite repository assembles every engine into the single `astrx` binary (`astrx onioncrawler`) and deploys it.

## Build

    cargo build --release --features net   # the `onioncrawler` binary
    cargo test --all-features

Features: `rand`, `net`. The default build uses the standard library only; `net` (and `rand`) add the suite's two vetted dependencies, tokio and getrandom. CI asserts the default build stays first-party.

## Mirror sets

Addresses that serve one site are grouped into a *mirror set*: one lists the
other in its `/mirrors.txt` (fetched once a day with the front page; one
address or URL per line, PGP clearsigned lists parse), or their front pages
are the same. The site vouches for the addresses its own list reaches; any
other address in the set copies it without being listed, and is flagged as a
likely phishing **clone**.

- The crawler fetches the pages of one vouched-for address per set, the one up
  and seen up most recently, and only the front page of the others. When it
  goes down, the next one takes over.
- Search shows one result per set, lists the other vouched-for addresses
  under it, files clones apart with a warning, and marks a clone's own pages.
  `/api/search` carries `mirror_status`, `mirror_of` and `clones`.
- `/mirrors?host=` and `/api/mirrors?host=` show a host's set,
  `/api/mirror-sets?filter=clones|contested` lists them.
- Behind the admin token (`--admin-token-file`): `POST /purge-set host=…`
  deletes and blocks every address of a set; `POST /mirrors/pin host=…`
  settles a *contested* set (unlisted addresses publishing a list of their
  own) by pinning its real root.
- `crawl --no-mirror-lists` turns the `/mirrors.txt` fetch off.

## Kinds of site

Each result says what kind of site it looks like (`category` in
`/api/search`): forum, market, wiki, mail, search, blog or chat, or nothing
when no kind stands out. It is guessed from the words of the page's title
(3 points each), its address (2) and the first 2000 bytes of its text (1, at
most 3 a word); the best kind needs 3 points. `?cat=forum` keeps one kind.

## Abuse lists

The crawler drops a page on a listed host, a page with a listed keyword in
its title or text, a page a listed pattern matches, and a page embedding
listed media, and refuses listed hosts as seeds. The lists are plain files,
one entry a line, `#` for comments: `--blocklist-hosts`,
`--blocklist-keywords`, `--blocklist-patterns`, `--blocklist-media` (hex
SHA-256), and `--blocklist-host-md5` (Ahmia's `md5(host)` list, read only).

### Patterns

A pattern is a regular expression, matched without regard to case. It looks
at the page's title and text, unless a prefix sends it elsewhere:

| Entry | Looks at |
|---|---|
| `free\s+(?:btc\|bitcoin)` or `page:…` | the title and the text |
| `title:^buy\b` | the title |
| `text:\b\d{16}\b` | the text (its first MiB) |
| `url:/(?:wp-admin\|phpmyadmin)/` | the page's URL |
| `host:^(?:scam\|fake)` | the onion host: a match is never crawled, as if listed |

The syntax is the usual subset: `.`, sets (`[a-z]`, `[^…]`), `\d \w \s \b`
and their capitals, `^ $` (the start and end of the title, text, URL or
host), `* + ? {n} {n,} {n,m}` (counts up to 100), `|`, `(…)` and `(?:…)`.
Backreferences and lookaround are refused: they need backtracking, and the
engine (`src/pattern.rs`) has none — it runs every pattern in one pass over
the text, in time linear in its length whatever the pattern, so a page
crafted against the filter cannot stall the crawl. In the file, only a line
*starting* with `#` is a comment; write `\#` for a pattern that starts with
one. A line that does not compile is left out (and reported, below).

### Editing the lists from the search server

The search server edits the hosts, keywords, patterns and media behind its
admin token:

- `GET /api/blocklist` lists them, with the patterns that do not compile
  (`pattern_invalid`) and the number of Ahmia digests.
- `POST /blocklist` with `kind` (`host`, `keyword`, `pattern` or `media`),
  `value`, and `op`:
  - `add` (the default) takes out of the index what the entry now matches: a
    host's pages (and the host is blocked), the pages a keyword or pattern
    matches (and the hosts a `host:` pattern matches are blocked). A pattern
    that matches an empty text (`a*`, `x?`) is refused: it would match every
    page.
  - `test` changes nothing and answers how many indexed pages the entry would
    take out, with up to ten of their URLs: try a pattern before adding it.
  - `remove` takes it off, and lifts the blocks it had put on hosts; an admin
    purge stays. Media entries apply as pages are fetched.

The file is rewritten atomically and keeps its comments. A running crawl
keeps the lists it started with; the next run reads the new ones.

## What the admin sees and takes out

The search server lists what the crawler has, for the site's admin page
(loopback only, like the rest of it):

- `GET /api/hosts?q=&state=&sort=pages|recent|host&page=&limit=`: every
  host, with its title (of its shortest stored page that has one), its
  state, why it is blocked, the pages of it stored now, and its errors.
- `GET /api/pages?host=&q=&page=&limit=`: the stored pages, of one host or
  all, by URL or title.
- `GET /api/seeds`: the lines of the crawl's seed file, and the seed rows of
  the frontier with how each went. `POST /seeds/add?url=` adds a line (and
  queues the URL now), `POST /seeds/remove?url=` takes it out; both under the
  same rule as `/add`. The seed file is `--seeds-file`, or `seeds.txt` beside
  the store.
- Behind the admin token, `POST /remove` with `host=` or `url=` takes a host
  (its pages, and it is never crawled again) or one page out, and
  `POST /allow` puts it back. `GET /api/removed` lists them.

Removals are kept beside the store in `<db>.removed`, one `host …` or
`url …` per line. The search server drops them from its answers at once; the
crawl reads the file as it starts and every few seconds while it runs, and
deletes them from the store it saves. So, unlike `/purge`, a removal never
waits for a running crawl to end.

## History

This repository was split out of https://github.com/Vxmdzhb/astrx-suite with the full history of its files, each followed back through its renames. The cross-check goldens are explained in [GOLDENS.md](GOLDENS.md).

## License

Released under the [Do Whatever License](LICENSE), with a code of conduct
in the same spirit: [CODE_OF_CONDUCT](CODE_OF_CONDUCT).
