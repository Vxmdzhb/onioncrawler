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

## History

This repository was split out of https://github.com/Vxmdzhb/astrx-suite with the full history of its files, each followed back through its renames. The cross-check goldens are explained in [GOLDENS.md](GOLDENS.md).

## License

Released under the [Do Whatever License](LICENSE), with a code of conduct
in the same spirit: [CODE_OF_CONDUCT](CODE_OF_CONDUCT).
