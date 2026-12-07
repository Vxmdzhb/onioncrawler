//! A page's kind of site (forum, market, wiki, mail, search, blog, chat),
//! guessed from the words of its title, its address and the start of its
//! text, so results can be filtered by kind (`?cat=forum`).
//!
//! It is a guess from page signals, not a label anyone set: a title word
//! counts 3, an address word 2 and a word of the first 2000 bytes of text 1
//! (at most 3 per word), and the best kind needs 3 points, so a single
//! passing mention of "shop" in a forum post doesn't make it a market.

/// Every kind, in the order the filter lists them.
pub const ALL: [&str; 7] = ["forum", "market", "wiki", "mail", "search", "blog", "chat"];

const WORDS: [(&str, &[&str]); 7] = [
    (
        "forum",
        &[
            "forum",
            "forums",
            "board",
            "boards",
            "thread",
            "threads",
            "topic",
            "topics",
            "phpbb",
            "smf",
            "mybb",
            "discourse",
            "replies",
            "subforum",
        ],
    ),
    (
        "market",
        &[
            "market",
            "marketplace",
            "shop",
            "store",
            "vendor",
            "vendors",
            "cart",
            "escrow",
            "checkout",
            "listing",
            "listings",
            "buy",
            "price",
        ],
    ),
    ("wiki", &["wiki", "mediawiki", "encyclopedia", "dokuwiki"]),
    (
        "mail",
        &[
            "mail",
            "email",
            "webmail",
            "inbox",
            "mailbox",
            "smtp",
            "imap",
            "roundcube",
        ],
    ),
    (
        "search",
        &["search", "engine", "index", "directory", "links", "crawler"],
    ),
    (
        "blog",
        &["blog", "weblog", "posts", "post", "archive", "wordpress"],
    ),
    (
        "chat",
        &[
            "chat",
            "irc",
            "xmpp",
            "jabber",
            "matrix",
            "chatroom",
            "messenger",
        ],
    ),
];

fn words(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
}

/// The page's kind, or `None` when no kind stands out.
#[must_use]
pub fn of(title: &str, url: &str, body: &str) -> Option<&'static str> {
    let path = url.split_once(".onion").map_or(url, |(_, p)| p);
    let mut end = body.len().min(2000);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    let mut score = [0u32; 7];
    let mut add = |text: &str, weight: u32, cap: u32| {
        let mut seen = [0u32; 7];
        for w in words(text) {
            for (i, (_, list)) in WORDS.iter().enumerate() {
                if list.contains(&w.as_str()) && seen[i] < cap {
                    seen[i] += 1;
                    score[i] += weight;
                }
            }
        }
    };
    add(title, 3, 2);
    add(path, 2, 2);
    add(&body[..end], 1, 3);
    let (best, &points) = score
        .iter()
        .enumerate()
        .max_by_key(|(i, s)| (**s, usize::MAX - i))?;
    (points >= 3).then(|| WORDS[best].0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_from_title_address_and_text() {
        assert_eq!(
            of("Dread forum — topics", "http://x.onion/", ""),
            Some("forum")
        );
        assert_eq!(
            of(
                "Welcome",
                "http://x.onion/forum/viewtopic.php",
                "Board index. 12 replies in this thread"
            ),
            Some("forum")
        );
        assert_eq!(
            of("The Hidden Wiki", "http://x.onion/wiki/Main_Page", ""),
            Some("wiki")
        );
        assert_eq!(of("Secure webmail", "http://x.onion/", ""), Some("mail"));
        assert_eq!(
            of("Shop", "http://x.onion/cart", "escrow for every vendor"),
            Some("market")
        );
        // one passing mention is not enough
        assert_eq!(
            of(
                "My notes",
                "http://x.onion/notes/1",
                "I went to the shop today."
            ),
            None
        );
        assert_eq!(of("", "", ""), None);
        // a cut in the middle of a character is moved back, not a panic
        let long = "é".repeat(1500);
        assert_eq!(of("", "http://x.onion/", &long), None);
    }
}
