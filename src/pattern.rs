//! Regular expressions for the abuse lists, without a third-party crate and
//! without backtracking.
//!
//! A pattern compiles to a Thompson NFA that a Pike VM runs over the text, as
//! RE2 and Rust's `regex` crate do: every state the pattern can be in moves
//! forward together, one character at a time, so matching takes time linear in
//! the text whatever the pattern. A pattern like `(a+)+$`, which can stall a
//! backtracking engine for hours on a page of `a`s, costs here what any other
//! does. That matters: the patterns run on every page the crawler fetches, and
//! the pages are written by whoever runs the site being crawled.
//!
//! Several patterns compile into one program ([`RegexSet`]), so a page is read
//! once for all of them.
//!
//! The syntax is the common subset:
//!
//! | | |
//! |---|---|
//! | `abc` | the characters, **ignoring case** (always) |
//! | `.` | any character but a line break |
//! | `[a-z0-9_]`, `[^…]` | a set, or anything outside it; `\d \w \s` work inside |
//! | `\d \w \s`, `\D \W \S` | digit, word character (letter, digit, `_`), whitespace; and their opposites |
//! | `\b`, `\B` | a word boundary, and anywhere else |
//! | `^`, `$` | the start and the end of the text checked (a title, the page's text, a URL, a host) |
//! | `x*`, `x+`, `x?`, `x{n}`, `x{n,}`, `x{n,m}` | repetition (`n`, `m` up to 100); a trailing `?` (lazy) is accepted and changes nothing, since only *whether* a pattern matches counts |
//! | `a\|b`, `(…)`, `(?:…)` | alternatives and groups |
//! | `\.` `\\` `\(` …, `\n` `\t` `\r` | a punctuation character as itself; a line break, tab, carriage return |
//!
//! Backreferences, lookaround and inline flags are not supported (they need
//! backtracking); using one is an error, not a silent mismatch.

use std::fmt;

/// Longest pattern accepted, in characters.
pub const MAX_PATTERN_CHARS: usize = 500;
/// Largest count in `{n,m}`.
pub const MAX_REPEAT: u32 = 100;
/// Largest program one pattern may compile to (instructions).
const MAX_INSTS: usize = 10_000;
/// Deepest nesting of groups.
const MAX_DEPTH: usize = 32;

/// Why a pattern does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError(pub String);

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, PatternError> {
    Err(PatternError(msg.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    Start,
    End,
    Word,
    NotWord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

impl Item {
    fn matches(&self, c: char) -> bool {
        match *self {
            Item::Range(a, b) => a <= c && c <= b,
            Item::Digit(neg) => c.is_ascii_digit() != neg,
            Item::Word(neg) => is_word(c) != neg,
            Item::Space(neg) => c.is_whitespace() != neg,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Class {
    items: Vec<Item>,
    negated: bool,
}

impl Class {
    fn matches(&self, c: char) -> bool {
        self.items.iter().any(|i| i.matches(c)) != self.negated
    }

    fn single(item: Item) -> Self {
        Class {
            items: vec![item],
            negated: false,
        }
    }
}

#[derive(Debug, Clone)]
enum Node {
    Empty,
    Char(char),
    Any,
    Class(Class),
    Look(Look),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
    },
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The text is lowercased before it is matched, so the pattern is folded the
/// same way: a letter to its lowercase, and a set gains the lowercase of every
/// capital it holds.
fn fold(c: char) -> char {
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

fn fold_class(mut class: Class) -> Class {
    let mut extra = Vec::new();
    for item in &class.items {
        if let Item::Range(a, b) = *item {
            // ASCII capitals: one shifted range.
            let lo = a.max('A');
            let hi = b.min('Z');
            if lo <= hi {
                extra.push(Item::Range(
                    char::from(lo as u8 + 32),
                    char::from(hi as u8 + 32),
                ));
            }
            // Beyond ASCII, letter by letter while the range is small.
            if (b as u32) >= 0x80 && (b as u32).saturating_sub(a as u32) <= 2048 {
                for c in (a as u32).max(0x80)..=(b as u32) {
                    if let Some(c) = char::from_u32(c) {
                        let l = fold(c);
                        if l != c {
                            extra.push(Item::Range(l, l));
                        }
                    }
                }
            }
        }
    }
    class.items.extend(extra);
    class
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, k: usize) -> Option<char> {
        self.chars.get(self.pos + k).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn parse_alt(&mut self) -> Result<Node, PatternError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_concat()?);
        }
        Ok(if branches.len() == 1 {
            branches.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alt(branches)
        })
    }

    fn parse_concat(&mut self) -> Result<Node, PatternError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            items.push(self.parse_repeat()?);
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap_or(Node::Empty),
            _ => Node::Concat(items),
        })
    }

    fn parse_repeat(&mut self) -> Result<Node, PatternError> {
        let mut node = self.parse_atom()?;
        loop {
            let (min, max) = match self.peek() {
                Some('*') => {
                    self.bump();
                    (0, None)
                }
                Some('+') => {
                    self.bump();
                    (1, None)
                }
                Some('?') => {
                    self.bump();
                    (0, Some(1))
                }
                Some('{') if self.counted_ahead() => self.parse_counts()?,
                _ => return Ok(node),
            };
            if matches!(node, Node::Look(_) | Node::Empty) {
                return err("nothing to repeat");
            }
            // A lazy marker: whether a pattern matches is all that counts.
            if self.peek() == Some('?') {
                self.bump();
            }
            node = Node::Repeat {
                node: Box::new(node),
                min,
                max,
            };
        }
    }

    /// Whether a `{` here starts `{n}`, `{n,}` or `{n,m}` (anything else is
    /// a literal brace, as in most engines).
    fn counted_ahead(&self) -> bool {
        let mut k = 1;
        let mut digits = 0;
        while self.peek_at(k).is_some_and(|c| c.is_ascii_digit()) {
            k += 1;
            digits += 1;
        }
        if digits == 0 {
            return false;
        }
        if self.peek_at(k) == Some(',') {
            k += 1;
            while self.peek_at(k).is_some_and(|c| c.is_ascii_digit()) {
                k += 1;
            }
        }
        self.peek_at(k) == Some('}')
    }

    fn parse_counts(&mut self) -> Result<(u32, Option<u32>), PatternError> {
        self.bump(); // {
        let number = |p: &mut Parser| -> Result<Option<u32>, PatternError> {
            let mut s = String::new();
            while let Some(c) = p.peek().filter(char::is_ascii_digit) {
                s.push(c);
                p.bump();
            }
            if s.is_empty() {
                return Ok(None);
            }
            match s.parse::<u32>() {
                Ok(n) if n <= MAX_REPEAT => Ok(Some(n)),
                _ => err(format!("a count is at most {MAX_REPEAT}")),
            }
        };
        let min = number(self)?.unwrap_or(0);
        let max = if self.peek() == Some(',') {
            self.bump();
            number(self)?
        } else {
            Some(min)
        };
        self.bump(); // }
        if max.is_some_and(|m| m < min) {
            return err("in {n,m}, m is smaller than n");
        }
        Ok((min, max))
    }

    fn parse_atom(&mut self) -> Result<Node, PatternError> {
        let Some(c) = self.bump() else {
            return Ok(Node::Empty);
        };
        Ok(match c {
            '(' => {
                if self.peek() == Some('?') {
                    if self.peek_at(1) == Some(':') {
                        self.pos += 2;
                    } else {
                        return err("only (…) and (?:…) groups are supported");
                    }
                }
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return err("groups nested too deep");
                }
                let inner = self.parse_alt()?;
                self.depth -= 1;
                if self.bump() != Some(')') {
                    return err("a '(' is not closed");
                }
                inner
            }
            '[' => Node::Class(fold_class(self.parse_class()?)),
            '.' => Node::Any,
            '^' => Node::Look(Look::Start),
            '$' => Node::Look(Look::End),
            '*' | '+' | '?' => return err(format!("nothing to repeat before '{c}'")),
            '\\' => self.parse_escape()?,
            c => Node::Char(fold(c)),
        })
    }

    fn parse_escape(&mut self) -> Result<Node, PatternError> {
        let Some(c) = self.bump() else {
            return err("the pattern ends with '\\'");
        };
        Ok(match c {
            'd' => Node::Class(Class::single(Item::Digit(false))),
            'D' => Node::Class(Class::single(Item::Digit(true))),
            'w' => Node::Class(Class::single(Item::Word(false))),
            'W' => Node::Class(Class::single(Item::Word(true))),
            's' => Node::Class(Class::single(Item::Space(false))),
            'S' => Node::Class(Class::single(Item::Space(true))),
            'b' => Node::Look(Look::Word),
            'B' => Node::Look(Look::NotWord),
            _ => Node::Char(fold(Self::literal_escape(c)?)),
        })
    }

    fn literal_escape(c: char) -> Result<char, PatternError> {
        match c {
            'n' => Ok('\n'),
            't' => Ok('\t'),
            'r' => Ok('\r'),
            c if c.is_ascii_alphanumeric() => err(format!(
                "'\\{c}' is not supported (backreferences and the like need backtracking)"
            )),
            c => Ok(c),
        }
    }

    fn parse_class(&mut self) -> Result<Class, PatternError> {
        let mut class = Class {
            items: Vec::new(),
            negated: false,
        };
        if self.peek() == Some('^') {
            self.bump();
            class.negated = true;
        }
        let mut first = true;
        loop {
            let Some(c) = self.bump() else {
                return err("a '[' is not closed");
            };
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                let Some(e) = self.bump() else {
                    return err("a '[' is not closed");
                };
                match e {
                    'd' | 'D' => {
                        class.items.push(Item::Digit(e == 'D'));
                        continue;
                    }
                    'w' | 'W' => {
                        class.items.push(Item::Word(e == 'W'));
                        continue;
                    }
                    's' | 'S' => {
                        class.items.push(Item::Space(e == 'S'));
                        continue;
                    }
                    e => Self::literal_escape(e)?,
                }
            } else {
                c
            };
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|n| n != ']') {
                self.bump(); // -
                let hi = match self.bump() {
                    Some('\\') => match self.bump() {
                        Some(e) => Self::literal_escape(e)?,
                        None => return err("a '[' is not closed"),
                    },
                    Some(h) => h,
                    None => return err("a '[' is not closed"),
                };
                if hi < lo {
                    return err(format!("the range {lo}-{hi} is backwards"));
                }
                class.items.push(Item::Range(lo, hi));
            } else {
                class.items.push(Item::Range(lo, lo));
            }
        }
        Ok(class)
    }
}

fn parse(pattern: &str) -> Result<Node, PatternError> {
    if pattern.chars().count() > MAX_PATTERN_CHARS {
        return err(format!(
            "a pattern is at most {MAX_PATTERN_CHARS} characters"
        ));
    }
    let mut p = Parser {
        chars: pattern.chars().collect(),
        pos: 0,
        depth: 0,
    };
    let node = p.parse_alt()?;
    if p.pos < p.chars.len() {
        return err("a ')' has no '('");
    }
    Ok(node)
}

#[derive(Debug, Clone)]
enum Inst {
    Char(char),
    Any,
    Class(usize),
    Look(Look),
    Split(usize, usize),
    Jmp(usize),
    Match(usize),
}

#[derive(Debug, Clone, Default)]
struct Program {
    insts: Vec<Inst>,
    classes: Vec<Class>,
}

impl Program {
    fn push(&mut self, inst: Inst, limit: usize) -> Result<usize, PatternError> {
        if self.insts.len() >= limit {
            return err("the pattern is too large once its repetitions are spelled out");
        }
        self.insts.push(inst);
        Ok(self.insts.len() - 1)
    }

    fn patch(&mut self, at: usize, to: usize, second: bool) {
        match &mut self.insts[at] {
            Inst::Split(a, b) => {
                if second {
                    *b = to;
                } else {
                    *a = to;
                }
            }
            Inst::Jmp(a) => *a = to,
            _ => {}
        }
    }

    fn emit(&mut self, node: &Node, limit: usize) -> Result<(), PatternError> {
        match node {
            Node::Empty => {}
            Node::Char(c) => {
                self.push(Inst::Char(*c), limit)?;
            }
            Node::Any => {
                self.push(Inst::Any, limit)?;
            }
            Node::Class(c) => {
                self.classes.push(c.clone());
                self.push(Inst::Class(self.classes.len() - 1), limit)?;
            }
            Node::Look(l) => {
                self.push(Inst::Look(*l), limit)?;
            }
            Node::Concat(items) => {
                for n in items {
                    self.emit(n, limit)?;
                }
            }
            Node::Alt(branches) => {
                let mut jumps = Vec::new();
                for (i, b) in branches.iter().enumerate() {
                    if i + 1 < branches.len() {
                        let split = self.push(Inst::Split(0, 0), limit)?;
                        self.patch(split, split + 1, false);
                        self.emit(b, limit)?;
                        jumps.push(self.push(Inst::Jmp(0), limit)?);
                        let next = self.insts.len();
                        self.patch(split, next, true);
                    } else {
                        self.emit(b, limit)?;
                    }
                }
                let end = self.insts.len();
                for j in jumps {
                    self.patch(j, end, false);
                }
            }
            Node::Repeat { node, min, max } => {
                for _ in 0..*min {
                    self.emit(node, limit)?;
                }
                match max {
                    None => {
                        let split = self.push(Inst::Split(0, 0), limit)?;
                        self.patch(split, split + 1, false);
                        self.emit(node, limit)?;
                        self.push(Inst::Jmp(split), limit)?;
                        let end = self.insts.len();
                        self.patch(split, end, true);
                    }
                    Some(max) => {
                        let mut splits = Vec::new();
                        for _ in *min..*max {
                            let split = self.push(Inst::Split(0, 0), limit)?;
                            self.patch(split, split + 1, false);
                            splits.push(split);
                            self.emit(node, limit)?;
                        }
                        let end = self.insts.len();
                        for s in splits {
                            self.patch(s, end, true);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// States the VM holds at one position: a sparse set, so adding, testing and
/// clearing are all O(1).
struct Threads {
    dense: Vec<usize>,
    sparse: Vec<usize>,
    len: usize,
}

impl Threads {
    fn new(n: usize) -> Self {
        Threads {
            dense: vec![0; n],
            sparse: vec![0; n],
            len: 0,
        }
    }

    fn contains(&self, pc: usize) -> bool {
        let i = self.sparse[pc];
        i < self.len && self.dense[i] == pc
    }

    fn insert(&mut self, pc: usize) {
        self.dense[self.len] = pc;
        self.sparse[pc] = self.len;
        self.len += 1;
    }

    fn clear(&mut self) {
        self.len = 0;
    }
}

/// One or more patterns compiled into one program. [`find`](Self::find) says
/// which of them, if any, matches somewhere in a text.
#[derive(Clone, Default)]
pub struct RegexSet {
    program: Program,
    sources: Vec<String>,
}

impl fmt::Debug for RegexSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegexSet")
            .field("patterns", &self.sources)
            .finish()
    }
}

/// Check that `pattern` compiles, without keeping it.
///
/// # Errors
/// Why it does not.
pub fn check(pattern: &str) -> Result<(), PatternError> {
    RegexSet::new([pattern]).map(|_| ())
}

impl RegexSet {
    /// Compile `patterns` together.
    ///
    /// # Errors
    /// The first pattern that does not compile, and why.
    pub fn new<I, S>(patterns: I) -> Result<Self, PatternError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut asts = Vec::new();
        let mut sources = Vec::new();
        for p in patterns {
            let p = p.as_ref();
            let ast = parse(p).map_err(|e| PatternError(format!("{p}: {e}")))?;
            // Each pattern on its own must fit, whatever the others.
            let mut alone = Program::default();
            alone
                .emit(&ast, MAX_INSTS)
                .map_err(|e| PatternError(format!("{p}: {e}")))?;
            asts.push(ast);
            sources.push(p.to_string());
        }
        let mut program = Program::default();
        let limit = usize::MAX;
        for (id, ast) in asts.iter().enumerate() {
            if id + 1 < asts.len() {
                let split = program.push(Inst::Split(0, 0), limit)?;
                program.patch(split, split + 1, false);
                program.emit(ast, limit)?;
                program.push(Inst::Match(id), limit)?;
                let next = program.insts.len();
                program.patch(split, next, true);
            } else {
                program.emit(ast, limit)?;
                program.push(Inst::Match(id), limit)?;
            }
        }
        Ok(RegexSet { program, sources })
    }

    /// Compile what compiles of `patterns`, and say why the rest does not.
    #[must_use]
    pub fn lenient<S: AsRef<str>>(patterns: &[S]) -> (Self, Vec<PatternError>) {
        let mut good = Vec::new();
        let mut bad = Vec::new();
        for p in patterns {
            match check(p.as_ref()) {
                Ok(()) => good.push(p.as_ref().to_string()),
                Err(e) => bad.push(e),
            }
        }
        (Self::new(&good).unwrap_or_default(), bad)
    }

    /// Whether the set holds no pattern.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// The patterns, as written.
    #[must_use]
    pub fn sources(&self) -> &[String] {
        &self.sources
    }

    /// The first pattern found to match somewhere in `text` (compared
    /// lowercased), or `None`.
    #[must_use]
    pub fn find(&self, text: &str) -> Option<&str> {
        if self.sources.is_empty() {
            return None;
        }
        let lower = text.to_lowercase();
        self.run(&lower).map(|id| self.sources[id].as_str())
    }

    /// The Pike VM: every live state steps over each character together.
    fn run(&self, hay: &str) -> Option<usize> {
        let n = self.program.insts.len();
        let mut clist = Threads::new(n);
        let mut nlist = Threads::new(n);
        let mut stack = Vec::new();
        let mut it = hay.chars().peekable();
        let mut prev: Option<char> = None;
        let mut cur = it.next();
        loop {
            // A match may start anywhere: a new thread at every position.
            self.add(&mut clist, 0, prev, cur, &mut stack);
            let next = it.peek().copied();
            for i in 0..clist.len {
                let pc = clist.dense[i];
                let step = match (&self.program.insts[pc], cur) {
                    (Inst::Match(id), _) => return Some(*id),
                    (Inst::Char(c), Some(x)) => *c == x,
                    (Inst::Any, Some(x)) => x != '\n',
                    (Inst::Class(k), Some(x)) => self.program.classes[*k].matches(x),
                    _ => false,
                };
                if step {
                    self.add(&mut nlist, pc + 1, cur, next, &mut stack);
                }
            }
            // The end of the text: nothing left to step over.
            cur?;
            std::mem::swap(&mut clist, &mut nlist);
            nlist.clear();
            prev = cur;
            cur = it.next();
        }
    }

    /// Add `pc` and every state reachable from it without reading a
    /// character, between `prev` and `next`.
    fn add(
        &self,
        set: &mut Threads,
        pc: usize,
        prev: Option<char>,
        next: Option<char>,
        stack: &mut Vec<usize>,
    ) {
        stack.push(pc);
        while let Some(pc) = stack.pop() {
            if pc >= self.program.insts.len() || set.contains(pc) {
                continue;
            }
            set.insert(pc);
            match self.program.insts[pc] {
                Inst::Jmp(t) => stack.push(t),
                Inst::Split(a, b) => {
                    stack.push(b);
                    stack.push(a);
                }
                Inst::Look(l) => {
                    let ok = match l {
                        Look::Start => prev.is_none(),
                        Look::End => next.is_none(),
                        Look::Word => prev.is_some_and(is_word) != next.is_some_and(is_word),
                        Look::NotWord => prev.is_some_and(is_word) == next.is_some_and(is_word),
                    };
                    if ok {
                        stack.push(pc + 1);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, t: &str) -> bool {
        RegexSet::new([p]).expect(p).find(t).is_some()
    }

    #[test]
    fn literals_ignore_case() {
        assert!(m("hello", "Say HeLLo there"));
        assert!(!m("hello", "help"));
        assert!(m("HELLO", "hello"));
        assert!(m("", "anything"));
    }

    #[test]
    fn classes_and_escapes() {
        assert!(m("[a-c]x", "zzBx"));
        assert!(m("[A-C]x", "bx"));
        assert!(!m("[^a-z]", "abc"));
        assert!(m("[^a-z]", "ab1"));
        assert!(m(r"\d{3}-\d{4}", "call 555-1234 now"));
        assert!(!m(r"\d{3}-\d{4}", "call 55-1234 now"));
        assert!(m(r"[\d.]+", "1.5"));
        assert!(m(r"a\.b", "a.b"));
        assert!(!m(r"a\.b", "axb"));
        assert!(m(r"\s\S", " x"));
        assert!(m("[]a]", "]"));
        assert!(m("[a-]", "-"));
        assert!(m(r"\#tag", "#tag"));
        assert!(m("Ä", "ä"));
        assert!(m("[À-Ö]", "é")); // É is in the range
        assert!(!m("[À-Ö]", "ø")); // Ø is not
        assert!(m("[À-Ö]", "ö"));
    }

    #[test]
    fn anchors_and_boundaries() {
        assert!(m("^abc$", "abc"));
        assert!(!m("^abc$", "xabc"));
        assert!(!m("^abc$", "abcx"));
        assert!(m(r"\bcat\b", "a cat."));
        assert!(!m(r"\bcat\b", "concatenate"));
        assert!(m(r"\Bcat\B", "concatenate"));
        assert!(m("^$", ""));
        assert!(!m("^$", "x"));
    }

    #[test]
    fn repetition_and_alternation() {
        assert!(m("ab*c", "ac"));
        assert!(m("ab*c", "abbbc"));
        assert!(m("ab+c", "abc"));
        assert!(!m("ab+c", "ac"));
        assert!(m("colou?r", "color"));
        assert!(m("^(?:ab){2,3}$", "ababab"));
        assert!(!m("^(?:ab){2,3}$", "abababab"));
        assert!(!m("^(?:ab){2,3}$", "ab"));
        assert!(m("^a{2,}$", "aaaaa"));
        assert!(m("^(cat|dog)s?$", "Dogs"));
        assert!(!m("^(cat|dog)s?$", "cow"));
        assert!(m("a.c", "abc"));
        assert!(!m("a.c", "a\nc"));
        assert!(m("x{", "x{"));
        assert!(m("a+?b", "aab"));
        assert!(m("(a*)*b", "aaab"));
    }

    #[test]
    fn errors_are_reported() {
        for bad in [
            "(", ")", "[a", "*a", "a{5,2}", r"\1", "(?=a)", "(?i)a", "a\\", "^*", "a{101}",
        ] {
            assert!(check(bad).is_err(), "{bad} should not compile");
        }
        assert!(check(&"a".repeat(MAX_PATTERN_CHARS + 1)).is_err());
        assert!(check("(((((a{100}){100}){100})))").is_err());
    }

    #[test]
    fn a_set_reports_which_pattern_matched() {
        let s = RegexSet::new(["foo\\d", "bar$", "^baz"]).unwrap();
        assert_eq!(s.find("xx bar"), Some("bar$"));
        assert_eq!(s.find("foo7"), Some("foo\\d"));
        assert_eq!(s.find("baz"), Some("^baz"));
        assert_eq!(s.find("bar baz foo"), None);
        let (s, bad) = RegexSet::lenient(&["ok", "(", "fine"]);
        assert_eq!(s.sources(), ["ok", "fine"]);
        assert_eq!(bad.len(), 1);
        assert!(RegexSet::default().find("x").is_none());
    }

    #[test]
    fn pathological_patterns_stay_linear() {
        let text = "a".repeat(200_000);
        let start = std::time::Instant::now();
        assert!(!m("(a+)+$x", &text));
        assert!(!m("(a|aa)*b", &text));
        assert!(!m("(.*a){20}b", &text));
        assert!(start.elapsed().as_secs() < 20, "took {:?}", start.elapsed());
    }
}
