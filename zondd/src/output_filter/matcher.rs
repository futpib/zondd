use anyhow::{Result, ensure};
use regex_automata::{
    nfa::thompson::{NFA, State, WhichCaptures},
    util::primitives::StateID,
};
use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir, HirKind, Repetition};
use std::collections::VecDeque;

const ABSENT: usize = usize::MAX;
const REPLACEMENT: &[u8] = b"[REDACTED_SECRET]";

pub(super) struct Rules {
    nfa: NFA,
    starts: [Vec<StateID>; 256],
}

impl Rules {
    pub fn compile(patterns: &[String]) -> Result<Self> {
        let patterns = patterns
            .iter()
            .map(|pattern| {
                regex_syntax::ParserBuilder::new()
                    .utf8(false)
                    .build()
                    .parse(pattern)
                    .map(widen_large_classes)
                    .map_err(anyhow::Error::from)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let nfa = NFA::compiler()
            .configure(
                NFA::config()
                    .utf8(false)
                    .shrink(true)
                    .which_captures(WhichCaptures::None)
                    .nfa_size_limit(Some(64 * 1024 * 1024)),
            )
            .build_many_from_hir(&patterns)?;
        let mut initial = States::new(&nfa);
        initial.add(&nfa, nfa.start_anchored(), 0);
        ensure!(initial.matched == ABSENT, "empty secret pattern");
        // Seed only patterns that can consume this byte. Walking the complete
        // ruleset's initial epsilon closure for every byte is unnecessarily costly.
        let starts = std::array::from_fn(|byte| {
            initial
                .consuming
                .iter()
                .filter_map(|&id| transition(nfa.state(id), byte as u8))
                .collect()
        });
        Ok(Self { nfa, starts })
    }
}

fn widen_large_classes(hir: Hir) -> Hir {
    match hir.kind() {
        // Repeated Unicode \w classes otherwise create millions of states.
        // Keep their exact ASCII ranges and accept every non-ASCII UTF-8
        // character (2..4 high bytes). This is a superset, never a narrowing.
        HirKind::Class(Class::Unicode(class)) if class.ranges().len() > 32 => {
            let ascii = ClassBytes::new(
                class
                    .ranges()
                    .iter()
                    .filter(|range| range.start() <= '\x7f')
                    .map(|range| {
                        ClassBytesRange::new(range.start() as u8, range.end().min('\x7f') as u8)
                    }),
            );
            Hir::alternation(vec![
                Hir::class(Class::Bytes(ascii)),
                Hir::repetition(Repetition {
                    min: 2,
                    max: Some(4),
                    greedy: true,
                    sub: Box::new(Hir::class(Class::Bytes(ClassBytes::new([
                        ClassBytesRange::new(0x80, 0xff),
                    ])))),
                }),
            ])
        }
        HirKind::Repetition(rep) => {
            let mut repetition = rep.clone();
            // Large bounded token lengths cause many simultaneous NFA paths.
            // Broaden those lengths instead of spending unbounded work on an
            // opaque token. Whitespace-bearing context gaps keep their bounds.
            if (rep.min > 64 || rep.max.is_some_and(|max| max > 64)) && token_class(&rep.sub) {
                repetition.min = rep.min.min(16);
                repetition.max = None;
            }
            repetition.sub = Box::new(widen_large_classes(*rep.sub.clone()));
            Hir::repetition(repetition)
        }
        HirKind::Capture(capture) => widen_large_classes(*capture.sub.clone()),
        HirKind::Concat(parts) => {
            Hir::concat(parts.iter().cloned().map(widen_large_classes).collect())
        }
        HirKind::Alternation(parts) => {
            Hir::alternation(parts.iter().cloned().map(widen_large_classes).collect())
        }
        _ => hir,
    }
}

fn token_class(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Class(Class::Unicode(class)) => !class.ranges().iter().any(|range| {
            [' ', '\t', '\r', '\n']
                .iter()
                .any(|&c| range.start() <= c && c <= range.end())
        }),
        HirKind::Class(Class::Bytes(class)) => !class.ranges().iter().any(|range| {
            b" \t\r\n"
                .iter()
                .any(|&c| range.start() <= c && c <= range.end())
        }),
        _ => false,
    }
}

fn transition(state: &State, byte: u8) -> Option<StateID> {
    match state {
        State::ByteRange { trans } => trans.matches_byte(byte).then_some(trans.next),
        State::Sparse(trans) => trans.matches_byte(byte),
        State::Dense(trans) => trans.matches_byte(byte),
        _ => None,
    }
}

// At each state, the earliest start covers every later path to that state:
// future transitions cannot distinguish them once assertions are widened.
struct States {
    starts: Vec<usize>,
    touched: Vec<StateID>,
    consuming: Vec<StateID>,
    stack: Vec<StateID>,
    earliest: usize,
    matched: usize,
}

impl States {
    fn new(nfa: &NFA) -> Self {
        Self {
            starts: vec![ABSENT; nfa.states().len()],
            touched: Vec::new(),
            consuming: Vec::new(),
            stack: Vec::new(),
            earliest: ABSENT,
            matched: ABSENT,
        }
    }

    fn clear(&mut self) {
        for id in self.touched.drain(..) {
            self.starts[id.as_usize()] = ABSENT;
        }
        self.consuming.clear();
        self.earliest = ABSENT;
        self.matched = ABSENT;
    }

    fn add(&mut self, nfa: &NFA, id: StateID, start: usize) {
        self.stack.push(id);
        while let Some(id) = self.stack.pop() {
            let previous = self.starts[id.as_usize()];
            if previous <= start {
                continue;
            }
            self.starts[id.as_usize()] = start;
            if previous == ABSENT {
                self.touched.push(id);
            }
            match nfa.state(id) {
                // Treat assertions as unconditional: a future byte can change a
                // word/end boundary. Ignoring them only adds possible matches.
                State::Look { next, .. } | State::Capture { next, .. } => {
                    self.stack.push(*next);
                }
                State::Union { alternates } => self.stack.extend(alternates),
                State::BinaryUnion { alt1, alt2 } => self.stack.extend([alt1, alt2]),
                State::Match { .. } => self.matched = self.matched.min(start),
                State::Fail => (),
                _ => {
                    if previous == ABSENT {
                        self.consuming.push(id);
                    }
                    self.earliest = self.earliest.min(start);
                }
            }
        }
    }
}

// Raw bytes may leave only before every live candidate start. Recognized
// spans can leave as a marker earlier, but their automaton states survive:
// extending that match must also redact bytes received in later chunks.
pub(super) struct Matcher {
    current: States,
    next: States,
    pending: Vec<u8>,
    masks: VecDeque<(usize, usize)>,
    base: usize,
    position: usize,
    redacting: bool,
}

impl Matcher {
    pub fn new(rules: &Rules) -> Self {
        Self {
            current: States::new(&rules.nfa),
            next: States::new(&rules.nfa),
            pending: Vec::new(),
            masks: VecDeque::new(),
            base: 0,
            position: 0,
            redacting: false,
        }
    }

    pub fn push(&mut self, rules: &Rules, text: &str) -> Vec<u8> {
        self.pending.extend_from_slice(text.as_bytes());
        for c in text.chars() {
            let mut matched = ABSENT;
            let mut utf8 = [0; 4];
            for &byte in c.encode_utf8(&mut utf8).as_bytes() {
                self.next.clear();
                for &id in &self.current.consuming {
                    if let Some(next) = transition(rules.nfa.state(id), byte) {
                        self.next
                            .add(&rules.nfa, next, self.current.starts[id.as_usize()]);
                    }
                }
                for &id in &rules.starts[usize::from(byte)] {
                    self.next.add(&rules.nfa, id, self.position);
                }
                self.position += 1;
                matched = matched.min(self.next.matched);
                std::mem::swap(&mut self.current, &mut self.next);
            }
            if matched != ABSENT {
                // Cover whole UTF-8 characters, including byte-oriented matches.
                let mut start = self.char_boundary(matched.max(self.base));
                while let Some(&(previous, end)) = self.masks.back() {
                    if end < start {
                        break;
                    }
                    start = start.min(previous);
                    self.masks.pop_back();
                }
                self.masks.push_back((start, self.position));
            }
        }
        self.release(self.current.earliest.min(self.position).max(self.base))
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.release(self.position)
    }

    fn char_boundary(&self, mut position: usize) -> usize {
        while position > self.base
            && position < self.base + self.pending.len()
            && self.pending[position - self.base] & 0xc0 == 0x80
        {
            position -= 1;
        }
        position
    }

    fn release(&mut self, safe: usize) -> Vec<u8> {
        let safe = self.char_boundary(safe);
        let mut cursor = self.base;
        let mut output = Vec::new();
        loop {
            if let Some(&(start, end)) = self.masks.front()
                && start == cursor
            {
                if !self.redacting {
                    output.extend_from_slice(REPLACEMENT);
                }
                self.redacting = true;
                cursor = end;
                self.masks.pop_front();
            } else if cursor < safe {
                let end = self
                    .masks
                    .front()
                    .map_or(safe, |&(start, _)| safe.min(start));
                output.extend_from_slice(&self.pending[cursor - self.base..end - self.base]);
                self.redacting = false;
                cursor = end;
            } else {
                break;
            }
        }
        self.pending.drain(..cursor - self.base);
        self.base = cursor;
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtered(rules: &Rules, chunks: &[&str]) -> Vec<u8> {
        let mut matcher = Matcher::new(rules);
        let mut output = Vec::new();
        for chunk in chunks {
            output.extend(matcher.push(rules, chunk));
        }
        output.extend(matcher.finish());
        output
    }

    #[test]
    fn exhaustive_short_inputs_match_independent_complete_match_coverage() {
        // The reference enumerates all substrings with the library's regular
        // expression engine. It does not use our state traversal or release logic.
        for pattern in [
            "a+",
            "ab|aba",
            "a?b",
            "a(?:a|b)*b",
            "a.*?b",
            "(?s)a.*b",
            "(?:ab){2,4}",
            "a.*|b",
        ] {
            let rules = Rules::compile(&[pattern.to_owned()]).unwrap();
            let scanner = secrets_scanner::Scanner::from_toml(&format!(
                "[[rules]]\nid='reference'\nregex='''\\A(?:{pattern})\\z'''"
            ))
            .unwrap();
            let compiled = scanner.engine().rules();
            let regex = compiled[0].regex.as_ref().unwrap();
            for length in 0..=5 {
                for mut value in 0..4usize.pow(length) {
                    let input: String = (0..length)
                        .map(|_| {
                            let c = ['a', 'b', '!', '\n'][value % 4];
                            value /= 4;
                            c
                        })
                        .collect();
                    let mut covered = vec![false; input.len()];
                    for start in 0..input.len() {
                        for end in start + 1..=input.len() {
                            if regex.is_match(&input.as_bytes()[start..end]) {
                                covered[start..end].fill(true);
                            }
                        }
                    }
                    let mut expected = Vec::new();
                    for (i, &byte) in input.as_bytes().iter().enumerate() {
                        if !covered[i] {
                            expected.push(byte);
                        } else if i == 0 || !covered[i - 1] {
                            expected.extend_from_slice(REPLACEMENT);
                        }
                    }
                    for split in 0..=input.len() {
                        assert_eq!(
                            filtered(&rules, &[&input[..split], &input[split..]]),
                            expected,
                            "pattern={pattern:?}, input={input:?}, split={split}"
                        );
                    }
                    let chunks: Vec<_> = (0..input.len()).map(|i| &input[i..i + 1]).collect();
                    assert_eq!(
                        filtered(&rules, &chunks),
                        expected,
                        "{pattern:?}: {input:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn unbounded_multiline_candidate_never_releases_a_prefix() {
        let rules = Rules::compile(&["START(?s:.*)END".into()]).unwrap();
        let mut matcher = Matcher::new(&rules);
        assert_eq!(matcher.push(&rules, "ready!STA"), b"ready!");
        assert!(matcher.push(&rules, "RTtiny\n").is_empty());
        for _ in 0..100 {
            assert!(matcher.push(&rules, &"x".repeat(100)).is_empty());
        }
        assert!(matcher.push(&rules, "EN").is_empty());
        assert_eq!(matcher.push(&rules, "D"), REPLACEMENT);
        assert!(matcher.finish().is_empty());
    }

    #[test]
    fn assertions_and_partial_utf8_matches_only_increase_redaction() {
        let rules = Rules::compile(&[r"\bsecret$".into(), r"(?-u:\xBB)".into()]).unwrap();
        assert_eq!(
            filtered(&rules, &["asec", "retXλ!"]),
            b"a[REDACTED_SECRET]X[REDACTED_SECRET]!"
        );
    }

    #[test]
    fn widened_unicode_classes_include_original_non_ascii_characters() {
        let rules = Rules::compile(&[r"X\w{2}Y".into()]).unwrap();
        for pair in ["λé", "中日", "𐀀𐀁", "aλ", "λa", "a中", "𐀀a"] {
            assert_eq!(filtered(&rules, &["X", pair, "Y"]), REPLACEMENT);
        }
        assert_eq!(filtered(&rules, &["X!!Y"]), b"X!!Y");
    }

    #[test]
    fn widened_token_lengths_keep_every_original_match() {
        let rules = Rules::compile(&[r"X[A-Za-z0-9]{100,1000}Y".into()]).unwrap();
        for length in [100, 500, 1000] {
            let text = "a".repeat(length);
            assert_eq!(filtered(&rules, &["X", &text, "Y"]), REPLACEMENT);
        }
    }
}
