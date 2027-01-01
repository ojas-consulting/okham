//! Looks for a pattern in a text (ST-AUD.2).
//!
//! What is searched comes from outside, so the time must not depend on how nasty it is. This
//! goes through the text once and follows all ways through the pattern at the same time. It
//! takes the first place that fits, and there the longest text.
//!
//! It knows: letters, `.`, `[a-z]`, `[^a-z]`, `\d \w \s \b`, `( | )`, `* + ? {2} {2,} {2,5}`,
//! `^`, `$`, `\` in front of a sign, and `(?i)` at the beginning.

use std::ops::Range;

/// A pattern may need this many steps. The time for each character grows with it.
const MAX_STEPS: usize = 2_000;

/// One character, or a condition between two of them.
#[derive(Debug, Clone)]
enum Step {
    /// One of these ranges, or none of them.
    One(Vec<(char, char)>, bool),
    /// Go on at both places.
    Either(usize, usize),
    Start,
    End,
    WordEdge,
    Found,
}

/// A pattern that can be looked for.
#[derive(Debug, Clone)]
pub struct Pattern {
    steps: Vec<Step>,
    any_case: bool,
}

/// What a pattern says.
#[derive(Debug, Clone)]
enum Tree {
    One(Vec<(char, char)>, bool),
    Edge(Step),
    Row(Vec<Tree>),
    Any(Vec<Tree>),
    Times(Box<Tree>, usize, Option<usize>),
}

impl Pattern {
    /// Read a pattern.
    ///
    /// # Errors
    ///
    /// Fails for what is no pattern, what this does not know, and what is too long.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (any_case, text) = match text.strip_prefix("(?i)") {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        if text.is_empty() {
            return Err("is empty".to_string());
        }
        let mut reader = Reader {
            rest: text.chars().collect(),
            depth: 0,
        };
        reader.rest.reverse();
        let tree = reader.any()?;
        if !reader.rest.is_empty() {
            return Err("has a `)` too many".to_string());
        }
        let mut steps = Vec::new();
        build(&tree, &mut steps)?;
        steps.push(Step::Found);
        Ok(Self { steps, any_case })
    }

    /// The first place that fits, as bytes, and there the longest.
    pub fn find(&self, text: &str) -> Option<Range<usize>> {
        // Each way is a step and where it began. Those that began first come first.
        let mut ways: Vec<(usize, usize)> = Vec::new();
        let mut open = Vec::new();
        let mut waiting = Vec::new();
        let mut seen = vec![usize::MAX; self.steps.len()];
        let mut best: Option<Range<usize>> = None;
        let mut before = None;
        let ends = [(text.len(), None)];
        let characters = text.char_indices().map(|(at, now)| (at, Some(now)));
        for (at, now) in characters.chain(ends) {
            if best.is_none() {
                ways.push((0, at));
            }
            // Go on until every way waits for a character.
            for way in ways.drain(..) {
                open.push(way);
                while let Some((step, began)) = open.pop() {
                    // Who came here first began first.
                    if std::mem::replace(&mut seen[step], at) == at {
                        continue;
                    }
                    let edge = is_word(before) != is_word(now);
                    match &self.steps[step] {
                        Step::One(..) => waiting.push((step, began)),
                        Step::Either(one, other) => open.extend([(*other, began), (*one, began)]),
                        Step::Start if at == 0 => open.push((step + 1, began)),
                        Step::End if now.is_none() => open.push((step + 1, began)),
                        Step::WordEdge if edge => open.push((step + 1, began)),
                        Step::Start | Step::End | Step::WordEdge => {}
                        Step::Found if best.as_ref().is_some_and(|best| best.start < began) => {}
                        Step::Found => best = Some(began..at),
                    }
                }
            }
            let Some(now) = now else { break };
            let first = best.as_ref().map_or(usize::MAX, |best| best.start);
            let on = waiting
                .drain(..)
                .filter(|(step, began)| *began <= first && self.fits(&self.steps[*step], now));
            ways.extend(on.map(|(step, began)| (step + 1, began)));
            if ways.is_empty() && best.is_some() {
                break;
            }
            before = Some(now);
        }
        best
    }

    fn fits(&self, step: &Step, character: char) -> bool {
        let Step::One(ranges, wanted) = step else {
            return false;
        };
        let has = |character: char| {
            let within = |(from, to): &(char, char)| (*from..=*to).contains(&character);
            ranges.iter().any(within)
        };
        let any_case = self.any_case
            && (has(character.to_ascii_lowercase()) || has(character.to_ascii_uppercase()));
        (any_case || has(character)) == *wanted
    }
}

fn is_word(character: Option<char>) -> bool {
    character.is_some_and(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn build(tree: &Tree, steps: &mut Vec<Step>) -> Result<(), String> {
    if steps.len() > MAX_STEPS {
        return Err("is too long".to_string());
    }
    match tree {
        Tree::One(ranges, wanted) => steps.push(Step::One(ranges.clone(), *wanted)),
        Tree::Edge(step) => steps.push(step.clone()),
        Tree::Row(parts) => parts.iter().try_for_each(|part| build(part, steps))?,
        Tree::Any(ways) => {
            let mut ends = Vec::new();
            for (index, way) in ways.iter().enumerate() {
                if index + 1 == ways.len() {
                    build(way, steps)?;
                    break;
                }
                let fork = steps.len();
                steps.push(Step::Start);
                build(way, steps)?;
                ends.push(steps.len());
                steps.push(Step::Start);
                steps[fork] = Step::Either(fork + 1, steps.len());
            }
            let end = steps.len();
            for at in ends {
                steps[at] = Step::Either(end, end);
            }
        }
        Tree::Times(part, least, most) => {
            for _ in 0..*least {
                build(part, steps)?;
            }
            let forks = most.map_or(1, |most| most - least);
            let mut open = Vec::new();
            for _ in 0..forks {
                open.push(steps.len());
                steps.push(Step::Start);
                build(part, steps)?;
            }
            if most.is_none() {
                steps.push(Step::Either(open[0], open[0]));
            }
            let end = steps.len();
            for at in open {
                steps[at] = Step::Either(at + 1, end);
            }
        }
    }
    Ok(())
}

/// The rest of a pattern, the last character first.
struct Reader {
    rest: Vec<char>,
    depth: usize,
}

impl Reader {
    fn next_is(&mut self, character: char) -> bool {
        let is = self.rest.last() == Some(&character);
        if is {
            self.rest.pop();
        }
        is
    }

    /// Ways with `|` between them.
    fn any(&mut self) -> Result<Tree, String> {
        let mut ways = vec![self.row()?];
        while self.next_is('|') {
            ways.push(self.row()?);
        }
        Ok(Tree::Any(ways))
    }

    fn row(&mut self) -> Result<Tree, String> {
        let mut parts = Vec::new();
        while !matches!(self.rest.last(), None | Some('|' | ')')) {
            let part = self.one()?;
            parts.push(self.times(part)?);
        }
        Ok(Tree::Row(parts))
    }

    fn one(&mut self) -> Result<Tree, String> {
        let not_line_end = || Tree::One(vec![('\n', '\n')], false);
        match self.rest.pop() {
            Some('(') => {
                self.depth += 1;
                if self.depth > 50 {
                    return Err("is too deep".to_string());
                }
                let inside = self.any()?;
                self.depth -= 1;
                if self.next_is(')') {
                    Ok(inside)
                } else {
                    Err("has no `)` for a `(`".to_string())
                }
            }
            Some('[') => self.class(),
            Some('.') => Ok(not_line_end()),
            Some('^') => Ok(Tree::Edge(Step::Start)),
            Some('$') => Ok(Tree::Edge(Step::End)),
            Some('\\') if self.next_is('b') => Ok(Tree::Edge(Step::WordEdge)),
            Some('\\') => Ok(Tree::One(self.escaped()?, true)),
            Some(sign @ ('*' | '+' | '?' | '{')) => Err(format!("has nothing before `{sign}`")),
            Some(plain) => Ok(Tree::One(vec![(plain, plain)], true)),
            None => Err("ends too early".to_string()),
        }
    }

    /// What comes after a `\`.
    fn escaped(&mut self) -> Result<Vec<(char, char)>, String> {
        match self.rest.pop() {
            Some('d') => Ok(vec![('0', '9')]),
            Some('w') => Ok(vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')]),
            Some('s') => Ok(vec![(' ', ' '), ('\t', '\r')]),
            Some('n') => Ok(vec![('\n', '\n')]),
            Some('t') => Ok(vec![('\t', '\t')]),
            Some(sign) if sign.is_ascii_punctuation() => Ok(vec![(sign, sign)]),
            Some(other) => Err(format!("has `\\{other}`, which is not known here")),
            None => Err("ends with a `\\`".to_string()),
        }
    }

    /// What comes after a `[`.
    fn class(&mut self) -> Result<Tree, String> {
        let wanted = !self.next_is('^');
        let mut ranges = Vec::new();
        loop {
            let from = match self.rest.pop() {
                None => return Err("has no `]` for a `[`".to_string()),
                Some(']') if !ranges.is_empty() => return Ok(Tree::One(ranges, wanted)),
                Some('\\') => match self.escaped()?[..] {
                    [(one, other)] if one == other => one,
                    ref several => {
                        ranges.extend(several);
                        continue;
                    }
                },
                Some(plain) => plain,
            };
            // A `-` at the end stands for itself.
            let range = matches!(self.rest[..], [.., to, '-'] if to != ']');
            if !range {
                ranges.push((from, from));
                continue;
            }
            self.rest.pop();
            let to = match self.rest.pop() {
                Some('\\') => self.escaped()?[0].0,
                to => to.unwrap_or(from),
            };
            if to < from {
                return Err(format!("has `{from}-{to}`, which is the wrong way round"));
            }
            ranges.push((from, to));
        }
    }

    /// How often `part` has to be there.
    fn times(&mut self, part: Tree) -> Result<Tree, String> {
        let (least, most) = match self.rest.last() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => self.counts()?,
            _ => return Ok(part),
        };
        self.rest.pop();
        if let Some(sign @ ('*' | '+' | '?' | '{')) = self.rest.last() {
            return Err(format!("has `{sign}` where a letter should be"));
        }
        Ok(Tree::Times(Box::new(part), least, most))
    }

    /// `{2}`, `{2,}` or `{2,5}`, up to the `}`.
    fn counts(&mut self) -> Result<(usize, Option<usize>), String> {
        let wrong = || "has no such count as {2}, {2,} or {2,5}".to_string();
        let end = self.rest.iter().rposition(|sign| *sign == '}');
        let end = end.ok_or_else(wrong)?;
        let inside: String = self.rest.drain(end + 1..).rev().skip(1).collect();
        let number = |text: &str| {
            let number = text.parse().ok().filter(|number| *number <= 1_000);
            number.ok_or_else(wrong)
        };
        let (least, most) = match inside.split_once(',') {
            None => (number(&inside)?, Some(number(&inside)?)),
            Some((least, "")) => (number(least)?, None),
            Some((least, most)) => (number(least)?, Some(number(most)?)),
        };
        if most.is_some_and(|most| most < least) {
            return Err(wrong());
        }
        Ok((least, most))
    }
}
