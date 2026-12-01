//! Gauge taps read a number out of each line a command prints: the first number on
//! the line, or the one a [`Pattern`] points at ("lag: {}"). Pure.

/// Text around the number, with `{}` where the number is: `"lag: {}"`, `"{} conns"`,
/// `"p99={}ms"`. The default (no pattern) takes the first number on the line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pattern {
    before: String,
    after: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError(pub String);

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PatternError {}

impl std::str::FromStr for Pattern {
    type Err = PatternError;

    fn from_str(s: &str) -> Result<Pattern, PatternError> {
        match s.split("{}").collect::<Vec<_>>()[..] {
            [before, after] => Ok(Pattern {
                before: before.into(),
                after: after.into(),
            }),
            _ => Err(PatternError(format!(
                "pattern {s:?}: needs exactly one {{}} where the number is (e.g. \"lag: {{}}\")"
            ))),
        }
    }
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{{}}{}", self.before, self.after)
    }
}

impl Pattern {
    /// The value on this line, if it has one.
    pub fn extract(&self, line: &str) -> Option<f64> {
        line.char_indices().find_map(|(i, _)| {
            let rest = line[i..].strip_prefix(self.before.as_str())?;
            let at = line.len() - rest.len();
            // Without text before it, the number must start where a number can start,
            // not partway through one or as the dash in "eth-1".
            if self.before.is_empty() && !number_starts_at(line, at) {
                return None;
            }
            let (value, len) = number(rest)?;
            rest[len..]
                .starts_with(self.after.as_str())
                .then_some(value)
        })
    }
}

fn number_starts_at(line: &str, at: usize) -> bool {
    let prev = line[..at].chars().next_back();
    let rest = &line[at..];
    let mut chars = rest.chars();
    let starts = match chars.next() {
        Some(c) if c.is_ascii_digit() => true,
        Some('-' | '+') => {
            chars.next().is_some_and(|c| c.is_ascii_digit())
                && !prev.is_some_and(|p| p.is_alphanumeric())
        }
        Some('.') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    };
    starts && !prev.is_some_and(|p| p.is_ascii_digit() || p == '.')
}

/// A decimal number at the start of `s` ("-3.5", "1.5e3", ".5"), and its length.
fn number(s: &str) -> Option<(f64, usize)> {
    let b = s.as_bytes();
    let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
    let mut end = usize::from(matches!(b.first(), Some(b'-' | b'+')));
    let int = digits(end);
    end += int;
    let mut frac = 0;
    if b.get(end) == Some(&b'.') {
        frac = digits(end + 1);
        if frac > 0 || int > 0 {
            end += 1 + frac;
        }
    }
    if int + frac == 0 {
        return None;
    }
    if matches!(b.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(end + 1), Some(b'-' | b'+')));
        let exp = digits(end + 1 + sign);
        if exp > 0 {
            end += 1 + sign + exp;
        }
    }
    Some((s[..end].parse().ok()?, end))
}
