//! Unit Exec value parsing.

pub(crate) struct ExecValue<'a> {
    pub(crate) prefix: &'a str,
    pub(crate) quote: Option<char>,
    pub(crate) executable: &'a str,
    pub(crate) after: Option<&'a str>,
}

pub(crate) fn parse_exec_value(value: &str) -> ExecValue<'_> {
    let trimmed = value.trim_start();
    let prefix_len = trimmed
        .chars()
        .take_while(|ch| matches!(ch, '-' | '@' | ':' | '+' | '!'))
        .map(char::len_utf8)
        .sum::<usize>();
    let (prefix, rest) = trimmed.split_at(prefix_len);
    let rest = rest.trim_start();
    let (quote, started) = match rest.chars().next() {
        Some(quote @ ('\'' | '"')) => (Some(quote), &rest[quote.len_utf8()..]),
        _ => (None, rest),
    };
    let (executable, after) = match quote {
        Some(quote) => match started.find(quote) {
            Some(end) => (&started[..end], Some(&started[end + quote.len_utf8()..])),
            None => (started, None),
        },
        None => match started.split_once(char::is_whitespace) {
            Some((executable, after)) => (executable, Some(after)),
            None => (started, Some("")),
        },
    };
    ExecValue {
        prefix,
        quote,
        executable,
        after,
    }
}
