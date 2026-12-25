//! Shared raw parsing of PAX extended-header records.

/// A single raw PAX record with a parsed length prefix; `key` and `value` are
/// empty when no `=` separator sits after the key start.
#[derive(Clone, Copy)]
pub(crate) struct RawPaxRecord<'a> {
    pub(crate) key: &'a [u8],
    pub(crate) value: &'a [u8],
    pub(crate) newline_terminated: bool,
    pub(crate) has_separator: bool,
}

/// Parses the next `"<len> <key>=<value>\n"`-style record at `*cursor` and
/// advances it, or returns `None` if the length prefix is malformed, missing,
/// or out of range.
pub(crate) fn next_pax_record<'a>(body: &'a [u8], cursor: &mut usize) -> Option<RawPaxRecord<'a>> {
    if *cursor >= body.len() {
        return None;
    }
    let start = *cursor;
    let space = body[start..].iter().position(|&byte| byte == b' ')?;
    let length: usize = std::str::from_utf8(&body[start..start + space])
        .ok()?
        .parse()
        .ok()?;
    if length == 0 || start.saturating_add(length) > body.len() {
        return None;
    }
    *cursor = start + length;
    let record = &body[start..*cursor];
    let newline_terminated = record.last() == Some(&b'\n');
    let value_end = *cursor - usize::from(newline_terminated);
    let key_start = start + space + 1;
    let mut key = &body[..0];
    let mut value = &body[..0];
    let mut has_separator = false;
    if let Some(equals) = record.iter().position(|&byte| byte == b'=') {
        let key_end = start + equals;
        has_separator = key_end >= key_start;
        if has_separator {
            key = &body[key_start..key_end];
            if value_end > key_end {
                value = &body[key_end + 1..value_end];
            }
        }
    }
    Some(RawPaxRecord {
        key,
        value,
        newline_terminated,
        has_separator,
    })
}
