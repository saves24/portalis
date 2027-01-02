//! Workspace path rewriting helpers.

use crate::util::sandbox::BUILD_ROOT;

fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~' | b'+')
}

fn at_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let previous = bytes[start - 1];
    if previous == b'/' || !is_path_byte(previous) {
        return true;
    }
    // A short option can be glued to an absolute path: -I/tmp/workspace.
    start >= 2 && bytes[start - 2] == b'-'
}

fn at_right_boundary(bytes: &[u8], end: usize) -> bool {
    match bytes.get(end) {
        None => true,
        Some(byte) => *byte == b'/' || !is_path_byte(*byte),
    }
}

pub(super) fn rewrite_workspace(text: &str, workspace: &str) -> String {
    let workspace = workspace.trim_end_matches('/');
    if workspace.is_empty() || workspace == "/" {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut rewritten = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find(workspace) {
        let start = cursor + offset;
        let end = start + workspace.len();
        rewritten.push_str(&text[cursor..end]);
        if at_left_boundary(bytes, start) && at_right_boundary(bytes, end) {
            rewritten.truncate(rewritten.len() - workspace.len());
            rewritten.push_str(BUILD_ROOT);
        }
        cursor = end;
    }
    rewritten.push_str(&text[cursor..]);
    rewritten
}
