//! Secret argument redaction helpers.

/// Keeps credentials out of the build log. Names are matched after removing
/// leading dashes; values are never logged for a sensitive name. A sensitive
/// flag whose value is a separate argument hides that argument too.
pub(super) fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push("<redacted>".to_string());
            redact_next = false;
            continue;
        }
        if is_secret_flag(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        out.push(redact_arg(arg));
    }
    out
}

fn is_secret_flag(arg: &str) -> bool {
    if !arg.starts_with('-') || arg.contains('=') {
        return false;
    }
    secret_name(arg.trim_start_matches('-'))
}

fn redact_arg(arg: &str) -> String {
    let Some((name, _)) = arg.split_once('=') else {
        return redact_url(arg);
    };
    if secret_name(name.trim_start_matches('-')) {
        format!("{name}=<redacted>")
    } else {
        redact_url(arg)
    }
}

fn secret_name(name: &str) -> bool {
    const SECRET_NAMES: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "cookie",
    ];
    let normalized = name.to_ascii_lowercase().replace('-', "_");
    SECRET_NAMES
        .iter()
        .any(|needle| normalized.contains(needle))
}

fn redact_url(arg: &str) -> String {
    let Some((scheme, rest)) = arg.split_once("://") else {
        return arg.to_string();
    };
    let Some((authority, tail)) = rest.split_once('@') else {
        return arg.to_string();
    };
    if !authority.contains(':') {
        return arg.to_string();
    }
    format!("{scheme}://<redacted>@{tail}")
}

