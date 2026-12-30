//! Secret-redacting TOML serializer helper for safe `<app> --dump-config` output.

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "api_key",
    "private_key",
    "signing_key",
    "master_key",
    "encryption_key",
    "auth_key",
    "cookie",
    "credential",
    "dsn",
];

/// Mask values of sensitive keys in a rendered TOML string while preserving structure,
/// comments, and `*_file` path keys (which point to secret files rather than holding secrets).
pub fn redact_toml_secrets(toml_src: &str) -> String {
    let mut out = String::with_capacity(toml_src.len());
    for line in toml_src.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            out.push_str(body);
            out.push_str(newline);
            continue;
        }
        if let Some(eq_pos) = body.find('=') {
            let lhs = &body[..eq_pos];
            let key_lower = lhs
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            let is_file_ref = key_lower.ends_with("_file") || key_lower.ends_with("_path");
            let is_sensitive = !is_file_ref
                && SENSITIVE_KEY_TOKENS
                    .iter()
                    .any(|tok| key_lower.contains(tok));
            if is_sensitive {
                out.push_str(lhs);
                out.push_str("= \"[REDACTED]\"");
                out.push_str(newline);
                continue;
            }
        }
        out.push_str(body);
        out.push_str(newline);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_inline_secrets_but_keeps_file_paths() {
        let input = "[auth]\napi_token = \"sk-live-12345\"\napi_token_file = \"/run/secrets/tok\"\nport = 8080\n";
        let redacted = redact_toml_secrets(input);
        assert!(redacted.contains("api_token = \"[REDACTED]\""));
        assert!(redacted.contains("api_token_file = \"/run/secrets/tok\""));
        assert!(redacted.contains("port = 8080"));
        assert!(!redacted.contains("sk-live-12345"));
    }
}
