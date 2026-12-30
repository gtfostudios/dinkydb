//! SIMD/SWAR string scanner, RFC 8259 / JSON5 unescaper, and bulk JSON writer.

use std::fmt::Write as FmtWrite;
use std::io::Write as IoWrite;

use crate::error::{ErrorKind, JsonError};
use crate::simd::find_string_special;

/// Fast zero-copy scan of a double-quoted RFC 8259 string starting right after the opening `"`.
/// Returns `(closing_quote_byte_index, had_escapes)`.
#[inline]
pub fn scan_string_strict(
    input: &str,
    start_after_quote: usize,
) -> Result<(usize, bool), JsonError> {
    let bytes = input.as_bytes();
    let mut i = start_after_quote;
    let mut has_escape = false;

    while let Some(pos) = find_string_special(bytes, i) {
        i = pos;
        let b = bytes[i];
        if b == b'"' {
            return Ok((i, has_escape));
        }
        if b == b'\\' {
            has_escape = true;
            let next = bytes.get(i + 1).copied().ok_or_else(|| {
                JsonError::at(
                    ErrorKind::UnexpectedEof,
                    input,
                    i,
                    "unterminated escape sequence",
                )
            })?;
            match next {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' => {
                    let hi = parse_hex4(bytes, i + 2, input, 0)?;
                    i += 6;
                    if (0xD800..=0xDBFF).contains(&hi) {
                        if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                            return Err(JsonError::at(
                                ErrorKind::InvalidUnicode,
                                input,
                                i - 6,
                                "unpaired UTF-16 high surrogate",
                            ));
                        }
                        let lo = parse_hex4(bytes, i + 2, input, 0)?;
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return Err(JsonError::at(
                                ErrorKind::InvalidUnicode,
                                input,
                                i,
                                "invalid UTF-16 low surrogate",
                            ));
                        }
                        i += 6;
                    } else if (0xDC00..=0xDFFF).contains(&hi) {
                        return Err(JsonError::at(
                            ErrorKind::InvalidUnicode,
                            input,
                            i - 6,
                            "unpaired UTF-16 low surrogate",
                        ));
                    }
                }
                _ => {
                    return Err(JsonError::at(
                        ErrorKind::InvalidEscape,
                        input,
                        i,
                        format!("invalid escape sequence '\\{}'", next as char),
                    ));
                }
            }
            continue;
        }
        return Err(JsonError::at(
            ErrorKind::Syntax,
            input,
            i,
            format!("unescaped control character 0x{b:02X} in string"),
        ));
    }

    Err(JsonError::at(
        ErrorKind::UnexpectedEof,
        input,
        start_after_quote.saturating_sub(1),
        "unterminated string literal",
    ))
}

/// Scan a single- or double-quoted JSON5 string starting right after the opening quote.
pub fn scan_string_json5(
    input: &str,
    start_after_quote: usize,
    quote: u8,
) -> Result<(usize, bool), JsonError> {
    let bytes = input.as_bytes();
    let mut i = start_after_quote;
    let mut has_escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote {
            return Ok((i, has_escape));
        }
        if b == b'\\' {
            has_escape = true;
            let next = bytes.get(i + 1).copied().ok_or_else(|| {
                JsonError::at(
                    ErrorKind::UnexpectedEof,
                    input,
                    i,
                    "unterminated escape sequence",
                )
            })?;
            match next {
                b'\n' => i += 2,
                b'\r' => {
                    i += if bytes.get(i + 2) == Some(&b'\n') {
                        3
                    } else {
                        2
                    };
                }
                b'x' => {
                    let _ = parse_hex2(bytes, i + 2, input, 0)?;
                    i += 4;
                }
                b'u' => {
                    let hi = parse_hex4(bytes, i + 2, input, 0)?;
                    i += 6;
                    if (0xD800..=0xDBFF).contains(&hi)
                        && bytes.get(i) == Some(&b'\\')
                        && bytes.get(i + 1) == Some(&b'u')
                    {
                        let lo = parse_hex4(bytes, i + 2, input, 0)?;
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return Err(JsonError::at(
                                ErrorKind::InvalidUnicode,
                                input,
                                i,
                                "invalid UTF-16 low surrogate",
                            ));
                        }
                        i += 6;
                    } else if (0xD800..=0xDFFF).contains(&hi) {
                        return Err(JsonError::at(
                            ErrorKind::InvalidUnicode,
                            input,
                            i - 6,
                            "unpaired UTF-16 surrogate",
                        ));
                    }
                }
                b'1'..=b'9' => {
                    return Err(JsonError::at(
                        ErrorKind::InvalidEscape,
                        input,
                        i,
                        "numeric escapes \\1..\\9 are not allowed in JSON5",
                    ));
                }
                b'0' => {
                    if bytes.get(i + 2).is_some_and(u8::is_ascii_digit) {
                        return Err(JsonError::at(
                            ErrorKind::InvalidEscape,
                            input,
                            i,
                            "octal escapes are not allowed in JSON5",
                        ));
                    }
                    i += 2;
                }
                _ => i += 2,
            }
            continue;
        }
        if b == b'\n' || b == b'\r' {
            return Err(JsonError::at(
                ErrorKind::Syntax,
                input,
                i,
                "unescaped newline in JSON5 string (use trailing '\\')",
            ));
        }
        i += 1;
    }
    Err(JsonError::at(
        ErrorKind::UnexpectedEof,
        input,
        start_after_quote.saturating_sub(1),
        "unterminated JSON5 string literal",
    ))
}

/// Decode a validated string slice containing at least one escape sequence.
pub fn unescape_json_string(
    raw: &str,
    full_input: &str,
    base_offset: usize,
    json5: bool,
) -> Result<String, JsonError> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rel) = memchr::memchr(b'\\', &bytes[i..]) else {
            out.push_str(&raw[i..]);
            return Ok(out);
        };
        let bs = i + rel;
        if bs > i {
            out.push_str(&raw[i..bs]);
        }
        let esc = bytes.get(bs + 1).copied().ok_or_else(|| {
            JsonError::at(
                ErrorKind::UnexpectedEof,
                full_input,
                base_offset + bs,
                "unterminated escape sequence",
            )
        })?;
        match esc {
            b'"' => {
                out.push('"');
                i = bs + 2;
            }
            b'\\' => {
                out.push('\\');
                i = bs + 2;
            }
            b'/' => {
                out.push('/');
                i = bs + 2;
            }
            b'b' => {
                out.push('\u{0008}');
                i = bs + 2;
            }
            b'f' => {
                out.push('\u{000C}');
                i = bs + 2;
            }
            b'n' => {
                out.push('\n');
                i = bs + 2;
            }
            b'r' => {
                out.push('\r');
                i = bs + 2;
            }
            b't' => {
                out.push('\t');
                i = bs + 2;
            }
            b'u' => {
                let hi = parse_hex4(bytes, bs + 2, full_input, base_offset)?;
                i = bs + 6;
                if (0xD800..=0xDBFF).contains(&hi) {
                    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                        return Err(JsonError::at(
                            ErrorKind::InvalidUnicode,
                            full_input,
                            base_offset + bs,
                            "unpaired UTF-16 high surrogate",
                        ));
                    }
                    let lo = parse_hex4(bytes, i + 2, full_input, base_offset)?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(JsonError::at(
                            ErrorKind::InvalidUnicode,
                            full_input,
                            base_offset + i,
                            "invalid UTF-16 low surrogate",
                        ));
                    }
                    let cp = 0x10000 + (((hi - 0xD800) as u32) << 10) + ((lo - 0xDC00) as u32);
                    let ch = char::from_u32(cp).ok_or_else(|| {
                        JsonError::at(
                            ErrorKind::InvalidUnicode,
                            full_input,
                            base_offset + bs,
                            "invalid combined surrogate scalar",
                        )
                    })?;
                    out.push(ch);
                    i += 6;
                } else if (0xDC00..=0xDFFF).contains(&hi) {
                    return Err(JsonError::at(
                        ErrorKind::InvalidUnicode,
                        full_input,
                        base_offset + bs,
                        "unpaired UTF-16 low surrogate",
                    ));
                } else {
                    let ch = char::from_u32(hi as u32).ok_or_else(|| {
                        JsonError::at(
                            ErrorKind::InvalidUnicode,
                            full_input,
                            base_offset + bs,
                            "invalid unicode scalar",
                        )
                    })?;
                    out.push(ch);
                }
            }
            b'\'' if json5 => {
                out.push('\'');
                i = bs + 2;
            }
            b'v' if json5 => {
                out.push('\u{000B}');
                i = bs + 2;
            }
            b'0' if json5 => {
                out.push('\0');
                i = bs + 2;
            }
            b'x' if json5 => {
                let v = parse_hex2(bytes, bs + 2, full_input, base_offset)?;
                out.push(v as char);
                i = bs + 4;
            }
            b'\n' if json5 => {
                i = bs + 2;
            }
            b'\r' if json5 => {
                i = if bytes.get(bs + 2) == Some(&b'\n') {
                    bs + 3
                } else {
                    bs + 2
                };
            }
            _ if json5 => {
                // JSON5 allows identity-escaping non-special characters
                let ch = raw[bs + 1..].chars().next().ok_or_else(|| {
                    JsonError::at(
                        ErrorKind::UnexpectedEof,
                        full_input,
                        base_offset + bs,
                        "unterminated JSON5 escape",
                    )
                })?;
                out.push(ch);
                i = bs + 1 + ch.len_utf8();
            }
            _ => {
                return Err(JsonError::at(
                    ErrorKind::InvalidEscape,
                    full_input,
                    base_offset + bs,
                    format!("invalid escape sequence '\\{}'", esc as char),
                ));
            }
        }
    }
    Ok(out)
}

#[inline]
fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

#[inline]
fn parse_hex4(
    bytes: &[u8],
    pos: usize,
    full_input: &str,
    base_offset: usize,
) -> Result<u16, JsonError> {
    if pos + 4 > bytes.len() {
        return Err(JsonError::at(
            ErrorKind::InvalidUnicode,
            full_input,
            (base_offset + pos).min(full_input.len()),
            "truncated \\uXXXX escape",
        ));
    }
    let a = hex_val(bytes[pos]);
    let b = hex_val(bytes[pos + 1]);
    let c = hex_val(bytes[pos + 2]);
    let d = hex_val(bytes[pos + 3]);
    match (a, b, c, d) {
        (Some(a), Some(b), Some(c), Some(d)) => Ok(((a << 12) | (b << 8) | (c << 4) | d) as u16),
        _ => Err(JsonError::at(
            ErrorKind::InvalidUnicode,
            full_input,
            (base_offset + pos).min(full_input.len()),
            "invalid hex digit in \\uXXXX escape",
        )),
    }
}

#[inline]
fn parse_hex2(
    bytes: &[u8],
    pos: usize,
    full_input: &str,
    base_offset: usize,
) -> Result<u8, JsonError> {
    if pos + 2 > bytes.len() {
        return Err(JsonError::at(
            ErrorKind::InvalidEscape,
            full_input,
            (base_offset + pos).min(full_input.len()),
            "truncated \\xHH escape",
        ));
    }
    match (hex_val(bytes[pos]), hex_val(bytes[pos + 1])) {
        (Some(a), Some(b)) => Ok(((a << 4) | b) as u8),
        _ => Err(JsonError::at(
            ErrorKind::InvalidEscape,
            full_input,
            (base_offset + pos).min(full_input.len()),
            "invalid hex digit in \\xHH escape",
        )),
    }
}

/// Write a quoted RFC 8259 / RFC 8785 JSON string into a `String` using SIMD/SWAR clean-span skipping.
pub fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;

    while let Some(i) = find_string_special(bytes, start) {
        if i > start {
            out.push_str(&s[start..i]);
        }
        match bytes[i] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0C => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c => {
                let _ = write!(out, "\\u{c:04x}");
            }
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

/// Write a quoted RFC 8259 / RFC 8785 JSON string to any `std::io::Write` sink.
pub fn write_json_str_io<W: IoWrite + ?Sized>(out: &mut W, s: &str) -> Result<(), JsonError> {
    out.write_all(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while let Some(i) = find_string_special(bytes, start) {
        if i > start {
            out.write_all(&bytes[start..i])?;
        }
        match bytes[i] {
            b'"' => out.write_all(b"\\\"")?,
            b'\\' => out.write_all(b"\\\\")?,
            0x08 => out.write_all(b"\\b")?,
            0x0C => out.write_all(b"\\f")?,
            b'\n' => out.write_all(b"\\n")?,
            b'\r' => out.write_all(b"\\r")?,
            b'\t' => out.write_all(b"\\t")?,
            c => {
                let mut buf = [b'\\', b'u', b'0', b'0', 0, 0];
                const HEX: &[u8; 16] = b"0123456789abcdef";
                buf[4] = HEX[(c >> 4) as usize];
                buf[5] = HEX[(c & 0x0F) as usize];
                out.write_all(&buf)?;
            }
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.write_all(&bytes[start..])?;
    }
    out.write_all(b"\"")?;
    Ok(())
}
