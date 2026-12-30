//! Zero-dependency RFC 3492 Punycode & IDNA2008 ASCII hostname encoder (`xn--...`).
//!
//! Normalizes internationalized domain names before DNS resolution, TLS SNI, and SSRF checks,
//! enforcing the 63-octet DNS label cap and 253-octet full-domain cap.

#![forbid(unsafe_code)]

use std::fmt;

/// Errors returned by [`idna_to_ascii`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdnaError {
    EmptyHost,
    LabelTooLong,
    HostTooLong,
    PunycodeOverflow,
}

impl fmt::Display for IdnaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => f.write_str("empty host"),
            Self::LabelTooLong => f.write_str("DNS label exceeds 63 octets"),
            Self::HostTooLong => f.write_str("DNS host exceeds 253 octets"),
            Self::PunycodeOverflow => f.write_str("punycode arithmetic overflow"),
        }
    }
}

impl std::error::Error for IdnaError {}

/// Encodes an internationalized domain name into lowercase ASCII (`xn--...`) per RFC 3492.
///
/// Bracketed IPv6 literals (`[::1]`) pass through lowercased; CJK/fullwidth dot separators
/// (`\u{3002}`, `\u{FF0E}`, `\u{FF61}`) are normalized to `.`.
///
/// # Errors
/// Returns [`IdnaError`] if the host is empty, any encoded label exceeds 63 bytes, the joined
/// hostname exceeds 253 bytes, or Punycode encoding overflows.
pub fn idna_to_ascii(domain: &str) -> Result<String, IdnaError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(IdnaError::EmptyHost);
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return Ok(trimmed.to_ascii_lowercase());
    }
    let normalized_dots = trimmed.replace(['\u{3002}', '\u{FF0E}', '\u{FF61}'], ".");
    let mut labels = Vec::new();
    for raw_label in normalized_dots.split('.') {
        if raw_label.is_empty() {
            continue;
        }
        let ascii_label = if raw_label.is_ascii() {
            raw_label.to_ascii_lowercase()
        } else {
            format!("xn--{}", punycode_encode_label(&raw_label.to_lowercase())?)
        };
        if ascii_label.len() > 63 {
            return Err(IdnaError::LabelTooLong);
        }
        labels.push(ascii_label);
    }
    let joined = labels.join(".");
    if joined.is_empty() {
        return Err(IdnaError::EmptyHost);
    }
    if joined.len() > 253 {
        return Err(IdnaError::HostTooLong);
    }
    Ok(joined)
}

fn punycode_encode_label(input: &str) -> Result<String, IdnaError> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 0x80;

    let chars: Vec<u32> = input.chars().map(u32::from).collect();
    let mut out = String::new();
    for &cp in &chars {
        if cp < 0x80 {
            out.push(char::from_u32(cp).unwrap_or('?'));
        }
    }
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = chars.len() as u32;

    while h < total {
        let m = chars
            .iter()
            .copied()
            .filter(|&c| c >= n)
            .min()
            .ok_or(IdnaError::PunycodeOverflow)?;
        delta = delta
            .checked_add(
                (m - n)
                    .checked_mul(h + 1)
                    .ok_or(IdnaError::PunycodeOverflow)?,
            )
            .ok_or(IdnaError::PunycodeOverflow)?;
        n = m;

        for &c in &chars {
            if c < n {
                delta = delta.checked_add(1).ok_or(IdnaError::PunycodeOverflow)?;
            } else if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    out.push(encode_puny_digit(digit));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(encode_puny_digit(q));
                bias = adapt_puny_bias(delta, h + 1, h == b, BASE, TMIN, TMAX, SKEW, DAMP);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Ok(out)
}

const fn encode_puny_digit(d: u32) -> char {
    match d {
        0..=25 => (b'a' + (d as u8)) as char,
        26..=35 => (b'0' + ((d - 26) as u8)) as char,
        _ => '?',
    }
}

#[allow(clippy::too_many_arguments)]
const fn adapt_puny_bias(
    mut delta: u32,
    numpoints: u32,
    firsttime: bool,
    base: u32,
    tmin: u32,
    tmax: u32,
    skew: u32,
    damp: u32,
) -> u32 {
    delta = if firsttime { delta / damp } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((base - tmin) * tmax) / 2 {
        delta /= base - tmin;
        k += base;
    }
    k + (((base - tmin + 1) * delta) / (delta + skew))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_idna2008_and_normalizes_separators() {
        assert_eq!(idna_to_ascii("münchen.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(idna_to_ascii("Example.COM").unwrap(), "example.com");
        assert_eq!(idna_to_ascii("[::1]").unwrap(), "[::1]");
        assert_eq!(
            idna_to_ascii("münchen\u{3002}de").unwrap(),
            "xn--mnchen-3ya.de"
        );
        assert_eq!(idna_to_ascii(""), Err(IdnaError::EmptyHost));
    }
}
