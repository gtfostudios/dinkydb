//! Strict RFC 8259 / JSON5 number parsing with Clinger exact fast-path floats and RFC 8785 JCS
//! number serialization.

use std::fmt::Write as _;

use crate::error::{ErrorKind, JsonError};

/// Exact powers of 10 representable precisely in IEEE-754 `f64` (`10^0` .. `10^22`).
const POW10: [f64; 23] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
];

const MAX_EXACT_FLOAT_MANTISSA: u64 = 1u64 << 53;

/// Parsed numeric token preserving exact 64-bit integer precision whenever possible.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ParsedNumber {
    Int(i64),
    Uint(u64),
    Float(f64),
}

impl ParsedNumber {
    /// Convert any parsed number to `f64`.
    #[inline]
    pub fn as_f64(self) -> f64 {
        match self {
            ParsedNumber::Int(i) => i as f64,
            ParsedNumber::Uint(u) => u as f64,
            ParsedNumber::Float(f) => f,
        }
    }
}

/// Validate and scan an RFC 8259 number starting at `pos`, returning only its end byte index.
#[inline]
pub fn scan_number_strict(input: &str, pos: usize) -> Result<usize, JsonError> {
    let bytes = input.as_bytes();
    let mut i = pos;

    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    let int_start = i;
    match bytes.get(i) {
        Some(b'0') => {
            i += 1;
            if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                return Err(JsonError::at(
                    ErrorKind::InvalidNumber,
                    input,
                    pos,
                    "leading zeros are forbidden in JSON numbers",
                ));
            }
        }
        Some(b'1'..=b'9') => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit in JSON number",
            ));
        }
    }
    let _ = int_start;

    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit after decimal point",
            ));
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }

    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit in number exponent",
            ));
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }

    Ok(i)
}

/// Parse an RFC 8259 number using fast integer accumulation and Clinger exact-float fast path.
pub fn scan_and_parse_number(input: &str, pos: usize) -> Result<(ParsedNumber, usize), JsonError> {
    let bytes = input.as_bytes();
    let mut i = pos;
    let negative = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };

    let mut mantissa: u64 = 0;
    let mut overflow = false;
    let mut digits = 0usize;

    match bytes.get(i) {
        Some(b'0') => {
            i += 1;
            digits = 1;
            if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                return Err(JsonError::at(
                    ErrorKind::InvalidNumber,
                    input,
                    pos,
                    "leading zeros are forbidden in JSON numbers",
                ));
            }
        }
        Some(b'1'..=b'9') => {
            while let Some(&b) = bytes.get(i) {
                if !b.is_ascii_digit() {
                    break;
                }
                let d = (b - b'0') as u64;
                if !overflow {
                    match mantissa.checked_mul(10).and_then(|v| v.checked_add(d)) {
                        Some(v) => mantissa = v,
                        None => overflow = true,
                    }
                }
                digits += 1;
                i += 1;
            }
        }
        _ => {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit in JSON number",
            ));
        }
    }

    let mut has_frac = false;
    let mut frac_digits: i32 = 0;
    if bytes.get(i) == Some(&b'.') {
        has_frac = true;
        i += 1;
        let frac_start = i;
        while let Some(&b) = bytes.get(i) {
            if !b.is_ascii_digit() {
                break;
            }
            let d = (b - b'0') as u64;
            if !overflow {
                match mantissa.checked_mul(10).and_then(|v| v.checked_add(d)) {
                    Some(v) => mantissa = v,
                    None => overflow = true,
                }
            }
            frac_digits += 1;
            digits += 1;
            i += 1;
        }
        if i == frac_start {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit after decimal point",
            ));
        }
    }

    let mut has_exp = false;
    let mut exp: i32 = 0;
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        has_exp = true;
        i += 1;
        let exp_neg = match bytes.get(i) {
            Some(b'-') => {
                i += 1;
                true
            }
            Some(b'+') => {
                i += 1;
                false
            }
            _ => false,
        };
        let exp_start = i;
        while let Some(&b) = bytes.get(i) {
            if !b.is_ascii_digit() {
                break;
            }
            exp = exp.saturating_mul(10).saturating_add((b - b'0') as i32);
            i += 1;
        }
        if i == exp_start {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                i,
                "expected digit in number exponent",
            ));
        }
        if exp_neg {
            exp = -exp;
        }
    }

    // 1. Fast exact integer path (no fraction, no exponent)
    if !has_frac && !has_exp && !overflow {
        if negative {
            if mantissa == 0 {
                // Preserve IEEE-754 negative zero semantics for RFC 8785 / round-trip callers
                return Ok((ParsedNumber::Float(-0.0), i));
            }
            if mantissa <= (i64::MAX as u64) + 1 {
                let v = if mantissa == (i64::MAX as u64) + 1 {
                    i64::MIN
                } else {
                    -(mantissa as i64)
                };
                return Ok((ParsedNumber::Int(v), i));
            }
        } else {
            return Ok((ParsedNumber::Uint(mantissa), i));
        }
    }

    // 2. Clinger exact IEEE-754 fast path (mantissa <= 2^53 and |dec_exp| <= 22)
    let dec_exp = exp.saturating_sub(frac_digits);
    if !overflow
        && digits <= 19
        && mantissa <= MAX_EXACT_FLOAT_MANTISSA
        && (-22..=22).contains(&dec_exp)
    {
        let mut f = mantissa as f64;
        if dec_exp > 0 {
            f *= POW10[dec_exp as usize];
        } else if dec_exp < 0 {
            f /= POW10[(-dec_exp) as usize];
        }
        if negative {
            f = -f;
        }
        if f.is_finite() {
            return Ok((ParsedNumber::Float(f), i));
        }
    }

    // 3. Fallback to Rust std's exact Eisel-Lemire / bigint parser
    let slice = &input[pos..i];
    let f = slice.parse::<f64>().map_err(|_| {
        JsonError::at(
            ErrorKind::InvalidNumber,
            input,
            pos,
            format!("invalid floating-point literal '{slice}'"),
        )
    })?;
    if !f.is_finite() {
        return Err(JsonError::at(
            ErrorKind::NumberOverflow,
            input,
            pos,
            format!("number '{slice}' overflows finite IEEE-754 f64"),
        ));
    }
    Ok((ParsedNumber::Float(f), i))
}

/// Scan and parse a JSON5 number (allows `+`, hex `0x...`, leading/trailing dots, `Infinity`, `NaN`).
pub fn scan_and_parse_number_json5(
    input: &str,
    pos: usize,
) -> Result<(ParsedNumber, usize), JsonError> {
    let bytes = input.as_bytes();
    let mut i = pos;
    let negative = match bytes.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };

    if bytes[i..].starts_with(b"Infinity") {
        let f = if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
        return Ok((ParsedNumber::Float(f), i + 8));
    }
    if bytes[i..].starts_with(b"NaN") {
        return Ok((ParsedNumber::Float(f64::NAN), i + 3));
    }
    if bytes[i..].starts_with(b"0x") || bytes[i..].starts_with(b"0X") {
        let hex_start = i + 2;
        let mut j = hex_start;
        while bytes.get(j).is_some_and(u8::is_ascii_hexdigit) {
            j += 1;
        }
        if j == hex_start {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                pos,
                "expected hex digits after 0x",
            ));
        }
        let val = u64::from_str_radix(&input[hex_start..j], 16).map_err(|_| {
            JsonError::at(
                ErrorKind::NumberOverflow,
                input,
                pos,
                "hex integer overflows u64",
            )
        })?;
        return if negative {
            if val <= (i64::MAX as u64) + 1 {
                let signed = if val == (i64::MAX as u64) + 1 {
                    i64::MIN
                } else {
                    -(val as i64)
                };
                Ok((ParsedNumber::Int(signed), j))
            } else {
                Ok((ParsedNumber::Float(-(val as f64)), j))
            }
        } else {
            Ok((ParsedNumber::Uint(val), j))
        };
    }

    // Standard / leading-dot / trailing-dot float or decimal int
    let mut j = i;
    let mut seen_digit = false;
    let mut seen_dot = false;
    let mut seen_exp = false;
    while bytes.get(j).is_some_and(u8::is_ascii_digit) {
        seen_digit = true;
        j += 1;
    }
    if bytes.get(j) == Some(&b'.') {
        seen_dot = true;
        j += 1;
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            seen_digit = true;
            j += 1;
        }
    }
    if !seen_digit {
        return Err(JsonError::at(
            ErrorKind::InvalidNumber,
            input,
            pos,
            "invalid JSON5 number",
        ));
    }
    if matches!(bytes.get(j), Some(b'e' | b'E')) {
        seen_exp = true;
        j += 1;
        if matches!(bytes.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        let es = j;
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == es {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                j,
                "expected digit in JSON5 exponent",
            ));
        }
    }

    if !seen_dot && !seen_exp {
        let digits = &input[i..j];
        // JSON5 §6 forbids leading zeros on decimal integers (e.g. 01, 007)
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(JsonError::at(
                ErrorKind::InvalidNumber,
                input,
                pos,
                format!("leading zero not allowed in JSON5 number '{digits}'"),
            ));
        }
        if negative && digits == "0" {
            return Ok((ParsedNumber::Float(-0.0), j));
        }
        if negative {
            if let Ok(v) = input[pos..j].parse::<i64>() {
                return Ok((ParsedNumber::Int(v), j));
            }
        } else if let Ok(v) = digits.parse::<u64>() {
            return Ok((ParsedNumber::Uint(v), j));
        }
    }

    let raw = input[pos..j].trim_start_matches('+');
    let f = raw.parse::<f64>().map_err(|_| {
        JsonError::at(
            ErrorKind::InvalidNumber,
            input,
            pos,
            format!("invalid JSON5 float '{raw}'"),
        )
    })?;
    Ok((ParsedNumber::Float(f), j))
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let b = s.as_bytes();
        let end = self.len + b.len();
        if end > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(b);
        self.len = end;
        Ok(())
    }
}

#[inline]
fn push_zeros(out: &mut String, mut count: usize) {
    const ZEROS: &str = "0000000000000000000000";
    while count > 0 {
        let n = count.min(ZEROS.len());
        out.push_str(&ZEROS[..n]);
        count -= n;
    }
}

#[inline]
fn push_signed_exp(out: &mut String, exp: i32) {
    let mut abs = if exp < 0 {
        out.push('-');
        exp.unsigned_abs()
    } else {
        out.push('+');
        exp as u32
    };
    if abs == 0 {
        out.push('0');
        return;
    }
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    while abs > 0 {
        i -= 1;
        tmp[i] = b'0' + (abs % 10) as u8;
        abs /= 10;
    }
    // `tmp[i..]` contains only ASCII digits '0'..='9'.
    out.push_str(std::str::from_utf8(&tmp[i..]).expect("ascii digits"));
}

/// Format an IEEE-754 `f64` per **RFC 8785 §3.2.2.3** (ECMAScript `Number::toString`)
/// using zero heap allocations beyond appending directly to `out`.
pub fn format_jcs_number(f: f64, out: &mut String) -> Result<(), JsonError> {
    if !f.is_finite() {
        return Err(JsonError::simple(
            ErrorKind::NumberOverflow,
            0,
            "RFC 8785 canonical JSON forbids NaN and Infinity",
        ));
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    if f < 0.0 {
        out.push('-');
    }

    // 1. Format shortest round-trip IEEE-754 scientific form into a 32-byte stack buffer.
    //    Any finite f64 needs <= 17 digits + '.' + 'e' + '-' + 3 exp digits = 23 bytes.
    let abs = f.abs();
    let mut sci = StackBuf::<32>::new();
    write!(&mut sci, "{abs:e}").expect("finite f64 fits in 32-byte stack buffer");
    let sci_bytes = sci.as_bytes();
    let e_pos = sci_bytes
        .iter()
        .position(|&b| b == b'e')
        .expect("scientific format contains e");

    // 2. Strip decimal point and trailing zeros into a stack digit buffer.
    let mut digits = [0u8; 24];
    let mut k = 0usize;
    for &b in &sci_bytes[..e_pos] {
        if b != b'.' {
            digits[k] = b;
            k += 1;
        }
    }
    while k > 1 && digits[k - 1] == b'0' {
        k -= 1;
    }

    // 3. Parse signed base-10 exponent directly from ASCII bytes.
    let mut exp_i = e_pos + 1;
    let exp_neg = match sci_bytes.get(exp_i) {
        Some(b'-') => {
            exp_i += 1;
            true
        }
        Some(b'+') => {
            exp_i += 1;
            false
        }
        _ => false,
    };
    let mut e: i32 = 0;
    for &b in &sci_bytes[exp_i..] {
        e = e * 10 + (b - b'0') as i32;
    }
    if exp_neg {
        e = -e;
    }

    let digits_str = std::str::from_utf8(&digits[..k]).expect("ascii digits");
    let k_i32 = k as i32;

    // 4. Emit per ECMAScript Number::toString (RFC 8785 §3.2.2.3).
    if (-6..21).contains(&e) {
        if k_i32 <= e + 1 {
            out.push_str(digits_str);
            push_zeros(out, (e + 1 - k_i32) as usize);
        } else if e >= 0 {
            let split = (e + 1) as usize;
            out.push_str(&digits_str[..split]);
            out.push('.');
            out.push_str(&digits_str[split..]);
        } else {
            out.push_str("0.");
            push_zeros(out, (-e - 1) as usize);
            out.push_str(digits_str);
        }
    } else {
        out.push_str(&digits_str[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits_str[1..]);
        }
        out.push('e');
        push_signed_exp(out, e);
    }
    Ok(())
}

/// Format any `ParsedNumber` in standard JSON form.
#[inline]
pub fn format_parsed_number(n: ParsedNumber, out: &mut String) {
    match n {
        ParsedNumber::Int(i) => {
            let _ = write!(out, "{i}");
        }
        ParsedNumber::Uint(u) => {
            let _ = write!(out, "{u}");
        }
        ParsedNumber::Float(f) => {
            if f.is_finite() {
                if f == 0.0 && f.is_sign_negative() {
                    out.push_str("-0");
                } else {
                    let _ = format_jcs_number(f, out);
                }
            } else {
                out.push_str("null");
            }
        }
    }
}
