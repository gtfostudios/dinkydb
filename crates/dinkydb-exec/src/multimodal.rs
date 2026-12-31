//! Native SQL multimodal evaluation: RFC 8259 JSONB operators/functions (via `jarrah-json`
//! tape parsing), dense vector similarity functions (via `dinkydb-search`), and single-row
//! BM25 lexical scoring (via `dinkydb-search::bm25::tokenize`).

use std::collections::{HashMap, HashSet};

use dinkydb_core::Value;
use dinkydb_json::MAX_DEPTH as MAX_JSON_DEPTH;
use dinkydb_json_tape::{Document, ParseOptions, ParsedNumber, ValueKind, ValueRef};
use dinkydb_search::bm25::tokenize;
use dinkydb_search::decode_vector_value;
use dinkydb_search::rabitq::{exact_cosine, exact_l2_sq};

use crate::error::ExecError;
use crate::expr::value_type_name;

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
const BM25_AVGDL: f64 = 20.0;

#[inline]
fn strict_json_opts() -> ParseOptions {
    let mut opts = ParseOptions::strict();
    opts.limits.max_depth = MAX_JSON_DEPTH;
    opts
}

#[inline]
fn json_text_slice(val: &Value) -> Option<&str> {
    match val {
        Value::Text(s) => Some(s.as_str()),
        Value::Blob(b) => std::str::from_utf8(b).ok(),
        _ => None,
    }
}

/// Evaluates `lhs -> path_or_key`, returning compact JSON text for the matched node or `NULL`.
pub fn eval_json_get(lhs: &Value, rhs: &Value) -> Result<Value, ExecError> {
    if matches!(lhs, Value::Null) || matches!(rhs, Value::Null) {
        return Ok(Value::Null);
    }
    let Some(src) = json_text_slice(lhs) else {
        return Ok(Value::Null);
    };
    let Ok(doc) = Document::parse_with_options(src, strict_json_opts()) else {
        return Ok(Value::Null);
    };
    Ok(match navigate_json(doc.root(), rhs) {
        Some(node) => Value::Text(node.to_json(false)),
        None => Value::Null,
    })
}

/// Evaluates `lhs ->> path_or_key` and `json_extract(doc, path)`, returning an unquoted native
/// SQL scalar (`Text`/`Int`/`Float`/`Bool`/`Null`) or compact JSON text for nested containers.
pub fn eval_json_get_text(lhs: &Value, rhs: &Value) -> Result<Value, ExecError> {
    if matches!(lhs, Value::Null) || matches!(rhs, Value::Null) {
        return Ok(Value::Null);
    }
    let Some(src) = json_text_slice(lhs) else {
        return Ok(Value::Null);
    };
    let Ok(doc) = Document::parse_with_options(src, strict_json_opts()) else {
        return Ok(Value::Null);
    };
    Ok(match navigate_json(doc.root(), rhs) {
        Some(node) => json_value_to_sql(&node),
        None => Value::Null,
    })
}

/// Evaluates `lhs @> rhs` deep JSONB containment (recursive object subset, array containment,
/// primitive equality). Returns `NULL` on `NULL` input, `false` on invalid JSON text.
pub fn eval_json_contains(lhs: &Value, rhs: &Value) -> Result<Value, ExecError> {
    if matches!(lhs, Value::Null) || matches!(rhs, Value::Null) {
        return Ok(Value::Null);
    }
    let l_src = json_text_slice(lhs).ok_or_else(|| {
        ExecError::TypeError(format!(
            "@> left operand requires JSON TEXT/BLOB, got {}",
            value_type_name(lhs)
        ))
    })?;
    let r_src = json_text_slice(rhs).ok_or_else(|| {
        ExecError::TypeError(format!(
            "@> right operand requires JSON TEXT/BLOB, got {}",
            value_type_name(rhs)
        ))
    })?;
    let opts = strict_json_opts();
    let (Ok(l_doc), Ok(r_doc)) = (
        Document::parse_with_options(l_src, opts),
        Document::parse_with_options(r_src, opts),
    ) else {
        return Ok(Value::Bool(false));
    };
    Ok(Value::Bool(json_value_contains(
        &l_doc.root(),
        &r_doc.root(),
        0,
    )))
}

/// Evaluates `json_valid(doc)` against strict RFC 8259 JSON rules.
pub fn eval_json_valid(val: &Value) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    let valid = json_text_slice(val)
        .is_some_and(|src| Document::parse_with_options(src, strict_json_opts()).is_ok());
    Ok(Value::Bool(valid))
}

/// Evaluates `json_extract(doc, path)` (same semantics as `->>`, supporting optional `$.` prefix).
#[inline]
pub fn eval_json_extract(doc: &Value, path: &Value) -> Result<Value, ExecError> {
    eval_json_get_text(doc, path)
}

/// Evaluates `JSON_UNQUOTE(expr)`: strips enclosing quotes and unescapes JSON string
/// literals, passing non-quoted scalars through as `TEXT` and `NULL` as `NULL`.
pub fn eval_json_unquote(val: &Value) -> Result<Value, ExecError> {
    match val {
        Value::Null => Ok(Value::Null),
        Value::Text(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('"') && trimmed.ends_with('"') {
                if let Ok(doc) = Document::parse_with_options(trimmed, strict_json_opts()) {
                    if let Some(unquoted) = doc.root().as_str() {
                        return Ok(Value::Text(unquoted.to_string()));
                    }
                }
            }
            Ok(Value::Text(s.clone()))
        }
        other => Ok(Value::Text(crate::expr::value_to_string(other))),
    }
}

/// Evaluates `VEC_FromText(str)`, packing a JSON float array string into a little-endian
/// `f32` vector [`Value::Blob`].
pub fn eval_vec_from_text(val: &Value) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    let vec = parse_vector_arg(val)?;
    let mut bytes = Vec::with_capacity(vec.len() * 4);
    for f in vec {
        bytes.extend_from_slice(&f.to_le_bytes());
    }
    Ok(Value::Blob(bytes))
}

/// Evaluates `VEC_DISTANCE_COSINE(a, b)` as `1.0 - cosine_similarity(a, b)`.
pub fn eval_vec_distance_cosine(a: &Value, b: &Value) -> Result<Value, ExecError> {
    let Some((va, vb)) = parse_vector_pair("VEC_DISTANCE_COSINE", a, b)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Float(1.0 - (exact_cosine(&va, &vb) as f64)))
}

/// Returns current UTC Unix epoch seconds.
pub fn unix_secs_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parses an ISO-8601 date (`YYYY-MM-DD`) or datetime (`YYYY-MM-DD[ T]HH:MM:SS[.fff][Z|+HH:MM]`)
/// string into `(unix_seconds_utc, had_time_component)` using pure civil-date math (zero deps).
/// Zero dates (`0000-00-00` / `0000-00-00 00:00:00`) map deterministically to `(0, had_time)`.
pub fn parse_iso_datetime_secs(raw: &str) -> Option<(i64, bool)> {
    let s = raw.trim().trim_end_matches('Z').trim_end_matches('z');
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = s[0..4].parse::<i64>().ok()?;
    let month = s[5..7].parse::<i64>().ok()?;
    let day = s[8..10].parse::<i64>().ok()?;
    if year == 0 && month == 0 && day == 0 {
        return Some((0, s.len() > 10));
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if s.len() == 10 {
        return Some((days * 86_400, false));
    }
    if bytes[10] != b' ' && bytes[10] != b'T' && bytes[10] != b't' {
        return None;
    }
    if s.len() < 19 || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hour = s[11..13].parse::<i64>().ok()?;
    let min = s[14..16].parse::<i64>().ok()?;
    let sec = s[17..19].parse::<i64>().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }

    // Optional `.fraction` and/or `[+-]HH[:MM]` timezone offset tail.
    let mut tail = &s[19..];
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        tail = &after_dot[digits..];
    }
    let mut tz_offset_secs = 0i64;
    let tail = tail.trim();
    if !tail.is_empty() {
        let sign = match tail.as_bytes()[0] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        let rest = &tail[1..];
        let (tz_h, tz_m) = if let Some((h, m)) = rest.split_once(':') {
            (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
        } else if rest.len() == 4 {
            (
                rest[0..2].parse::<i64>().ok()?,
                rest[2..4].parse::<i64>().ok()?,
            )
        } else if rest.len() == 2 {
            (rest.parse::<i64>().ok()?, 0)
        } else {
            return None;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        tz_offset_secs = sign * (tz_h * 3_600 + tz_m * 60);
    }

    Some((
        days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs,
        true,
    ))
}

/// Parses either an ISO-8601 date/datetime string or a signed Unix epoch integer string into UTC seconds.
pub fn parse_timestamp_value_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    parse_iso_datetime_secs(trimmed)
        .map(|(secs, _)| secs)
        .or_else(|| trimmed.parse::<i64>().ok())
}

/// Formats UTC Unix epoch seconds as `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`.
pub fn format_unix_utc(secs: i64, include_time: bool) -> String {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !include_time {
        return format!("{year:04}-{month:02}-{day:02}");
    }
    let hour = tod / 3_600;
    let min = (tod % 3_600) / 60;
    let sec = tod % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

// Howard Hinnant's branchless civil calendar conversion (proleptic Gregorian, UTC).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m, d)
}

/// Evaluates `UNIX_TIMESTAMP([expr])`.
pub fn eval_unix_timestamp(arg: Option<&Value>) -> Result<Value, ExecError> {
    let Some(val) = arg else {
        return Ok(Value::Int(unix_secs_now()));
    };
    match val {
        Value::Null => Ok(Value::Null),
        Value::Timestamp(ts) => Ok(Value::Int(*ts)),
        Value::Int(i) => Ok(Value::Int(*i)),
        Value::Float(f) => Ok(Value::Int(*f as i64)),
        Value::Text(s) => parse_iso_datetime_secs(s)
            .map(|(secs, _)| Value::Int(secs))
            .or_else(|| s.trim().parse::<i64>().ok().map(Value::Int))
            .ok_or_else(|| ExecError::TypeError(format!("invalid datetime string '{s}'"))),
        other => Err(ExecError::TypeError(format!(
            "UNIX_TIMESTAMP expects TIMESTAMP/INT/TEXT, got {}",
            value_type_name(other)
        ))),
    }
}

/// Evaluates `FROM_UNIXTIME(ts)` returning a UTC `YYYY-MM-DD HH:MM:SS` string.
pub fn eval_from_unixtime(val: &Value) -> Result<Value, ExecError> {
    let secs = match val {
        Value::Null => return Ok(Value::Null),
        Value::Int(i) | Value::Timestamp(i) => *i,
        Value::Float(f) => *f as i64,
        other => {
            return Err(ExecError::TypeError(format!(
                "FROM_UNIXTIME expects numeric timestamp, got {}",
                value_type_name(other)
            )));
        }
    };
    Ok(Value::Text(format_unix_utc(secs, true)))
}

/// Evaluates `DATE_ADD(dt, secs_or_months)` / `DATE_SUB(dt, secs_or_months)` (`sign` = `+1` or `-1`).
pub fn eval_date_add_sub(dt: &Value, delta_val: &Value, sign: i64) -> Result<Value, ExecError> {
    if matches!(dt, Value::Null) || matches!(delta_val, Value::Null) {
        return Ok(Value::Null);
    }
    if let Value::Text(tag) = delta_val {
        if let Some(m_str) = tag.strip_prefix("\x00MONTHS:") {
            let raw_months = m_str
                .parse::<i64>()
                .map_err(|_| ExecError::Runtime("invalid month interval".into()))?;
            let signed_months = raw_months
                .checked_mul(sign)
                .ok_or_else(|| ExecError::Runtime("month interval overflow".into()))?;
            return shift_calendar_months(dt, signed_months);
        }
    }
    let delta_secs = match delta_val {
        Value::Int(i) => *i,
        Value::Float(f) => *f as i64,
        Value::Text(s) => s.trim().parse::<i64>().map_err(|_| {
            ExecError::TypeError(format!(
                "DATE_ADD/DATE_SUB interval must be numeric seconds, got TEXT ('{s}')"
            ))
        })?,
        other => {
            return Err(ExecError::TypeError(format!(
                "DATE_ADD/DATE_SUB interval must be numeric seconds, got {}",
                value_type_name(other)
            )));
        }
    };
    let signed = delta_secs
        .checked_mul(sign)
        .ok_or_else(|| ExecError::Runtime("date interval overflow".into()))?;
    match dt {
        Value::Timestamp(ts) => ts
            .checked_add(signed)
            .map(Value::Timestamp)
            .ok_or_else(|| ExecError::Runtime("timestamp arithmetic overflow".into())),
        Value::Int(i) => i
            .checked_add(signed)
            .map(Value::Int)
            .ok_or_else(|| ExecError::Runtime("timestamp arithmetic overflow".into())),
        Value::Text(s) => {
            let (base, had_time) = parse_iso_datetime_secs(s)
                .ok_or_else(|| ExecError::TypeError(format!("invalid datetime string '{s}'")))?;
            let result = base
                .checked_add(signed)
                .ok_or_else(|| ExecError::Runtime("timestamp arithmetic overflow".into()))?;
            let include_time = had_time || signed.rem_euclid(86_400) != 0;
            Ok(Value::Text(format_unix_utc(result, include_time)))
        }
        other => Err(ExecError::TypeError(format!(
            "DATE_ADD/DATE_SUB expects TIMESTAMP/INT/TEXT, got {}",
            value_type_name(other)
        ))),
    }
}

fn value_to_utc_secs_and_flag(val: &Value) -> Result<Option<(i64, bool)>, ExecError> {
    match val {
        Value::Null => Ok(None),
        Value::Timestamp(ts) => Ok(Some((*ts, true))),
        Value::Int(i) => Ok(Some((*i, true))),
        Value::Text(s) => {
            if let Some(pair) = parse_iso_datetime_secs(s) {
                Ok(Some(pair))
            } else if let Ok(i) = s.trim().parse::<i64>() {
                Ok(Some((i, true)))
            } else {
                Err(ExecError::TypeError(format!(
                    "invalid datetime string '{s}'"
                )))
            }
        }
        other => Err(ExecError::TypeError(format!(
            "datetime function expects TIMESTAMP/INT/TEXT, got {}",
            value_type_name(other)
        ))),
    }
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 30,
    }
}

fn shift_secs_by_months(secs: i64, delta_months: i64) -> Result<i64, ExecError> {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let total_m = y
        .checked_mul(12)
        .and_then(|ym| ym.checked_add(m - 1))
        .and_then(|ym| ym.checked_add(delta_months))
        .ok_or_else(|| ExecError::Runtime("month arithmetic overflow".into()))?;
    let ny = total_m.div_euclid(12);
    let nm = total_m.rem_euclid(12) + 1;
    let nd = d.min(days_in_month(ny, nm));
    days_from_civil(ny, nm, nd)
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(tod))
        .ok_or_else(|| ExecError::Runtime("timestamp arithmetic overflow".into()))
}

fn shift_calendar_months(dt: &Value, delta_months: i64) -> Result<Value, ExecError> {
    let Some((secs, had_time)) = value_to_utc_secs_and_flag(dt)? else {
        return Ok(Value::Null);
    };
    let shifted = shift_secs_by_months(secs, delta_months)?;
    match dt {
        Value::Timestamp(_) => Ok(Value::Timestamp(shifted)),
        Value::Int(_) => Ok(Value::Int(shifted)),
        Value::Text(_) => Ok(Value::Text(format_unix_utc(shifted, had_time))),
        _ => unreachable!(),
    }
}

/// Evaluates `TIMESTAMPDIFF(unit, dt_start, dt_end)` returning `dt_end - dt_start` in `unit`.
pub fn eval_timestampdiff(
    unit_val: &Value,
    start: &Value,
    end: &Value,
) -> Result<Value, ExecError> {
    if matches!(unit_val, Value::Null) || matches!(start, Value::Null) || matches!(end, Value::Null)
    {
        return Ok(Value::Null);
    }
    let Value::Text(unit_raw) = unit_val else {
        return Err(ExecError::TypeError(
            "TIMESTAMPDIFF unit must be TEXT".into(),
        ));
    };
    let Some((s1, _)) = value_to_utc_secs_and_flag(start)? else {
        return Ok(Value::Null);
    };
    let Some((s2, _)) = value_to_utc_secs_and_flag(end)? else {
        return Ok(Value::Null);
    };
    let diff_secs = s2.saturating_sub(s1);
    let res = match unit_raw.trim().to_ascii_uppercase().as_str() {
        "MICROSECOND" | "MICROSECONDS" => diff_secs.saturating_mul(1_000_000),
        "SECOND" | "SECONDS" => diff_secs,
        "MINUTE" | "MINUTES" => diff_secs / 60,
        "HOUR" | "HOURS" => diff_secs / 3_600,
        "DAY" | "DAYS" => diff_secs / 86_400,
        "WEEK" | "WEEKS" => diff_secs / 604_800,
        "MONTH" | "MONTHS" => {
            let (y1, m1, d1) = civil_from_days(s1.div_euclid(86_400));
            let (y2, m2, d2) = civil_from_days(s2.div_euclid(86_400));
            let t1 = (d1 - 1) * 86_400 + s1.rem_euclid(86_400);
            let t2 = (d2 - 1) * 86_400 + s2.rem_euclid(86_400);
            let mut mdiff = (y2 - y1) * 12 + (m2 - m1);
            if mdiff > 0 && t2 < t1 {
                mdiff -= 1;
            } else if mdiff < 0 && t2 > t1 {
                mdiff += 1;
            }
            mdiff
        }
        "YEAR" | "YEARS" => {
            return eval_timestampdiff(&Value::Text("MONTH".into()), start, end).map(|v| match v {
                Value::Int(m) => Value::Int(m / 12),
                other => other,
            });
        }
        other => {
            return Err(ExecError::Unsupported(format!(
                "unsupported TIMESTAMPDIFF unit '{other}'"
            )));
        }
    };
    Ok(Value::Int(res))
}

/// Evaluates `TIMESTAMPADD(unit, delta, dt)`.
pub fn eval_timestampadd(
    unit_val: &Value,
    delta_val: &Value,
    dt: &Value,
) -> Result<Value, ExecError> {
    if matches!(unit_val, Value::Null)
        || matches!(delta_val, Value::Null)
        || matches!(dt, Value::Null)
    {
        return Ok(Value::Null);
    }
    let Value::Text(unit_raw) = unit_val else {
        return Err(ExecError::TypeError(
            "TIMESTAMPADD unit must be TEXT".into(),
        ));
    };
    let delta = match delta_val {
        Value::Int(i) => *i,
        Value::Float(f) => *f as i64,
        Value::Text(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| ExecError::TypeError(format!("invalid TIMESTAMPADD delta '{s}'")))?,
        other => {
            return Err(ExecError::TypeError(format!(
                "TIMESTAMPADD delta must be numeric, got {}",
                value_type_name(other)
            )));
        }
    };
    match unit_raw.trim().to_ascii_uppercase().as_str() {
        "SECOND" | "SECONDS" => eval_date_add_sub(dt, &Value::Int(delta), 1),
        "MINUTE" | "MINUTES" => eval_date_add_sub(dt, &Value::Int(delta.saturating_mul(60)), 1),
        "HOUR" | "HOURS" => eval_date_add_sub(dt, &Value::Int(delta.saturating_mul(3_600)), 1),
        "DAY" | "DAYS" => eval_date_add_sub(dt, &Value::Int(delta.saturating_mul(86_400)), 1),
        "WEEK" | "WEEKS" => eval_date_add_sub(dt, &Value::Int(delta.saturating_mul(604_800)), 1),
        "MONTH" | "MONTHS" => shift_calendar_months(dt, delta),
        "YEAR" | "YEARS" => shift_calendar_months(dt, delta.saturating_mul(12)),
        other => Err(ExecError::Unsupported(format!(
            "unsupported TIMESTAMPADD unit '{other}'"
        ))),
    }
}

/// Evaluates `DATEDIFF(dt1, dt2)` returning `civil_days(dt1) - civil_days(dt2)`.
pub fn eval_datediff(dt1: &Value, dt2: &Value) -> Result<Value, ExecError> {
    let Some((s1, _)) = value_to_utc_secs_and_flag(dt1)? else {
        return Ok(Value::Null);
    };
    let Some((s2, _)) = value_to_utc_secs_and_flag(dt2)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Int(s1.div_euclid(86_400) - s2.div_euclid(86_400)))
}

/// Evaluates `DATE(dt)` and calendar field extractors (`YEAR`, `MONTH`, `DAY`, `HOUR`, `MINUTE`, `SECOND`, `DAYOFWEEK`).
pub fn eval_date_part(part: &str, dt: &Value) -> Result<Value, ExecError> {
    let Some((secs, _)) = value_to_utc_secs_and_flag(dt)? else {
        return Ok(Value::Null);
    };
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    match part {
        "DATE" => Ok(Value::Text(format!("{y:04}-{m:02}-{d:02}"))),
        "YEAR" => Ok(Value::Int(y)),
        "MONTH" => Ok(Value::Int(m)),
        "DAY" | "DAYOFMONTH" => Ok(Value::Int(d)),
        "DAYOFWEEK" => Ok(Value::Int((days + 4).rem_euclid(7) + 1)), // 1 = Sunday .. 7 = Saturday
        "HOUR" => Ok(Value::Int(tod / 3_600)),
        "MINUTE" => Ok(Value::Int((tod % 3_600) / 60)),
        "SECOND" => Ok(Value::Int(tod % 60)),
        _ => unreachable!(),
    }
}

/// Evaluates `DATE_FORMAT(dt, fmt)` across common SQL `%` date/time specifiers.
pub fn eval_date_format(dt: &Value, fmt_val: &Value) -> Result<Value, ExecError> {
    if matches!(dt, Value::Null) || matches!(fmt_val, Value::Null) {
        return Ok(Value::Null);
    }
    let Value::Text(fmt) = fmt_val else {
        return Err(ExecError::TypeError(
            "DATE_FORMAT pattern must be TEXT".into(),
        ));
    };
    let Some((secs, _)) = value_to_utc_secs_and_flag(dt)? else {
        return Ok(Value::Null);
    };
    const MONTHS_FULL: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    const MONTHS_ABBR: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const DAYS_FULL: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const DAYS_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hour = tod / 3_600;
    let min = (tod % 3_600) / 60;
    let sec = tod % 60;
    let dow = (days + 4).rem_euclid(7) as usize; // 0 = Sunday
    let h12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    let ampm = if hour < 12 { "AM" } else { "PM" };

    let mut out = String::with_capacity(fmt.len() + 8);
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            'Y' => out.push_str(&format!("{y:04}")),
            'y' => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            'm' => out.push_str(&format!("{m:02}")),
            'c' => out.push_str(&m.to_string()),
            'M' => out.push_str(MONTHS_FULL.get((m - 1) as usize).copied().unwrap_or("")),
            'b' => out.push_str(MONTHS_ABBR.get((m - 1) as usize).copied().unwrap_or("")),
            'd' => out.push_str(&format!("{d:02}")),
            'e' => out.push_str(&d.to_string()),
            'H' => out.push_str(&format!("{hour:02}")),
            'k' => out.push_str(&hour.to_string()),
            'h' | 'I' => out.push_str(&format!("{h12:02}")),
            'l' => out.push_str(&h12.to_string()),
            'i' => out.push_str(&format!("{min:02}")),
            's' | 'S' => out.push_str(&format!("{sec:02}")),
            'p' => out.push_str(ampm),
            'T' => out.push_str(&format!("{hour:02}:{min:02}:{sec:02}")),
            'r' => out.push_str(&format!("{h12:02}:{min:02}:{sec:02} {ampm}")),
            'W' => out.push_str(DAYS_FULL[dow]),
            'a' => out.push_str(DAYS_ABBR[dow]),
            'w' => out.push_str(&dow.to_string()),
            '%' => out.push('%'),
            other => out.push(other),
        }
    }
    Ok(Value::Text(out))
}

/// Evaluates `MD5(val)` returning a 32-character lowercase hex digest (RFC 1321, `#![forbid(unsafe_code)]`).
pub fn eval_md5(val: &Value) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    let tmp;
    let data: &[u8] = match val {
        Value::Blob(b) => b.as_slice(),
        Value::Text(s) => s.as_bytes(),
        other => {
            tmp = crate::expr::value_to_string(other);
            tmp.as_bytes()
        }
    };
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            let off = i * 4;
            *w = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(32);
    for &byte in &digest {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(Value::Text(hex))
}

/// Evaluates `CRC32(val)` returning unsigned IEEE 802.3 CRC-32 widened to `Value::Int`.
pub fn eval_crc32(val: &Value) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    let tmp;
    let data: &[u8] = match val {
        Value::Blob(b) => b.as_slice(),
        Value::Text(s) => s.as_bytes(),
        other => {
            tmp = crate::expr::value_to_string(other);
            tmp.as_bytes()
        }
    };
    let crc = dinkydb_hw::crc32_ieee(data);
    Ok(Value::Int(i64::from(crc)))
}

#[derive(Debug, Clone, Copy)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn navigate_json<'a: 'doc, 'doc>(
    root: ValueRef<'a, 'doc>,
    key_or_path: &Value,
) -> Option<ValueRef<'a, 'doc>> {
    match key_or_path {
        Value::Int(idx) => {
            if root.kind() != ValueKind::Array {
                return None;
            }
            let i = usize::try_from(*idx).ok()?;
            root.index(i)
        }
        Value::Text(raw_path) => {
            if raw_path == "$" {
                return Some(root);
            }
            if raw_path.is_empty() {
                return (root.kind() == ValueKind::Object)
                    .then(|| root.get(""))
                    .flatten();
            }

            let (had_root_prefix, rest) = if let Some(stripped) = raw_path.strip_prefix("$.") {
                (true, stripped)
            } else if raw_path.starts_with("$[") {
                (true, &raw_path[1..])
            } else {
                (false, raw_path.as_str())
            };

            // Check direct key hit first for unprefixed object lookups so keys containing
            // literal dots still resolve cleanly before falling back to path splitting.
            if !had_root_prefix && root.kind() == ValueKind::Object {
                if let Some(direct) = root.get(rest) {
                    return Some(direct);
                }
            }

            let segments = parse_path_segments(rest)?;
            let mut curr = root;
            for seg in segments {
                match seg {
                    PathSeg::Key(k) => match curr.kind() {
                        ValueKind::Object => curr = curr.get(k)?,
                        ValueKind::Array => {
                            let i = k.parse::<usize>().ok()?;
                            curr = curr.index(i)?;
                        }
                        _ => return None,
                    },
                    PathSeg::Index(i) => {
                        if curr.kind() != ValueKind::Array {
                            return None;
                        }
                        curr = curr.index(i)?;
                    }
                }
            }
            Some(curr)
        }
        _ => None,
    }
}

/// Parses dot-separated and bracket-indexed JSON paths such as `user.plan`, `items[0].name`,
/// `[0][1]`, or `0`.
fn parse_path_segments(path: &str) -> Option<Vec<PathSeg<'_>>> {
    if path.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let bytes = path.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            continue;
        }
        if bytes[i] == b'[' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b']' {
                end += 1;
            }
            if end >= bytes.len() || end == start {
                return None;
            }
            let idx = path[start..end].parse::<usize>().ok()?;
            out.push(PathSeg::Index(idx));
            i = end + 1;
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                i += 1;
            }
            let key = &path[start..i];
            if key.is_empty() {
                return None;
            }
            out.push(PathSeg::Key(key));
        }
    }

    (!out.is_empty()).then_some(out)
}

fn json_value_to_sql(node: &ValueRef<'_, '_>) -> Value {
    match node.kind() {
        ValueKind::Null => Value::Null,
        ValueKind::Bool => Value::Bool(node.as_bool().unwrap_or(false)),
        ValueKind::String => Value::Text(node.as_str().unwrap_or("").to_string()),
        ValueKind::Number => match node.as_number() {
            Some(ParsedNumber::Int(i)) => Value::Int(i),
            Some(ParsedNumber::Uint(u)) => match i64::try_from(u) {
                Ok(i) => Value::Int(i),
                Err(_) => Value::Float(u as f64),
            },
            Some(ParsedNumber::Float(f)) => Value::Float(f),
            None => Value::Null,
        },
        ValueKind::Object | ValueKind::Array => Value::Text(node.to_json(false)),
    }
}

fn json_value_contains(doc: &ValueRef<'_, '_>, probe: &ValueRef<'_, '_>, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match (doc.kind(), probe.kind()) {
        (ValueKind::Null, ValueKind::Null) => true,
        (ValueKind::Bool, ValueKind::Bool) => doc.as_bool() == probe.as_bool(),
        (ValueKind::String, ValueKind::String) => doc.as_str() == probe.as_str(),
        (ValueKind::Number, ValueKind::Number) => doc.structural_eq(probe),
        (ValueKind::Object, ValueKind::Object) => {
            for (k, pv) in probe.entries() {
                match doc.get(k) {
                    Some(dv) if json_value_contains(&dv, &pv, depth + 1) => {}
                    _ => return false,
                }
            }
            true
        }
        (ValueKind::Array, ValueKind::Array) => {
            for pv in probe.elements() {
                if !doc
                    .elements()
                    .any(|dv| json_value_contains(&dv, &pv, depth + 1))
                {
                    return false;
                }
            }
            true
        }
        (
            ValueKind::Array,
            ValueKind::Null | ValueKind::Bool | ValueKind::String | ValueKind::Number,
        ) => doc
            .elements()
            .any(|dv| json_value_contains(&dv, probe, depth + 1)),
        _ => false,
    }
}

/// Parses a vector argument from either packed little-endian `f32` [`Value::Blob`] or a JSON
/// float array [`Value::Text`] literal (e.g. `'[1.0, 0.5, -0.25]'`).
pub fn parse_vector_arg(val: &Value) -> Result<Vec<f32>, ExecError> {
    match val {
        Value::Blob(_) => decode_vector_value(val)
            .map_err(|e| ExecError::TypeError(format!("invalid vector BLOB: {e}"))),
        Value::Text(s) => {
            let doc = Document::parse_with_options(s, strict_json_opts())
                .map_err(|e| ExecError::TypeError(format!("invalid vector JSON literal: {e}")))?;
            let root = doc.root();
            if root.kind() != ValueKind::Array {
                return Err(ExecError::TypeError(
                    "vector TEXT literal must be a JSON array of numbers".into(),
                ));
            }
            let mut out = Vec::with_capacity(root.len());
            for elem in root.elements() {
                if elem.kind() != ValueKind::Number {
                    return Err(ExecError::TypeError(
                        "vector JSON array elements must be finite numbers".into(),
                    ));
                }
                let f = elem.as_f64().ok_or_else(|| {
                    ExecError::TypeError("vector JSON element is not a valid number".into())
                })?;
                let v = f as f32;
                if !f.is_finite() || !v.is_finite() {
                    return Err(ExecError::TypeError(
                        "vector JSON array elements must be finite numbers".into(),
                    ));
                }
                out.push(v);
            }
            Ok(out)
        }
        other => Err(ExecError::TypeError(format!(
            "expected vector BLOB or JSON array TEXT, got {}",
            value_type_name(other)
        ))),
    }
}

type VectorPair = (Vec<f32>, Vec<f32>);

fn parse_vector_pair(name: &str, a: &Value, b: &Value) -> Result<Option<VectorPair>, ExecError> {
    if matches!(a, Value::Null) || matches!(b, Value::Null) {
        return Ok(None);
    }
    let va = parse_vector_arg(a)?;
    let vb = parse_vector_arg(b)?;
    if va.len() != vb.len() {
        return Err(ExecError::TypeError(format!(
            "{name}: vector dimension mismatch ({} vs {})",
            va.len(),
            vb.len()
        )));
    }
    Ok(Some((va, vb)))
}

/// Evaluates `vec_cosine(a, b)` using exact cosine similarity.
pub fn eval_vec_cosine(a: &Value, b: &Value) -> Result<Value, ExecError> {
    let Some((va, vb)) = parse_vector_pair("VEC_COSINE", a, b)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Float(exact_cosine(&va, &vb) as f64))
}

/// Evaluates `vec_l2(a, b)` using exact Euclidean distance.
pub fn eval_vec_l2(a: &Value, b: &Value) -> Result<Value, ExecError> {
    let Some((va, vb)) = parse_vector_pair("VEC_L2", a, b)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Float((exact_l2_sq(&va, &vb) as f64).sqrt()))
}

/// Evaluates `vec_l2_sq(a, b)` using exact squared Euclidean distance.
pub fn eval_vec_l2_sq(a: &Value, b: &Value) -> Result<Value, ExecError> {
    let Some((va, vb)) = parse_vector_pair("VEC_L2_SQ", a, b)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Float(exact_l2_sq(&va, &vb) as f64))
}

/// Evaluates `vec_dot(a, b)` using runtime-dispatched SIMD inner product (`gtfo-hw`).
pub fn eval_vec_dot(a: &Value, b: &Value) -> Result<Value, ExecError> {
    let Some((va, vb)) = parse_vector_pair("VEC_DOT", a, b)? else {
        return Ok(Value::Null);
    };
    Ok(Value::Float(f64::from(dinkydb_hw::dot_f32(&va, &vb))))
}

/// Evaluates `vec_dims(v)` returning the vector dimensionality as `Value::Int`.
pub fn eval_vec_dims(v: &Value) -> Result<Value, ExecError> {
    if matches!(v, Value::Null) {
        return Ok(Value::Null);
    }
    let va = parse_vector_arg(v)?;
    Ok(Value::Int(va.len() as i64))
}

/// Evaluates `bm25_match(text, query)` using `dinkydb_search::bm25::tokenize` and standard
/// BM25 TF + length normalization (`k1 = 1.2`, `b = 0.75`, `avgdl = 20.0`).
pub fn eval_bm25_match(text: &Value, query: &Value) -> Result<Value, ExecError> {
    if matches!(text, Value::Null) || matches!(query, Value::Null) {
        return Ok(Value::Null);
    }
    let Value::Text(doc_text) = text else {
        return Err(ExecError::TypeError(format!(
            "BM25_MATCH arg 1 expects TEXT, got {}",
            value_type_name(text)
        )));
    };
    let Value::Text(query_text) = query else {
        return Err(ExecError::TypeError(format!(
            "BM25_MATCH arg 2 expects TEXT, got {}",
            value_type_name(query)
        )));
    };

    let doc_tokens = tokenize(doc_text, true);
    let query_tokens = tokenize(query_text, true);
    if doc_tokens.is_empty() || query_tokens.is_empty() {
        return Ok(Value::Float(0.0));
    }

    let dl = doc_tokens.len() as f64;
    let mut tf_map: HashMap<&str, usize> = HashMap::with_capacity(doc_tokens.len());
    for tok in &doc_tokens {
        *tf_map.entry(tok.as_str()).or_insert(0) += 1;
    }

    let mut seen_query: HashSet<&str> = HashSet::with_capacity(query_tokens.len());
    let length_norm = BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / BM25_AVGDL));
    let mut score = 0.0_f64;

    for qt in &query_tokens {
        if !seen_query.insert(qt.as_str()) {
            continue;
        }
        if let Some(&count) = tf_map.get(qt.as_str()) {
            let tf = count as f64;
            score += (tf * (BM25_K1 + 1.0)) / (tf + length_norm);
        }
    }

    Ok(Value::Float(score))
}
