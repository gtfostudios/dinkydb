//! Lightweight UTC civil-calendar formatting/parsing helpers avoiding `dinkydb-exec` linkage.

/// Parses either an ISO-8601 date/datetime string or a signed Unix epoch integer string into UTC seconds.
pub(crate) fn parse_timestamp_value_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    parse_iso_datetime_secs(trimmed).or_else(|| trimmed.parse::<i64>().ok())
}

/// Formats UTC Unix epoch seconds as `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`.
pub(crate) fn format_unix_utc(secs: i64, include_time: bool) -> String {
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

fn parse_iso_datetime_secs(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = raw[0..4].parse().ok()?;
    let month: i64 = raw[5..7].parse().ok()?;
    let day: i64 = raw[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if bytes.len() == 10 {
        return Some(days * 86_400);
    }
    if bytes[10] != b' ' && bytes[10] != b'T' && bytes[10] != b't' {
        return None;
    }
    if bytes.len() < 19 || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hour: i64 = raw[11..13].parse().ok()?;
    let min: i64 = raw[14..16].parse().ok()?;
    let sec: i64 = raw[17..19].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let mut rest = &raw[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        rest = &after_dot[digits..];
    }
    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 6 {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let tzh: i64 = rest[1..3].parse().ok()?;
        let tzm: i64 = if rest.as_bytes()[3] == b':' {
            rest[4..6].parse().ok()?
        } else {
            rest[3..5].parse().ok()?
        };
        sign * (tzh * 3_600 + tzm * 60)
    } else {
        return None;
    };
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs)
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
