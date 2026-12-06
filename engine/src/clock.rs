//! Logical clock over whole UTC seconds. No wall-clock reads anywhere in the engine.

use crate::error::{Error, Result, fail};

const SECS_PER_DAY: i64 = 86_400;

/// Parse `YYYY-MM-DDTHH:MM:SSZ` into seconds since the Unix epoch.
// Fields are range-checked to four-digit years first, so no step can overflow i64.
#[allow(clippy::arithmetic_side_effects)]
pub fn parse(text: &str) -> Result<i64> {
    let bytes = text.as_bytes();
    let shape_ok = bytes.len() == 20
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':')
        && bytes.get(19) == Some(&b'Z');
    if !shape_ok {
        return fail("time_invalid", text);
    }
    let field = |from: usize, to: usize| -> Result<i64> {
        text.get(from..to)
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| Error::new("time_invalid", text.to_owned()))
    };
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    let in_range = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !in_range {
        return fail("time_invalid", text);
    }
    let days = days_from_civil(year, month, day);
    Ok(days * SECS_PER_DAY + hour * 3600 + minute * 60 + second)
}

/// Format seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
#[allow(clippy::arithmetic_side_effects)]
pub fn format(secs: i64) -> String {
    let days = secs.div_euclid(SECS_PER_DAY);
    let rem = secs.rem_euclid(SECS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// Howard Hinnant's days_from_civil / civil_from_days, valid for the proleptic Gregorian
// calendar over the years this engine accepts (0000-9999).
#[allow(clippy::arithmetic_side_effects)]
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[allow(clippy::arithmetic_side_effects)]
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_known_instants() {
        for text in [
            "1970-01-01T00:00:00Z",
            "2026-12-06T03:00:04Z",
            "2030-01-01T00:00:00Z",
        ] {
            assert_eq!(format(parse(text).unwrap()), text);
        }
        assert_eq!(parse("1970-01-02T00:00:01Z").unwrap(), 86_401);
    }

    #[test]
    fn rejects_malformed_times() {
        for text in [
            "2026-13-01T00:00:00Z",
            "2026-12-06 03:00:04Z",
            "2026-12-06T03:00:04+01",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
