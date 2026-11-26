//! Local calendar presentation of canonical Unix-millisecond alert timestamps.
//!
//! This is display-only: canonical timestamps and JSON remain epoch-based.

use time::{OffsetDateTime, UtcOffset};

const UNAVAILABLE: &str = "local date/time unavailable; use Unix ms";

fn local_at(unix_ms: u64) -> Option<OffsetDateTime> {
    let utc = OffsetDateTime::from_unix_timestamp_nanos(i128::from(unix_ms) * 1_000_000).ok()?;
    let offset = UtcOffset::local_offset_at(utc).ok()?;
    utc.checked_to_offset(offset)
}

fn offset_label(offset: UtcOffset) -> String {
    let seconds = offset.whole_seconds();
    let absolute = seconds.unsigned_abs();
    let sign = if seconds < 0 { '-' } else { '+' };
    let hours = absolute / 3_600;
    let minutes = absolute / 60 % 60;
    let remainder = absolute % 60;
    if remainder == 0 {
        format!("{sign}{hours:02}:{minutes:02}")
    } else {
        format!("{sign}{hours:02}:{minutes:02}:{remainder:02}")
    }
}

fn full_at(local: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {} (local)",
        local.year(),
        u8::from(local.month()),
        local.day(),
        local.hour(),
        local.minute(),
        local.second(),
        local.millisecond(),
        offset_label(local.offset())
    )
}

fn minute_at(local: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        local.year(),
        u8::from(local.month()),
        local.day(),
        local.hour(),
        local.minute()
    )
}

fn inbox_minute_at(local: OffsetDateTime, current_local_year: Option<i32>) -> String {
    if current_local_year == Some(local.year()) {
        format!(
            "{:02}-{:02} {:02}:{:02}",
            u8::from(local.month()),
            local.day(),
            local.hour(),
            local.minute()
        )
    } else {
        minute_at(local)
    }
}

/// Render the timestamp in the terminal host's local time zone and show its
/// offset so repeated DST-hour timestamps are distinguishable.
pub(crate) fn local_datetime(unix_ms: u64) -> String {
    local_at(unix_ms).map_or_else(|| UNAVAILABLE.to_owned(), full_at)
}

/// Inbox rows omit the year only for events in this terminal's current local
/// year. Older years keep an explicit year; preview and detail always show it.
pub(crate) fn local_inbox_minute(unix_ms: u64) -> String {
    let Some(local) = local_at(unix_ms) else {
        return UNAVAILABLE.to_owned();
    };
    let now = OffsetDateTime::now_utc();
    let current_local_year = UtcOffset::local_offset_at(now)
        .ok()
        .map(|offset| now.to_offset(offset).year());
    inbox_minute_at(local, current_local_year)
}

#[cfg(test)]
mod tests {
    use super::{
        full_at, inbox_minute_at, local_at, local_datetime, local_inbox_minute, minute_at,
        offset_label,
    };
    use time::{OffsetDateTime, UtcOffset};

    #[test]
    fn formats_local_calendar_with_explicit_offset_and_milliseconds() {
        let utc = OffsetDateTime::from_unix_timestamp_nanos(1_709_208_000_123_000_000)
            .expect("valid leap-day fixture");
        let chicago_winter = utc.to_offset(UtcOffset::from_hms(-6, 0, 0).expect("valid offset"));
        assert_eq!(
            full_at(chicago_winter),
            "2024-02-29 06:00:00.123 -06:00 (local)"
        );
        assert_eq!(minute_at(chicago_winter), "2024-02-29 06:00");
        assert_eq!(inbox_minute_at(chicago_winter, Some(2024)), "02-29 06:00");
        assert_eq!(
            inbox_minute_at(chicago_winter, Some(2025)),
            "2024-02-29 06:00"
        );
        let nepal = utc.to_offset(UtcOffset::from_hms(5, 45, 0).expect("valid offset"));
        assert_eq!(full_at(nepal), "2024-02-29 17:45:00.123 +05:45 (local)");
        assert_eq!(
            offset_label(UtcOffset::from_hms(0, 0, 1).expect("valid offset")),
            "+00:00:01"
        );
    }

    #[test]
    fn local_zone_is_used_without_mutating_epoch_time() {
        let timestamp = 1_709_208_000_123;
        let rendered = local_at(timestamp).expect("test host has a local time zone");
        assert_eq!(
            rendered.unix_timestamp_nanos(),
            i128::from(timestamp) * 1_000_000
        );
        assert_eq!(local_datetime(timestamp), full_at(rendered));
    }

    #[test]
    fn far_future_does_not_become_a_fabricated_calendar_date() {
        assert_eq!(local_datetime(u64::MAX), super::UNAVAILABLE);
        assert_eq!(local_inbox_minute(u64::MAX), super::UNAVAILABLE);
    }

    #[test]
    fn chicago_dst_fold_keeps_distinct_offsets_when_configured() {
        if std::env::var("TZ").ok().as_deref() != Some("America/Chicago") {
            return;
        }
        assert_eq!(
            local_datetime(1_730_615_400_000),
            "2024-11-03 01:30:00.000 -05:00 (local)"
        );
        assert_eq!(
            local_datetime(1_730_619_000_000),
            "2024-11-03 01:30:00.000 -06:00 (local)"
        );
    }
}
