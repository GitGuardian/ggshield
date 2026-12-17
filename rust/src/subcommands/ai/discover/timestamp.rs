//! The times that the agents write in their transcripts, read as Python's
//! `datetime.fromisoformat` reads them.

use chrono::{DateTime, Datelike, Days, FixedOffset, NaiveDate, NaiveTime, TimeZone, Weekday};

/// The number of seconds in a day, which an offset must stay below.
const SECONDS_PER_DAY: i32 = 86_400;

/// The time of `text`, in the ISO 8601 forms that Python's
/// `datetime.fromisoformat` accepts after `Z` is replaced with `+00:00`: a date
/// alone, a calendar or week date, any one character between date and time, a
/// time down to the hour, a fraction after a dot or a comma, and an offset with
/// or without colons. A time without offset is in UTC. Digits of a fraction
/// beyond microseconds are dropped.
pub fn parse_timestamp(text: &str) -> Option<DateTime<FixedOffset>> {
    let text = text.replace('Z', "+00:00");
    if text.chars().count() < 7 {
        return None;
    }
    let bytes = text.as_bytes();
    let date_length = date_length(bytes)?;
    let date = parse_date(bytes.get(..date_length)?)?;
    let (clock, offset) = match bytes.get(date_length + 1..) {
        Some(time) if !time.is_empty() => parse_time(time)?,
        _ => (Clock::default(), 0),
    };
    let (date, hour) = if clock.hour == 24 {
        if clock.minute != 0 || clock.second != 0 || clock.microsecond != 0 {
            return None;
        }
        (date.checked_add_days(Days::new(1))?, 0)
    } else {
        (date, clock.hour)
    };
    let time = NaiveTime::from_hms_micro_opt(hour, clock.minute, clock.second, clock.microsecond)?;
    if !(1..=9999).contains(&date.year()) {
        return None;
    }
    FixedOffset::east_opt(offset)?
        .from_local_datetime(&date.and_time(time))
        .single()
}

/// The length of the date at the start of `text`, before the character that
/// separates it from the time, as Python finds it.
///
/// Panics if `text` is shorter than 7 bytes.
fn date_length(text: &[u8]) -> Option<usize> {
    let length = text.len();
    if length == 7 {
        return Some(7);
    }
    if text[4] == b'-' {
        if text[5] != b'W' {
            return Some(10);
        }
        if length > 8 && text[8] == b'-' {
            if length == 9 {
                return None;
            }
            if length > 10 && text[10].is_ascii_digit() {
                return Some(8);
            }
            return Some(10);
        }
        return Some(8);
    }
    if text[4] != b'W' {
        return Some(8);
    }
    let digits_end = 7 + text[7..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits_end < 9 {
        Some(digits_end)
    } else if digits_end % 2 == 0 {
        Some(7)
    } else {
        Some(8)
    }
}

/// The date of `text`: `YYYY-MM-DD`, `YYYYMMDD`, or a week date `YYYY-Www`,
/// `YYYY-Www-D`, `YYYYWww` or `YYYYWwwD`.
fn parse_date(text: &[u8]) -> Option<NaiveDate> {
    let mut reader = Reader::new(text, text.len());
    let year = i32::try_from(reader.digits(4)?).ok()?;
    if year < 1 {
        return None;
    }
    let dashed = reader.next_is(b'-');
    if reader.next_is(b'W') {
        let week = reader.digits(2)?;
        let day = if reader.at_end() {
            1
        } else {
            if dashed && !reader.next_is(b'-') {
                return None;
            }
            reader.digits(1)?
        };
        let weekday = Weekday::try_from(u8::try_from(day.checked_sub(1)?).ok()?).ok()?;
        return NaiveDate::from_isoywd_opt(year, week, weekday);
    }
    let month = reader.digits(2)?;
    if dashed && !reader.next_is(b'-') {
        return None;
    }
    let day = reader.digits(2)?;
    NaiveDate::from_ymd_opt(year, month, day)
}

/// The clock time and the offset in seconds of the time part `text`. The
/// offset starts at the first `+` or `-`.
fn parse_time(text: &[u8]) -> Option<(Clock, i32)> {
    let offset_start = text
        .iter()
        .position(|byte| matches!(byte, b'+' | b'-'))
        .unwrap_or(text.len());
    let time = parse_clock(text, 0, offset_start)?;
    if offset_start == text.len() {
        return if time.trailing {
            None
        } else {
            Some((time.clock, 0))
        };
    }
    let ParsedClock {
        clock: offset,
        trailing,
    } = parse_clock(text, offset_start + 1, text.len())?;
    if trailing {
        return None;
    }
    let seconds = i32::try_from(offset.hour * 3600 + offset.minute * 60 + offset.second).ok()?;
    if seconds >= SECONDS_PER_DAY {
        return None;
    }
    let sign = if text[offset_start] == b'-' { -1 } else { 1 };
    Some((time.clock, sign * seconds))
}

/// The parts of a clock time, unchecked.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Clock {
    hour: u32,
    minute: u32,
    second: u32,
    microsecond: u32,
}

/// A clock time read from a text.
struct ParsedClock {
    clock: Clock,
    /// Whether a character other than the end of the text follows the clock.
    trailing: bool,
}

/// The clock time `HH[:MM[:SS[.ffffff]]]`, or `HHMMSS` without colons, in
/// `text` from `start` to `end`. A comma can replace the dot.
fn parse_clock(text: &[u8], start: usize, end: usize) -> Option<ParsedClock> {
    let mut reader = Reader::new(text, end);
    reader.position = start;
    let mut parts = [0; 3];
    let mut colons = false;
    for (index, part) in parts.iter_mut().enumerate() {
        *part = reader.digits(2)?;
        let separator = reader.byte();
        reader.position += 1;
        if index == 0 {
            colons = separator == b':';
        }
        if reader.position >= end {
            let [hour, minute, second] = parts;
            let clock = Clock {
                hour,
                minute,
                second,
                microsecond: 0,
            };
            return Some(ParsedClock {
                clock,
                trailing: separator != 0,
            });
        }
        if colons && separator == b':' {
            continue;
        }
        if separator == b'.' || separator == b',' {
            break;
        }
        if colons {
            return None;
        }
        reader.position -= 1;
    }
    let [hour, minute, second] = parts;
    let count = (end - reader.position).min(6);
    let fraction = reader.digits(count)?;
    let microsecond = fraction * 10u32.pow(u32::try_from(6 - count).ok()?);
    while reader.byte().is_ascii_digit() {
        reader.position += 1;
    }
    let clock = Clock {
        hour,
        minute,
        second,
        microsecond,
    };
    Some(ParsedClock {
        clock,
        trailing: reader.byte() != 0,
    })
}

/// A position in a text, which reads as a zero byte past the end of the text.
struct Reader<'text> {
    text: &'text [u8],
    end: usize,
    position: usize,
}

impl<'text> Reader<'text> {
    fn new(text: &'text [u8], end: usize) -> Self {
        Self {
            text,
            end,
            position: 0,
        }
    }

    /// The byte at the position, or zero past the end of the text.
    fn byte(&self) -> u8 {
        self.text.get(self.position).copied().unwrap_or(0)
    }

    fn at_end(&self) -> bool {
        self.position >= self.end
    }

    /// Moves past `expected` if it is the byte at the position.
    fn next_is(&mut self, expected: u8) -> bool {
        let found = self.byte() == expected;
        if found {
            self.position += 1;
        }
        found
    }

    /// The number written by the `count` ASCII digits at the position.
    fn digits(&mut self, count: usize) -> Option<u32> {
        let mut number = 0;
        for _ in 0..count {
            let byte = self.byte();
            if !byte.is_ascii_digit() {
                return None;
            }
            number = number * 10 + u32::from(byte - b'0');
            self.position += 1;
        }
        Some(number)
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN times in the forms that Python's `fromisoformat` accepts or
    /// refuses
    /// WHEN they are parsed
    /// THEN each accepted form gives its time in RFC 3339, and a refused one
    /// gives none.
    #[parameterized(
        naive = { "2026-01-02T03:04:05", Some("2026-01-02T03:04:05+00:00") },
        zulu_fraction = { "2026-01-02T03:04:05.123Z", Some("2026-01-02T03:04:05.123+00:00") },
        date_only = { "2026-01-02", Some("2026-01-02T00:00:00+00:00") },
        basic = { "20260102T030405+0100", Some("2026-01-02T03:04:05+01:00") },
        space_and_hour = { "2026-01-02 03-02", Some("2026-01-02T03:00:00-02:00") },
        comma_fraction = { "2026-01-02T03:04:05,1234567", Some("2026-01-02T03:04:05.123456+00:00") },
        week_date = { "2026-W01-5", Some("2026-01-02T00:00:00+00:00") },
        hour_24 = { "2026-01-02T24:00", Some("2026-01-03T00:00:00+00:00") },
        mixed_separators = { "2026-01-02T03:0405", None },
        too_short = { "2026", None },
        offset_of_a_day = { "2026-01-02T03:04+24:00", None },
    )]
    fn parses_timestamps(text: &str, expected: Option<&str>) {
        let expected =
            expected.map(|expected| DateTime::parse_from_rfc3339(expected).expect("a time"));

        assert_eq!(parse_timestamp(text), expected);
    }
}
