//! Moments as text.

/// Year, month, day, hour, minute and second of a moment in seconds since 1970, in the same zone.
pub fn parts(moment: i64) -> [i64; 6] {
    let (days, seconds) = (moment.div_euclid(86_400), moment.rem_euclid(86_400));
    // Days are counted from 1 March of the year 0, so that the leap day is the last day of a year.
    let days = days + 719_468;
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + i64::from(month <= 2);
    [year, month, day, seconds / 3600, seconds / 60 % 60, seconds % 60]
}

/// Milliseconds since 1970 as for example `2026-12-27T08:00:00.000Z`.
pub(crate) fn rfc3339(time: i64) -> String {
    let [year, month, day, hour, minute, second] = parts(time.div_euclid(1000));
    let year = year.clamp(0, 9999);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z", time.rem_euclid(1000))
}
