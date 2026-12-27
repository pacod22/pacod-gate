//! Local time.

/// How many seconds local time is ahead of UTC at a moment, given in seconds since 1970. 0 if the
/// system does not know.
pub fn offset(moment: i64) -> i64 {
    // SAFETY: tm consists of numbers and a pointer, for all of which zero is a valid value.
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: Both pointers are valid for the call, and the result is written only to `local`.
    let result = unsafe { libc::localtime_r(&raw const moment, &raw mut local) };
    if result.is_null() { 0 } else { local.tm_gmtoff }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_offset_is_plausible_and_never_fails() {
        for moment in [0, 1_798_372_800, i64::MIN, i64::MAX] {
            assert!(super::offset(moment).abs() <= 26 * 3600, "{moment}");
        }
    }
}
