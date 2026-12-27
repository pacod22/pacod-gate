use crate::{Config, Problem};

const DAY: i64 = 86_400;
const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// When something happens again and again, in local time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Days since a Thursday, the first day of the Unix calendar; `None` for every day.
    weekday: Option<i64>,
    /// Seconds after midnight.
    time: i64,
}

impl Schedule {
    fn parse(text: &str) -> Option<Schedule> {
        let (day, time) = text.split_once(' ')?;
        let weekday = match day {
            "daily" => None,
            _ => Some(DAYS.iter().position(|name| *name == day)? as i64),
        };
        let (hour, minute) = time.split_once(':')?;
        let number = |text: &str, limit| {
            let digits = text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_digit());
            digits.then(|| text.parse::<i64>().ok()).flatten().filter(|number| *number < limit)
        };
        Some(Schedule { weekday, time: number(hour, 24)? * 3600 + number(minute, 60)? * 60 })
    }

    /// The last planned moment that is not after `now`. Both are seconds since 1970. `offset` says
    /// how far local time is ahead at a moment.
    pub fn last(&self, now: i64, offset: impl Fn(i64) -> i64) -> i64 {
        let local = now + offset(now);
        let mut day = local.div_euclid(DAY);
        if local.rem_euclid(DAY) < self.time {
            day -= 1;
        }
        if let Some(weekday) = self.weekday {
            day -= (day - weekday).rem_euclid(7);
        }
        let planned = day * DAY + self.time;
        // The offset of that moment can differ from today's: summer time.
        let moment = planned - offset(planned - offset(now));
        if moment > now { moment - if self.weekday.is_some() { 7 * DAY } else { DAY } } else { moment }
    }
}

impl Config {
    /// When lists are loaded; `None` for never.
    pub fn schedule(&self) -> Result<Option<Schedule>, Problem> {
        if self.updates.lists == "off" {
            return Ok(None);
        }
        let wrong = || Problem::new("updates.lists", "it must look like \"Sun 03:00\", \"daily 03:00\" or \"off\"");
        Schedule::parse(&self.updates.lists).map(Some).ok_or_else(wrong)
    }
}

#[cfg(test)]
mod tests {
    use super::Schedule;

    /// Sunday, 27 December 2026, 12:00 UTC.
    const NOON: i64 = 1_798_372_800;

    #[test]
    fn the_last_planned_moment() {
        let last = |text, now, offset| Schedule::parse(text).expect("correct").last(now, |_| offset);
        assert_eq!(last("Sun 03:00", NOON, 0), NOON - 9 * 3600);
        assert_eq!(last("Sun 12:00", NOON, 0), NOON);
        assert_eq!(last("Sun 12:01", NOON, 0), NOON - 7 * 86_400 + 60);
        assert_eq!(last("Mon 12:00", NOON, 0), NOON - 6 * 86_400);
        assert_eq!(last("daily 13:00", NOON, 0), NOON - 23 * 3600);
        assert_eq!(last("daily 13:00", NOON, 3600), NOON, "one hour ahead");
        // Late on Saturday in New York is Sunday in UTC.
        assert_eq!(last("Sat 23:00", NOON - 8 * 3600, -5 * 3600), NOON - 8 * 3600);
    }

    #[test]
    fn a_change_to_summer_time() {
        // From noon on, clocks are one hour ahead.
        let offset = |moment| if moment >= NOON { 3600 } else { 0 };
        let last = |text, now| Schedule::parse(text).expect("correct").last(now, offset);
        assert_eq!(last("daily 03:00", NOON + 3600), NOON - 9 * 3600);
        assert_eq!(last("daily 14:00", NOON + 3600), NOON + 3600);
    }

    #[test]
    fn wrong_texts() {
        for text in
            ["", "Sun", "Sun 3:00", "Sun 24:00", "Sun 03:60", "sun 03:00", "weekly 03:00", "Sun 03:00 ", "Sun +3:00"]
        {
            assert_eq!(Schedule::parse(text), None, "{text}");
        }
    }
}
