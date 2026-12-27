//! When the next update is due.
#![forbid(unsafe_code)]

use std::fs;

use pacod_gate_control::{Actor, Store, Updater};

const BY: Actor = Actor::Schedule;
const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
/// Sunday, 27 December 2026, 12:00 UTC.
const NOON: i64 = 1_798_372_800;

#[test]
fn updates_are_planned_made_up_for_and_repeated() {
    let place = std::env::temp_dir().join(format!("pacod-gate-schedule-{}", std::process::id()));
    fs::create_dir(&place).expect("a new directory");
    fs::create_dir(place.join("lists")).expect("created");
    fs::write(place.join("lists/a"), "||a.example^\n").expect("written");
    let store = Store::new(&place);
    let config = |when: &str| {
        format!(
            "[updates]\nlists = \"{when}\"\n[[upstream]]\nurl = \"udp://192.0.2.1\"\n[[list]]\nname = \"a\"\nurl = \"https://a.example\"\naction = \"block\"\n"
        )
    };
    store.apply(&config("daily 03:00"), &BY).expect("applied");
    let updater = Updater::new(&store, "unused");
    let after = |last: i64, failures: u32, now: i64, random: u64| {
        let text = format!("{{\"last\":{last},\"failures\":{failures}}}");
        fs::write(place.join("lists/attempts.json"), text).expect("written");
        updater.next(now, random).expect("readable")
    };
    // The time zone of this computer moves the planned moment, but never by more than a day.
    assert_eq!(after(NOON - 2 * DAY, 0, NOON, 0), Some(0), "missed while the program was not running");
    assert_eq!(after(0, 0, NOON, 0), Some(0), "never done");
    assert_eq!(after(NOON + DAY, 0, NOON, 0), Some(0), "the clock was wrong");
    assert!(after(NOON - 60, 0, NOON, 0).is_some_and(|wait| wait > 0), "done just now");
    // The random delay is at most an hour.
    let due = (0..24).map(|hour| NOON + hour * HOUR).find(|now| after(NOON - 1, 0, *now, 3599) != Some(HOUR));
    let due = due.expect("planned once a day");
    assert!(after(NOON - 1, 0, due, 3599).is_some_and(|wait| (0..=HOUR).contains(&wait)));
    // After failures: 15 minutes, half an hour, and at most six hours.
    assert_eq!(after(NOON, 1, NOON, 0), Some(HOUR / 4));
    assert_eq!(after(NOON, 2, NOON, 0), Some(HOUR / 2));
    assert_eq!(after(NOON, 40, NOON, 0), Some(6 * HOUR));
    assert_eq!(after(NOON - HOUR, 1, NOON, 0), Some(0));

    store.apply(&config("off"), &BY).expect("applied");
    assert_eq!(after(0, 0, NOON, 0), None);
    fs::remove_dir_all(&place).expect("removed");
}
