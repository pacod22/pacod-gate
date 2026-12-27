//! What receivers are told: messages, and the moments at which problems begin and end.

use pacod_gate_config::Severity;
use serde::{Deserialize, Serialize};

/// Seconds that a problem must last until somebody is told, so that a restart is no alert.
const BEGIN: i64 = 10;
/// Seconds without the problem until it counts as over.
const END: i64 = 30;

/// Something that is wrong at the moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Condition {
    /// What kind of problem, for programs. Never changes between versions.
    pub kind: &'static str,
    /// What it is about, if there can be several of the kind.
    pub subject: String,
    /// How important it is.
    pub level: Severity,
    /// The same for people. May change while the problem lasts.
    pub text: String,
    /// Only the DNS process knows about it.
    pub from_dns: bool,
}

/// What a message is about.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Event {
    /// A problem has begun.
    Problem,
    /// It is over.
    Resolved,
    /// Something happened once.
    Event,
    /// A line of the query log.
    Query,
    /// An entry of the audit log.
    Audit,
    /// Somebody wants to know whether messages arrive.
    Test,
}

/// A message to a receiver.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Message {
    /// Milliseconds since 1970.
    pub time: i64,
    /// Beginning or end of a problem, or something else.
    pub event: Event,
    /// How important it is.
    pub level: Severity,
    /// What kind of problem, for programs.
    pub kind: String,
    /// What it is about; can be empty.
    pub subject: String,
    /// The same for people.
    pub text: String,
}

/// A problem that receivers know about.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct Open {
    kind: String,
    subject: String,
    level: Severity,
    text: String,
    from_dns: bool,
    /// Since when it is not there any more, in seconds since 1970.
    #[serde(default)]
    gone: Option<i64>,
}

/// Remembers which problems receivers know about.
#[derive(Debug, Default)]
pub(crate) struct Tracker {
    open: Vec<Open>,
    /// New ones, and since when they are there.
    waiting: Vec<(String, String, i64)>,
}

impl Tracker {
    /// Goes on with what [`Tracker::known`] returned before a restart.
    pub(crate) fn new(known: Option<serde_json::Value>) -> Tracker {
        let open = known.and_then(|known| serde_json::from_value(known).ok()).unwrap_or_default();
        Tracker { open, waiting: Vec::new() }
    }

    /// What must be remembered across a restart.
    pub(crate) fn known(&self) -> impl Serialize + '_ {
        &self.open
    }

    /// Compares what is wrong now, `now` being in seconds since 1970, with what was wrong before.
    /// If the DNS process does not answer, `dns` is false, and nothing that only it knows is over.
    pub(crate) fn step(&mut self, now: i64, conditions: &[Condition], dns: bool) -> Vec<Message> {
        let mut messages = Vec::new();
        let mut tell = |event, level, kind: &str, subject: &str, text: &str| {
            let (kind, subject, text) = (kind.into(), subject.into(), text.into());
            messages.push(Message { time: now.saturating_mul(1000), event, level, kind, subject, text });
        };
        self.open.retain_mut(|open| {
            let same = |other: &&Condition| other.kind == open.kind && other.subject == open.subject;
            if let Some(condition) = conditions.iter().find(same) {
                open.gone = None;
                open.text.clone_from(&condition.text);
                return true;
            }
            if open.from_dns && !dns {
                open.gone = None;
                return true;
            }
            // A clock that was set back starts the time anew.
            let gone = open.gone.filter(|gone| *gone <= now).unwrap_or(now);
            open.gone = Some(gone);
            let over = now - gone >= END;
            if over {
                tell(Event::Resolved, open.level, &open.kind, &open.subject, &open.text);
            }
            !over
        });
        let mut waiting = Vec::new();
        for condition in conditions {
            if self.open.iter().any(|open| open.kind == condition.kind && open.subject == condition.subject) {
                continue;
            }
            let before =
                self.waiting.iter().find(|(kind, about, _)| *kind == condition.kind && *about == condition.subject);
            let since = before.map(|(.., since)| *since).filter(|since| *since <= now).unwrap_or(now);
            if now - since < BEGIN {
                waiting.push((condition.kind.into(), condition.subject.clone(), since));
                continue;
            }
            tell(Event::Problem, condition.level, condition.kind, &condition.subject, &condition.text);
            self.open.push(Open {
                kind: condition.kind.into(),
                subject: condition.subject.clone(),
                level: condition.level,
                text: condition.text.clone(),
                from_dns: condition.from_dns,
                gone: None,
            });
        }
        self.waiting = waiting;
        messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(subject: &str, text: &str, from_dns: bool) -> Condition {
        Condition { kind: "upstream", subject: subject.into(), level: Severity::Warning, text: text.into(), from_dns }
    }

    fn events(messages: &[Message]) -> Vec<(Event, &str)> {
        messages.iter().map(|message| (message.event, &*message.subject)).collect()
    }

    #[test]
    fn a_problem_is_told_once_and_its_end_too() {
        let mut tracker = Tracker::default();
        assert!(tracker.step(100, &[condition("a", "1 min", true)], true).is_empty());
        // Over before anybody was told.
        assert!(tracker.step(105, &[], true).is_empty());
        assert!(tracker.step(110, &[condition("a", "1 min", true)], true).is_empty());
        let told = tracker.step(120, &[condition("a", "2 min", true)], true);
        assert_eq!(events(&told), [(Event::Problem, "a")]);
        // Another text is not another problem.
        assert!(tracker.step(125, &[condition("a", "3 min", true)], true).is_empty());
        // Gone for a moment.
        assert!(tracker.step(130, &[], true).is_empty());
        assert!(tracker.step(155, &[condition("a", "4 min", true)], true).is_empty());
        assert!(tracker.step(160, &[], true).is_empty());
        let told = tracker.step(190, &[], true);
        assert_eq!(events(&told), [(Event::Resolved, "a")]);
        assert_eq!(told[0].text, "4 min");
        assert!(tracker.step(300, &[], true).is_empty());
    }

    #[test]
    fn problems_of_dns_are_not_over_when_it_stops() {
        let mut tracker = Tracker::default();
        let both = [condition("dns", "", true), condition("control", "", false)];
        tracker.step(0, &both, true);
        assert_eq!(tracker.step(10, &both, true).len(), 2);
        assert!(tracker.step(20, &[], false).is_empty());
        assert_eq!(events(&tracker.step(100, &[], false)), [(Event::Resolved, "control")]);
        assert!(tracker.step(105, &[], true).is_empty());
        assert_eq!(events(&tracker.step(200, &[], true)), [(Event::Resolved, "dns")]);
    }

    #[test]
    fn a_restart_and_a_wrong_clock_repeat_nothing() {
        let mut tracker = Tracker::default();
        tracker.step(1000, &[condition("a", "", true)], true);
        assert_eq!(tracker.step(1010, &[condition("a", "", true)], true).len(), 1);
        let known = serde_json::to_value(tracker.known()).expect("possible");
        let mut tracker = Tracker::new(Some(known));
        assert!(tracker.step(5, &[condition("a", "", true)], true).is_empty());
        assert!(tracker.step(20, &[], true).is_empty());
        assert!(tracker.step(10, &[], true).is_empty());
        assert_eq!(tracker.step(40, &[], true).len(), 1);
        assert!(Tracker::new(Some(serde_json::json!({"x": 1}))).open.is_empty());
    }
}
