use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn place() -> (Place, Audit) {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pacod-gate-audit-{}-{number}", std::process::id()));
    fs::create_dir(&path).expect("a new directory");
    let audit = Audit::new(&path);
    (Place(path), audit)
}

fn change(about: &str) -> Change {
    Change { action: Action::Apply, about: about.into(), difference: "+a\n".into() }
}

const BY: Actor = Actor::Schedule;

fn problems(audit: &Audit) -> Vec<String> {
    audit.check(None).expect("readable").problems
}

/// A log with five entries in one file.
fn five() -> (Place, Audit, PathBuf) {
    let (place, audit) = place();
    for number in 1..=5 {
        assert_eq!(audit.write(&BY, change(&format!("change {number}"))).expect("written"), number);
    }
    assert_eq!(problems(&audit), [""; 0]);
    let file = audit.files().expect("readable")[0].1.clone();
    (place, audit, file)
}

/// Whatever was done to the files is noticed at once, still after more changes, and until somebody has
/// accepted it.
fn is_noticed(audit: &Audit, what: &str) {
    let found = problems(audit);
    assert!(found.iter().any(|problem| problem.contains(what)), "{what}: {found:?}");
    for _ in 0..3 {
        audit.write(&BY, change("later")).expect("the gateway must stay usable");
        assert!(!problems(audit).is_empty(), "{what}: forgotten");
    }
    let seen = audit.accept(&BY).expect("written");
    assert!(!seen.is_empty());
    assert_eq!(problems(audit), [""; 0], "{what}: accepted");
    audit.write(&BY, change("after that")).expect("written");
    assert_eq!(problems(audit), [""; 0], "{what}: accepted");
}

fn edit(file: &Path, edit: impl FnOnce(Vec<String>) -> Vec<String>) {
    let text = fs::read_to_string(file).expect("text");
    let lines = edit(text.lines().map(String::from).collect());
    fs::write(file, lines.iter().map(|line| format!("{line}\n")).collect::<String>()).expect("written");
}

#[test]
fn every_change_of_the_files_is_noticed() {
    // Each entry changed, and each one removed.
    for number in 0..5 {
        let (_place, audit, file) = five();
        edit(&file, |mut lines| {
            lines[number] = lines[number].replace("change", "chance");
            lines
        });
        let what = if number == 4 { "not the last one" } else { "was changed" };
        is_noticed(&audit, what);
        let (_place, audit, file) = five();
        edit(&file, |mut lines| {
            lines.remove(number);
            lines
        });
        is_noticed(&audit, "missing");
        let (_place, audit, file) = five();
        edit(&file, |mut lines| {
            lines[number] = "{}".into();
            lines
        });
        is_noticed(&audit, "cannot be read");
    }
    let (_place, audit, file) = five();
    edit(&file, |mut lines| {
        lines.swap(1, 2);
        lines
    });
    is_noticed(&audit, "wrong place");
    let (_place, audit, file) = five();
    edit(&file, |mut lines| {
        lines.push(lines[4].clone());
        lines
    });
    is_noticed(&audit, "wrong place");
}

#[test]
fn missing_files_are_noticed() {
    let (_place, audit, file) = five();
    fs::remove_file(&file).expect("removed");
    is_noticed(&audit, "all entries up to 5 are missing");

    let (_place, audit, _) = five();
    fs::remove_file(audit.directory().join("head")).expect("removed");
    is_noticed(&audit, "head");

    let (_place, audit, _) = five();
    fs::write(audit.directory().join("head"), "{").expect("written");
    is_noticed(&audit, "head");

    // An older `head`, as after somebody has brought back an old copy of it.
    let (_place, audit, file) = five();
    let old = parse(fs::read_to_string(&file).expect("text").lines().nth(2).expect("a line").as_bytes());
    let head = Mark { number: 2, hash: old.expect("an entry").previous };
    write_head(&audit.directory(), &head).expect("written");
    is_noticed(&audit, "not the last one");

    // All but the first entry, which alone looks like the very first moment of a new gateway.
    let (place, audit, file) = five();
    fs::create_dir_all(place.0.join("versions/00000001")).expect("a directory");
    edit(&file, |lines| lines[..1].to_vec());
    fs::remove_file(audit.directory().join("head")).expect("removed");
    is_noticed(&audit, "head");

    // Everything, in a gateway that was in use.
    let (place, audit, _) = five();
    fs::remove_dir_all(audit.directory()).expect("removed");
    assert_eq!(problems(&audit), [""; 0], "a new gateway");
    fs::create_dir_all(place.0.join("versions/00000001")).expect("a directory");
    is_noticed(&audit, "the whole audit log is missing");
}

/// Somebody who can calculate everything anew is found only with a copy elsewhere.
#[test]
fn a_noted_entry_proves_what_was_before_it() {
    let (_place, audit, _) = five();
    let Audited { number, hash, .. } = audit.check(None).expect("readable");
    audit.write(&BY, change("later")).expect("written");
    let known = Mark { number, hash };
    assert_eq!(audit.check(Some(&known)).expect("readable").problems, [""; 0]);
    let other = Mark { number, hash: "0".repeat(64) };
    assert!(audit.check(Some(&other)).expect("readable").problems[0].contains("another hash"));
    let other = Mark { number: 99, ..known };
    assert!(audit.check(Some(&other)).expect("readable").problems[0].contains("is missing"));
}

#[test]
fn a_power_failure_is_no_alarm() {
    // The line was written, but not `head`; also for the very first entry, and twice in a row.
    let (_place, audit) = place();
    for number in 1..=4 {
        // The next write brings `head` up to date before it adds a line.
        let Audited { number: before, hash, .. } = audit.check(None).expect("readable");
        audit.write(&BY, change("a")).expect("written");
        if before == 0 {
            fs::remove_file(audit.directory().join("head")).expect("removed");
        } else {
            write_head(&audit.directory(), &Mark { number: before, hash }).expect("written");
        }
        assert_eq!(problems(&audit), [""; 0], "{number}");
        assert_eq!(audit.check(None).expect("readable").number, number);
    }
    // A line that was never finished.
    let (_place, audit, file) = five();
    let mut open = OpenOptions::new().append(true).open(&file).expect("open");
    open.write_all(b"{\"number\":6,\"ti").expect("written");
    assert_eq!(problems(&audit), [""; 0]);
    assert_eq!(audit.write(&BY, change("next")).expect("written"), 7);
    let entries = audit.entries(None, 2).expect("readable");
    assert_eq!((entries[0].entry.action, entries[1].entry.number), (Action::Repaired, 7));
    assert_eq!(problems(&audit), [""; 0]);
    // The same in the first line of a new file, and in the first line of all.
    let (_place, audit, _) = five();
    for (number, content) in [(6, ""), (7, "{\"number\":7,")] {
        fs::write(audit.directory().join(format!("{number:020}.log")), content).expect("written");
        assert_eq!(problems(&audit), [""; 0], "{content}");
        audit.write(&BY, change("next")).expect("written");
        assert_eq!(problems(&audit), [""; 0], "{content}");
    }
    assert_eq!(audit.check(None).expect("readable").number, 8);
    let (_place, audit) = place();
    fs::create_dir_all(audit.directory()).expect("a directory");
    fs::write(audit.directory().join(format!("{:020}.log", 1)), "{\"num").expect("written");
    assert_eq!(problems(&audit), [""; 0]);
    audit.write(&BY, change("first")).expect("written");
    assert_eq!(problems(&audit), [""; 0]);
    // A new file without content.
    let (_place, audit, _) = five();
    audit.write(&BY, change("next")).expect("written");
    audit.write(&BY, change("next")).expect("written");
    fs::write(audit.directory().join(format!("{:020}.log", 8)), "").expect("written");
    assert_eq!(problems(&audit), [""; 0]);
    assert_eq!(audit.write(&BY, change("next")).expect("written"), 8);
    assert_eq!(problems(&audit), [""; 0]);
}

#[test]
fn old_entries_go_and_the_rest_still_fits() {
    let (_place, audit) = place();
    let large = || Change { difference: "+x\n".repeat(LONGEST / 3), ..change("large") };
    // Eight of them fill a file, so this is more than all files can hold.
    let mut last = 0;
    while last < 150 {
        last = audit.write(&BY, large()).expect("written");
    }
    let files = audit.files().expect("readable");
    assert_eq!(files.len(), FILES);
    assert!(files[0].0 > 1);
    let size: u64 = files.iter().map(|(_, path)| fs::metadata(path).expect("a file").len()).sum();
    assert!(size <= FILES as u64 * MAX_FILE);
    assert_eq!(problems(&audit), [""; 0]);
    // But not more than what the log itself says.
    fs::remove_file(&files[0].1).expect("removed");
    is_noticed(&audit, "are missing");
    let old = Mark { number: 1, hash: String::new() };
    assert!(audit.check(Some(&old)).expect("readable").problems[0].contains("too old"));
}

#[test]
fn entries_come_in_parts() {
    let (_place, audit, _) = five();
    let numbers = |found: &[Shown]| found.iter().map(|shown| shown.entry.number).collect::<Vec<_>>();
    assert_eq!(numbers(&audit.entries(None, 2).expect("readable")), [4, 5]);
    assert_eq!(numbers(&audit.entries(Some(4), 2).expect("readable")), [2, 3]);
    assert_eq!(numbers(&audit.entries(Some(2), 9).expect("readable")), [1]);
    assert_eq!(numbers(&audit.after(2, 2).expect("readable").0), [3, 4]);
    assert!(!audit.after(2, 2).expect("readable").1);
    assert!(audit.after(5, 2).expect("readable").0.is_empty());
    let large = || Change { difference: "+x\n".repeat(LONGEST / 3), ..change("large") };
    for _ in 0..60 {
        audit.write(&BY, large()).expect("written");
    }
    let found = audit.entries(None, MAX_ENTRIES).expect("readable");
    let size: usize = found.iter().map(|shown| shown.entry.difference.len()).sum();
    assert!(size <= MAX_ANSWER && found.len() > 10 && found.last().expect("one").entry.number == 65);
    let first = found[0].entry.number;
    assert_eq!(numbers(&found), (first..=65).collect::<Vec<_>>());
}

/// Two processes and several threads can write at the same time.
#[test]
fn nobody_overwrites_the_entry_of_somebody_else() {
    let (_place, audit) = place();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..10 {
                    audit.write(&BY, change("a")).expect("written");
                }
            });
        }
    });
    let checked = audit.check(None).expect("readable");
    assert_eq!((checked.number, checked.problems.len()), (80, 0));
}

#[test]
fn without_an_entry_nothing_happens() {
    let (place, audit) = place();
    fs::create_dir(place.0.join("control")).expect("a directory");
    fs::write(place.0.join("control/audit"), "in the way").expect("written");
    let mut done = false;
    let result: Result<(), String> = audit.change(&BY, change("a"), || {
        done = true;
        Ok(())
    });
    assert!(result.expect_err("refused").contains("nothing was changed") && !done);
    fs::remove_file(place.0.join("control/audit")).expect("removed");
    // The room that an entry has made on a full disk is for the change.
    let reserve = audit.directory().join("reserve");
    audit.write(&BY, change("a")).expect("written");
    fs::remove_file(&reserve).expect("there is a reserve");
    let result: Result<(), String> = audit.change(&BY, change("a"), || {
        assert!(!reserve.exists());
        Ok(())
    });
    assert!(result.is_ok() && reserve.exists());
    // What was announced and did not happen is in the log too.
    let result: Result<(), String> = audit.change(&BY, change("a"), || Err("no room".into()));
    assert_eq!(result, Err("no room".into()));
    let entries = audit.entries(None, 9).expect("readable");
    assert_eq!(entries[3].entry.about, "entry 3 did not happen: no room");
    assert_eq!(problems(&audit), [""; 0]);
}

#[test]
fn a_summary_contains_no_difference_and_stays_one_line() {
    let (_place, audit) = place();
    let about = "version 2\" action=none";
    audit.write(&Actor::User { name: "anna".into() }, change(about)).expect("written");
    let shown = &audit.entries(None, 1).expect("readable")[0];
    let line = summary(shown);
    assert!(line.starts_with("entry=1 by=\"user anna\" action=apply added=1 removed=0 hash="), "{line}");
    assert!(line.ends_with(" about=\"version 2' action=none\""), "{line}");
}
