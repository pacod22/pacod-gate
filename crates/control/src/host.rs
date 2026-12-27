//! How the machine is doing, as the kernel says in its files. Other systems than Linux, for development
//! only, say nothing.

use std::path::Path;

use pacod_gate_config::Severity;
use serde::{Deserialize, Serialize};

use crate::alert::Condition;

const MB: u64 = 1 << 20;
/// Longest file of the kernel that is read.
const MAX_FILE: u64 = 64 << 10;
/// Most sensors.
const MAX_SENSORS: usize = 64;
/// Above this, many small computers become slower to protect themselves.
const HOT: i32 = 80;

/// The machine on which `control` runs.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Host {
    /// Processor cores.
    pub cores: usize,
    /// Processes that want to run, on average over 1, 5 and 15 minutes, in hundredths.
    pub load: Option<[u32; 3]>,
    /// All memory in bytes, and what programs can still get.
    pub memory: Option<(u64, u64)>,
    /// The hottest sensor in degrees Celsius.
    pub temperature: Option<i32>,
    /// The file system with the data: all bytes, and those that are free.
    pub disk: Option<(u64, u64)>,
    /// Seconds since the start of the machine.
    pub uptime: Option<u64>,
}

impl Host {
    /// Looks at the machine. `state` is a directory on the file system that matters.
    pub(crate) fn look(state: &Path) -> Host {
        let read = |path: &str| read(Path::new(path));
        Host {
            cores: std::thread::available_parallelism().map_or(0, |cores| cores.get()),
            load: read("/proc/loadavg").as_deref().and_then(load),
            memory: read("/proc/meminfo").as_deref().and_then(memory),
            temperature: temperature(Path::new("/sys/class/thermal")),
            disk: pacod_gate_sys::disk::space(state).ok(),
            uptime: read("/proc/uptime").and_then(|text| text.split('.').next()?.parse().ok()),
        }
    }

    /// What needs attention.
    pub(crate) fn conditions(&self) -> Vec<Condition> {
        let mut found = Vec::new();
        let mut add = |kind, level, text| {
            found.push(Condition { kind, subject: String::new(), level, text, from_dns: false });
        };
        if let Some((all, free)) = self.disk {
            let left = free / MB;
            if free < 50 * MB {
                add("disk", Severity::Error, format!("only {left} MB are free on the disk; soon nothing can be saved"));
            } else if free < all / 20 && free < 1024 * MB {
                add("disk", Severity::Warning, format!("only {left} MB are free on the disk"));
            }
        }
        if let Some((all, free)) = self.memory.filter(|(all, free)| *free < all / 20) {
            add("memory", Severity::Warning, format!("only {} of {} MB memory are free", free / MB, all / MB));
        }
        if let Some(degrees) = self.temperature.filter(|degrees| *degrees >= HOT) {
            add("temperature", Severity::Warning, format!("the machine is hot: {degrees} degrees Celsius"));
        }
        found
    }
}

fn read(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(MAX_FILE).read_to_string(&mut text).ok()?;
    Some(text)
}

/// `0.52 0.58 0.59 1/389 12345`
fn load(text: &str) -> Option<[u32; 3]> {
    let mut words = text.split_whitespace().map(|word| {
        let (whole, part) = word.split_once('.')?;
        let part = part.get(..2)?.parse::<u32>().ok()?;
        whole.parse::<u32>().ok()?.checked_mul(100)?.checked_add(part)
    });
    Some([words.next()??, words.next()??, words.next()??])
}

/// `MemTotal:  948304 kB`, one in each line.
fn memory(text: &str) -> Option<(u64, u64)> {
    let find = |name: &str| {
        let line = text.lines().find_map(|line| line.strip_prefix(name))?;
        line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?.checked_mul(1024)
    };
    Some((find("MemTotal:")?, find("MemAvailable:")?))
}

/// The files contain thousandths of a degree. Sensors that are switched off say something impossible.
fn temperature(directory: &Path) -> Option<i32> {
    let zones = std::fs::read_dir(directory).ok()?.flatten();
    let zones = zones.filter(|zone| zone.file_name().to_string_lossy().starts_with("thermal_zone"));
    let degrees =
        zones.take(MAX_SENSORS).filter_map(|zone| read(&zone.path().join("temp"))?.trim().parse::<i32>().ok());
    degrees.map(|value| value / 1000).filter(|value| (1..150).contains(value)).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_of_the_kernel() {
        assert_eq!(load("0.52 1.08 12.59 1/389 12345\n"), Some([52, 108, 1259]));
        for text in ["", "0.52 0.58", "a.bb 0.58 0.59", "0 0 0", "99999999999.00 0.00 0.00", "0.é 0.00 0.00"] {
            assert_eq!(load(text), None, "{text}");
        }
        let text = "MemTotal:         948304 kB\nMemFree:           50000 kB\nMemAvailable:     600000 kB\n";
        assert_eq!(memory(text), Some((948_304 * 1024, 600_000 * 1024)));
        assert_eq!(memory("MemTotal: 5 kB"), None);
        assert_eq!(memory("MemTotal: x kB\nMemAvailable: 5 kB"), None);
    }

    #[test]
    fn the_hottest_sensor_counts() {
        let place = std::env::temp_dir().join(format!("pacod-gate-heat-{}", std::process::id()));
        for (name, value) in
            [("thermal_zone0", "51500\n"), ("thermal_zone1", "-274000"), ("thermal_zone2", "x"), ("cooling", "99000")]
        {
            std::fs::create_dir_all(place.join(name)).expect("a directory");
            std::fs::write(place.join(name).join("temp"), value).expect("a file");
        }
        assert_eq!(temperature(&place), Some(51));
        std::fs::remove_dir_all(&place).expect("removed");
        assert_eq!(temperature(&place), None);
    }

    #[test]
    fn only_what_is_wrong_is_told() {
        let good = Host { disk: Some((8000 * MB, 4000 * MB)), memory: Some((900 * MB, 500 * MB)), ..Host::default() };
        let kinds = |host: Host| {
            host.conditions().into_iter().map(|condition| (condition.kind, condition.level)).collect::<Vec<_>>()
        };
        assert_eq!(kinds(good.clone()), []);
        assert_eq!(kinds(Host { disk: Some((8000 * MB, 300 * MB)), ..good.clone() }), [("disk", Severity::Warning)]);
        assert_eq!(kinds(Host { disk: Some((8000 * MB, 9 * MB)), ..good.clone() }), [("disk", Severity::Error)]);
        // 5 % of a large disk is still a lot.
        assert_eq!(kinds(Host { disk: Some((8_000_000 * MB, 3000 * MB)), ..good.clone() }), []);
        let bad = Host { memory: Some((900 * MB, 30 * MB)), temperature: Some(84), ..good };
        assert_eq!(kinds(bad), [("memory", Severity::Warning), ("temperature", Severity::Warning)]);
        assert_eq!(kinds(Host::default()), []);
    }
}
