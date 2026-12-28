//! `bench <phase>`: runs a measurement in a container and compares it with the limits.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

/// One measured value.
#[derive(Debug, PartialEq)]
struct Value {
    name: String,
    value: f64,
    unit: String,
    limit: Option<Limit>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Limit {
    Max(f64),
    Min(f64),
}

impl Value {
    fn is_good(&self) -> bool {
        match self.limit {
            Some(Limit::Max(limit)) => self.value <= limit,
            Some(Limit::Min(limit)) => self.value >= limit,
            None => true,
        }
    }
}

/// Measures the gate of a phase with a Linux program for this architecture.
pub(crate) fn bench(root: &Path, phase: &str) -> Result<(), String> {
    let script = match phase {
        "4" => "dns.py",
        "8" => "gateway.py",
        _ => return Err(format!("bench: there is no measurement for phase {phase}, only for 4 (DNS) and 8 (gateway)")),
    };
    let program = root.join(format!("dist/pacod-gate-{}-unknown-linux-musl", std::env::consts::ARCH));
    if !program.is_file() {
        return Err(format!("bench: {} is missing; make it with cargo xtask package on Linux", program.display()));
    }
    let image = "pacod-gate-bench";
    let built = Command::new("docker").args(["build", "--quiet", "--tag", image]).arg(root.join("bench")).status();
    if !built.map_err(|error| format!("bench: docker: {error}"))?.success() {
        return Err("bench: the image with the tools cannot be built".into());
    }
    // Without a network: everything that is measured is inside.
    let output = Command::new("docker")
        .args(["run", "--rm", "--network", "none", "--cpus", "2", "--memory", "2g"])
        .args(["--ulimit", "nofile=8192:8192", "--sysctl", "net.ipv4.ip_unprivileged_port_start=0"])
        .arg("--volume")
        .arg(format!("{}:/pacod-gate:ro", program.display()))
        .arg("--volume")
        .arg(format!("{}:/bench:ro", root.join("bench").display()))
        .args([image, "python3", "-I", "-u", &format!("/bench/{script}"), "/pacod-gate"])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("bench: docker: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!("bench: the measurement has failed, so nothing is written down\n{text}"));
    }
    let values = read(&text)?;
    let results = root.join("bench/results");
    fs::create_dir_all(&results).map_err(|error| format!("bench: {error}"))?;
    let file = results.join(format!("{phase}.json"));
    fs::write(&file, json(phase, &values)).map_err(|error| format!("bench: {error}"))?;
    let mut bad = 0;
    for value in &values {
        let (word, limit) = match value.limit {
            Some(Limit::Max(limit)) => ("at most", format!("{limit}")),
            Some(Limit::Min(limit)) => ("at least", format!("{limit}")),
            None => ("", String::new()),
        };
        bad += usize::from(!value.is_good());
        let mark = if value.is_good() { "ok " } else { "BAD" };
        println!("{mark} {:<40} {:>12} {:<10} {word} {limit}", value.name, value.value, value.unit);
    }
    println!("{}", file.display());
    if bad > 0 { Err(format!("bench: {bad} values are not within their limits")) } else { Ok(()) }
}

/// Reads the lines that begin with RESULT.
fn read(text: &str) -> Result<Vec<Value>, String> {
    let mut values = Vec::new();
    for line in text.lines().filter_map(|line| line.strip_prefix("RESULT\t")) {
        let wrong = || format!("bench: not a result: {line}");
        let number = |text: &str| text.parse::<f64>().ok().filter(|value| value.is_finite()).ok_or_else(wrong);
        let [name, value, unit, kind, limit] = line.split('\t').collect::<Vec<_>>()[..] else { return Err(wrong()) };
        let limit = match kind {
            "max" => Some(Limit::Max(number(limit)?)),
            "min" => Some(Limit::Min(number(limit)?)),
            "-" => None,
            _ => return Err(wrong()),
        };
        values.push(Value { name: name.into(), value: number(value)?, unit: unit.into(), limit });
    }
    if values.is_empty() { Err("bench: nothing was measured".into()) } else { Ok(values) }
}

fn json(phase: &str, values: &[Value]) -> String {
    let mut text = format!("{{\n  \"phase\": \"{phase}\",\n  \"values\": [\n");
    for (number, value) in values.iter().enumerate() {
        let limit = match value.limit {
            Some(Limit::Max(limit)) => format!(", \"max\": {limit}"),
            Some(Limit::Min(limit)) => format!(", \"min\": {limit}"),
            None => String::new(),
        };
        let comma = if number + 1 < values.len() { "," } else { "" };
        // The names and units are ours. Rust writes both as JSON does, apart from control characters.
        let _ = writeln!(
            text,
            "    {{ \"name\": {:?}, \"value\": {}, \"unit\": {:?}{limit}, \"ok\": {} }}{comma}",
            value.name,
            value.value,
            value.unit,
            value.is_good()
        );
    }
    text.push_str("  ]\n}\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_decide() {
        let text = "noise\nRESULT\tspeed\t90\tqueries/s\tmin\t100\nRESULT\tmemory\t90\tkB\tmax\t100\nRESULT\tloss\t1\t%\t-\t-\n";
        let values = read(text).expect("results");
        assert_eq!(values.iter().map(Value::is_good).collect::<Vec<_>>(), [false, true, true]);
        let json = json("4", &values);
        assert!(
            json.contains(r#"{ "name": "speed", "value": 90, "unit": "queries/s", "min": 100, "ok": false },"#),
            "{json}"
        );
    }

    #[test]
    fn no_or_strange_values_are_no_result() {
        for text in ["", "speed 90", "RESULT\tspeed\tNaN\tq\tmin\t1", "RESULT\tspeed\t1\tq\tabout\t1", "RESULT\tspeed"]
        {
            assert!(read(text).is_err(), "{text}");
        }
    }
}
