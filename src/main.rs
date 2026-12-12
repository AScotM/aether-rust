// SPDX-License-Identifier: GPL-3.0-only
//! Aether: read-only Linux pressure observatory.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write, IsTerminal};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf, Component};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RESOURCES: [&str; 3] = ["cpu", "memory", "io"];
const STAT: &[&str] = &["ctxt", "processes", "procs_running", "procs_blocked"];
const VM: &[&str] = &["pgfault", "pgmajfault", "pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct", "pswpin", "pswpout", "oom_kill", "compact_stall"];

#[derive(Debug, Clone, Serialize)]
struct Pressure {
    avg10: f64,
    avg60: f64,
    avg300: f64,
    total_us: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
struct Resource {
    some: Option<Pressure>,
    full: Option<Pressure>,
    error: Option<String>,
}

type Resources = BTreeMap<String, Resource>;

fn parse_pressure(input: &str) -> Result<Resource> {
    let mut result = Resource::default();
    for line in input.lines() {
        let mut fields = line.split_whitespace();
        let slot = match fields.next() {
            Some("some") => &mut result.some,
            Some("full") => &mut result.full,
            _ => continue,
        };
        if slot.is_some() {
            return Err("duplicate PSI scope".into());
        }
        let mut values = BTreeMap::new();
        for field in fields {
            let (key, value) = field.split_once('=').ok_or("invalid PSI field")?;
            if values.insert(key, value).is_some() {
                return Err("duplicate PSI field".into());
            }
        }
        let average = |key: &str| -> Result<f64> {
            let n: f64 = values.get(key).ok_or("missing PSI average")?.parse()?;
            if !n.is_finite() || !(0.0..=100.0).contains(&n) {
                return Err("invalid PSI average".into());
            }
            Ok(n)
        };
        *slot = Some(Pressure {
            avg10: average("avg10")?,
            avg60: average("avg60")?,
            avg300: average("avg300")?,
            total_us: values.get("total").ok_or("missing PSI total")?.parse()?,
        });
    }
    if result.some.is_none() {
        return Err("missing some PSI scope".into());
    }
    Ok(result)
}

fn read_text(path: &Path) -> Result<String> {
    let mut data = String::new();
    File::open(path)?.take(1_048_577).read_to_string(&mut data)?;
    if data.len() > 1_048_576 {
        return Err("telemetry exceeds read limit".into());
    }
    Ok(data)
}

fn pressure_file(path: &Path) -> Resource {
    match read_text(path).and_then(|text| parse_pressure(&text)) {
        Ok(value) => value,
        Err(error) => Resource { error: Some(error.to_string()), ..Resource::default() },
    }
}

fn group_path(root: &Path, group: &str) -> Result<PathBuf> {
    if group.is_empty() || Path::new(group).components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
        return Err("cgroup must be a relative path without parent traversal".into());
    }
    let root = root.canonicalize()?;
    let path = root.join(group).canonicalize()?;
    if !path.starts_with(&root) || !path.is_dir() {
        return Err("cgroup outside root or not a directory".into());
    }
    Ok(path)
}

fn read_resources(root: &Path, group: bool) -> Resources {
    RESOURCES.iter().map(|name| {
        let filename = if group { format!("{name}.pressure") } else { name.to_string() };
        (name.to_string(), pressure_file(&root.join(filename)))
    }).collect()
}

#[derive(Debug, Clone, Serialize)]
struct Thermal {
    kind: String,
    celsius: f64,
}

#[derive(Debug, Clone, Serialize)]
struct Sample {
    unix_ms: u128,
    resources: Resources,
    groups: BTreeMap<String, Resources>,
    counters: BTreeMap<String, u64>,
    rates: BTreeMap<String, f64>,
    resets: Vec<String>,
    thermal_c: BTreeMap<String, Thermal>,
    errors: Vec<String>,
}

fn counters(text: &str, keys: &[&str]) -> BTreeMap<String, u64> {
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(key), Some(value)) = (fields.next(), fields.next()) {
            if keys.contains(&key) {
                if let Ok(number) = value.parse() {
                    result.insert(key.to_string(), number);
                }
            }
        }
    }
    result
}

fn rates(current: &BTreeMap<String, u64>, previous: &BTreeMap<String, u64>, seconds: f64) -> (BTreeMap<String, f64>, Vec<String>) {
    let mut result = BTreeMap::new();
    let mut resets = Vec::new();
    if seconds <= 0.0 { return (result, resets); }
    for (key, value) in current {
        if matches!(key.as_str(), "procs_running" | "procs_blocked") { continue; }
        if let Some(old) = previous.get(key) {
            match value.checked_sub(*old) {
                Some(delta) => { result.insert(key.clone(), delta as f64 / seconds); }
                None => resets.push(key.clone()),
            }
        }
    }
    (result, resets)
}

fn thermal() -> BTreeMap<String, Thermal> {
    let mut result = BTreeMap::new();
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten().take(1024) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("thermal_zone") { continue; }
            let path = entry.path();
            if let Ok(text) = read_text(&path.join("temp")) {
                if let Ok(n) = text.trim().parse::<f64>() {
                    if (-100000.0..=250000.0).contains(&n) {
                        let kind = read_text(&path.join("type")).unwrap_or_default().trim().to_string();
                        result.insert(name, Thermal { kind, celsius: n / 1000.0 });
                    }
                }
            }
        }
    }
    result
}

fn collect(groups: &[String], previous: Option<(&Sample, f64)>) -> Sample {
    let mut sample = Sample {
        unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis(),
        resources: read_resources(Path::new("/proc/pressure"), false),
        groups: BTreeMap::new(), counters: BTreeMap::new(), rates: BTreeMap::new(),
        resets: Vec::new(), thermal_c: thermal(), errors: Vec::new(),
    };
    for group in groups {
        match group_path(Path::new("/sys/fs/cgroup"), group) {
            Ok(path) => { sample.groups.insert(group.clone(), read_resources(&path, true)); }
            Err(e) => { sample.errors.push(format!("cgroup {group}: {e}")); }
        }
    }
    for (path, keys) in [("/proc/stat", STAT), ("/proc/vmstat", VM)] {
        match read_text(Path::new(path)) {
            Ok(text) => sample.counters.extend(counters(&text, keys)),
            Err(e) => sample.errors.push(format!("{path}: {e}")),
        }
    }
    if let Some((old, seconds)) = previous {
        (sample.rates, sample.resets) = rates(&sample.counters, &old.counters, seconds);
    }
    sample
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn paint(text: &str, code: &str, color: bool) -> String {
    if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
}

fn bar(value: f64) -> String {
    let filled = (value.clamp(0.0, 100.0) / 5.0).round() as usize;
    format!("{}{}", "━".repeat(filled), "·".repeat(20 - filled))
}

fn spark(values: &[f64]) -> String {
    let glyphs = ['▁','▂','▃','▄','▅','▆','▇','█'];
    values.iter().map(|v| glyphs[(v.clamp(0.0, 100.0) * 7.0 / 100.0).round() as usize]).collect()
}

fn render_pressure(out: &mut impl Write, resources: &Resources, color: bool, system: bool) -> io::Result<()> {
    writeln!(out, "RESOURCE  SCOPE     AVG10    AVG60   AVG300       STALL(s)  PRESSURE")?;
    for name in RESOURCES {
        if let Some(resource) = resources.get(name) {
            if let Some(error) = &resource.error {
                writeln!(out, "{name:8} N/A — {}", clean(error))?;
                continue;
            }
            for (scope, value) in [("some", &resource.some), ("full", &resource.full)] {
                if system && name == "cpu" && scope == "full" {
                    writeln!(out, "{name:8} {scope:6} N/A (system CPU full not meaningful)")?;
                    continue;
                }
                if let Some(p) = value {
                    let code = if p.avg10 >= 50.0 { "31" } else if p.avg10 >= 10.0 { "33" } else { "36" };
                    writeln!(out, "{name:8} {scope:6} {:8.2} {:8.2} {:8.2} {:14.3}  {}", p.avg10, p.avg60, p.avg300, p.total_us as f64 / 1e6, paint(&bar(p.avg10), code, color))?;
                } else { writeln!(out, "{name:8} {scope:6} N/A")?; }
            }
        }
    }
    Ok(())
}

fn render(out: &mut impl Write, sample: &Sample, history: &VecDeque<Sample>, color: bool) -> io::Result<()> {
    writeln!(out, "\n{}", paint("◆ A E T H E R  /  RUST PRESSURE OBSERVATORY", "1;38;5;153", color))?;
    writeln!(out, "{}", "─".repeat(78))?;
    writeln!(out, "Epoch ms: {}   Retained samples: {}", sample.unix_ms, history.len())?;
    render_pressure(out, &sample.resources, color, true)?;
    for (group, resources) in &sample.groups {
        writeln!(out, "\n◇ CGROUP {}", clean(group))?;
        render_pressure(out, resources, color, false)?;
    }
    writeln!(out, "\n◇ PRESSURE HISTORY · some avg10 · min / mean / max")?;
    for name in RESOURCES {
        let values: Vec<f64> = history.iter().filter_map(|s| s.resources.get(name)?.some.as_ref().map(|p| p.avg10)).collect();
        if values.is_empty() { writeln!(out, "{name:8} N/A")?; continue; }
        let min = values.iter().copied().fold(f64::INFINITY, f64::min);
        let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        writeln!(out, "{name:8} {:6.2} / {:6.2} / {:6.2}  {}", min, mean, max, spark(&values[values.len().saturating_sub(40)..]))?;
    }
    writeln!(out, "\n◇ KERNEL COUNTERS")?;
    for (key, value) in &sample.counters {
        let rate = sample.rates.get(key).map(|v| format!("{v:.2}/s")).unwrap_or_else(|| "N/A".into());
        writeln!(out, "{key:24} {value:16} {rate:>16}")?;
    }
    writeln!(out, "\n◇ THERMAL ZONES")?;
    if sample.thermal_c.is_empty() { writeln!(out, "N/A — no readable zones")?; }
    for (name, zone) in &sample.thermal_c {
        writeln!(out, "{}  {}  {:.1} °C", clean(name), clean(&zone.kind), zone.celsius)?;
    }
    for reset in &sample.resets { writeln!(out, "Counter reset: {}", clean(reset))?; }
    for error in &sample.errors { writeln!(out, "Warning: {}", clean(error))?; }
    writeln!(out, "\nPSI = stall time, not utilization. Colors are illustrative.")?;
    out.flush()
}

fn csv_field(s: &str) -> String { format!("\"{}\"", s.replace('"', "\"\"")) }

fn export(path: &Path, history: &VecDeque<Sample>) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temp = parent.join(format!(".aether-{}-{nonce}", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
    let result = (|| -> Result<()> {
        match path.extension().and_then(|s| s.to_str()) {
            Some("json") => serde_json::to_writer_pretty(&mut file, history)?,
            Some("jsonl") => for sample in history { serde_json::to_writer(&mut file, sample)?; writeln!(file)?; },
            Some("csv") => {
                writeln!(file, "unix_ms,group,resource,scope,avg10,avg60,avg300,total_us,error")?;
                for sample in history {
                    for (group, resources) in std::iter::once(("", &sample.resources)).chain(sample.groups.iter().map(|(k,v)| (k.as_str(),v))) {
                        for (name, resource) in resources {
                            for (scope, p) in [("some", &resource.some), ("full", &resource.full)] {
                                let fields = p.as_ref().map(|p| format!("{},{},{},{}",p.avg10,p.avg60,p.avg300,p.total_us)).unwrap_or_else(|| ",,,".into());
                                writeln!(file, "{},{},{},{},{},{}", sample.unix_ms, csv_field(group), name, scope, fields, csv_field(resource.error.as_deref().unwrap_or("")))?;
                            }
                        }
                    }
                }
            }
            _ => return Err("export must end in .json, .jsonl or .csv".into()),
        }
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result
}

struct Config {
    watch: bool,
    count: usize,
    interval: Duration,
    history: usize,
    groups: Vec<String>,
    export: Option<PathBuf>,
    format: String,
    plain: bool,
}

fn parse_args() -> Result<Option<Config>> {
    let mut config = Config { watch: false, count: 0, interval: Duration::from_secs(2), history: 120, groups: Vec::new(), export: None, format: "table".into(), plain: false };
    let mut eco = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => { println!("Aether Rust 1.0\n--watch --count N --interval 2s --history N --groups A,B\n--export FILE.json|jsonl|csv --format table|jsonl --plain --eco --doctor"); return Ok(None); }
            "--version" => { println!("aether-rust 1.0.0"); return Ok(None); }
            "--doctor" => { for p in ["/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io", "/sys/fs/cgroup/cgroup.controllers", "/proc/stat", "/proc/vmstat"] { println!("{} {}", if File::open(p).is_ok() { "READABLE" } else { "N/A" }, p); } return Ok(None); }
            "--watch" => config.watch = true,
            "--plain" => config.plain = true,
            "--eco" => eco = true,
            "--count" => config.count = args.next().ok_or("missing count")?.parse()?,
            "--history" => config.history = args.next().ok_or("missing history")?.parse()?,
            "--interval" => { let value = args.next().ok_or("missing interval")?; config.interval = Duration::from_secs(value.trim_end_matches('s').parse()?); }
            "--groups" => { let value = args.next().ok_or("missing groups")?; let unique: BTreeSet<String> = value.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(); config.groups = unique.into_iter().collect(); }
            "--export" => config.export = Some(args.next().ok_or("missing export path")?.into()),
            "--format" => config.format = args.next().ok_or("missing format")?,
            _ => return Err(format!("unknown option: {arg}").into()),
        }
    }
    if eco { config.interval = config.interval.max(Duration::from_secs(5)); }
    if config.interval < Duration::from_secs(1) || !(1..=3600).contains(&config.history) || config.groups.len() > 16 || !matches!(config.format.as_str(), "table" | "jsonl") { return Err("invalid options".into()); }
    if let Some(path) = &config.export { if !matches!(path.extension().and_then(|s| s.to_str()), Some("json" | "jsonl" | "csv")) { return Err("invalid export extension".into()); } }
    for group in &config.groups { if Path::new(group).components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) { return Err("invalid cgroup path".into()); } }
    Ok(Some(config))
}

fn run() -> Result<()> {
    let Some(config) = parse_args()? else { return Ok(()); };
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    let color = !config.plain && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").unwrap_or_default() != "dumb" && io::stdout().is_terminal();
    let mut out = io::stdout().lock();
    let mut history: VecDeque<Sample> = VecDeque::new();
    let mut previous_time: Option<Instant> = None;
    let mut count = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let previous = history.back().zip(previous_time).map(|(s,t)| (s, now.duration_since(t).as_secs_f64()));
        let sample = collect(&config.groups, previous);
        previous_time = Some(now);
        if history.len() == config.history { history.pop_front(); }
        history.push_back(sample);
        let sample = history.back().expect("sample just inserted");
        if config.format == "jsonl" { serde_json::to_writer(&mut out, sample)?; writeln!(out)?; out.flush()?; }
        else { render(&mut out, sample, &history, color)?; }
        count += 1;
        if (config.count > 0 && count >= config.count) || (!config.watch && config.count == 0) { break; }
        while !stop.load(Ordering::Relaxed) && now.elapsed() < config.interval {
            std::thread::sleep(Duration::from_millis(100).min(config.interval.saturating_sub(now.elapsed())));
        }
    }
    if let Some(path) = &config.export { export(path, &history)?; }
    Ok(())
}

fn main() {
    if let Err(error) = run() { eprintln!("aether: {}", clean(&error.to_string())); std::process::exit(1); }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PSI: &str = "some avg10=1.25 avg60=2.00 avg300=3.00 total=123\n";
    #[test] fn valid_psi() { assert_eq!(parse_pressure(PSI).unwrap().some.unwrap().total_us,123); }
    #[test] fn missing_full() { assert!(parse_pressure(PSI).unwrap().full.is_none()); }
    #[test] fn duplicate_scope() { assert!(parse_pressure(&format!("{PSI}{PSI}")).is_err()); }
    #[test] fn duplicate_field() { assert!(parse_pressure(&PSI.replace("total=123", "total=123 total=4")).is_err()); }
    #[test] fn nan() { assert!(parse_pressure(&PSI.replace("1.25", "NaN")).is_err()); }
    #[test] fn missing_total() { assert!(parse_pressure(&PSI.replace("total=123", "")).is_err()); }
    #[test] fn reset() { let a = BTreeMap::from([("ctxt".into(),1)]); let b = BTreeMap::from([("ctxt".into(),2)]); assert_eq!(rates(&a,&b,1.0).1,vec!["ctxt"]); }
    #[test] fn rate() { let a = BTreeMap::from([("ctxt".into(),10)]); let b = BTreeMap::from([("ctxt".into(),2)]); assert_eq!(rates(&a,&b,2.0).0["ctxt"],4.0); }
    #[test] fn traversal() { assert!(group_path(Path::new("/"),"../etc").is_err()); }
    #[test] fn csv_quotes() { assert_eq!(csv_field("a,\"b"), "\"a,\"\"b\""); }
    #[test] fn gauge() { let a = BTreeMap::from([("procs_running".into(),10)]); assert!(rates(&a,&a,1.0).0.is_empty()); }
}
