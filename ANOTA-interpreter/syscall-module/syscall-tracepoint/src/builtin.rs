use crate::observe;
use crate::policy::{normalize, Observation, TOCTOU_CHECK_USE, TOCTOU_CREATE_RESTRICT};
use crate::{TOCTOU_CHECKS, TOCTOU_CHMODS, TOCTOU_LIMIT, TOCTOU_USES};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};
use syscall_tracepoint_common::{Event, NO_RETURN};

pub const CREATE_THEN_RESTRICT: &str = "create-then-restrict";
pub const LOST_RACE: &str = "lost-race";
pub const CHECK_THEN_USE: &str = "check-then-use";
const BOTH_PATTERNS: u8 = TOCTOU_CHECK_USE | TOCTOU_CREATE_RESTRICT;
const MAX_SENSITIVE: usize = 1024;
const WINDOW: Duration = Duration::from_secs(1);
const ENOENT: i64 = -2;
const EEXIST: i64 = -17;
const CONTENT_WRITES: &[u64] = &[1, 18, 20, 296, 328];
const TRANSFERS: &[u64] = &[40, 275, 276, 326];

const F1_PREFIX: &str = "TOCTOU (sensitive data)";
const F2_PREFIX: &str = "TOCTOU (built-in create-then-restrict)";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub create_restrict: bool,
    pub lost_race: bool,
    pub sensitive: Vec<String>,
    pub sensitive_patterns: u8,
}

impl Config {
    pub fn parse(rules: &[String], sensitive: &[String], patterns: &[String]) -> (Self, Vec<String>) {
        let mut config = Config::default();
        let mut notes = Vec::new();
        for pattern in patterns {
            match pattern.as_str() {
                CHECK_THEN_USE => config.sensitive_patterns |= TOCTOU_CHECK_USE,
                CREATE_THEN_RESTRICT => config.sensitive_patterns |= TOCTOU_CREATE_RESTRICT,
                other => notes.push(format!(
                    "ANOTA_SYSCALL note: unknown toctou_sensitive pattern {other:?} ignored (known: \
                     {CHECK_THEN_USE}, {CREATE_THEN_RESTRICT})"
                )),
            }
        }
        if config.sensitive_patterns == 0 {
            config.sensitive_patterns = BOTH_PATTERNS;
        }
        for rule in rules {
            match rule.as_str() {
                CREATE_THEN_RESTRICT => config.create_restrict = true,
                LOST_RACE => config.lost_race = true,
                other => notes.push(format!(
                    "ANOTA_SYSCALL note: unknown built-in rule {other:?} ignored (known: \
                     {CREATE_THEN_RESTRICT}, {LOST_RACE})"
                )),
            }
        }
        let mut seen = HashSet::new();
        for path in sensitive {
            if !path.starts_with('/') {
                notes.push(format!("ANOTA_SYSCALL note: toctou_sensitive path {path:?} ignored (not absolute)"));
                continue;
            }
            let path = normalize(Path::new(path)).to_string_lossy().into_owned();
            if seen.contains(&path) {
                continue;
            }
            if config.sensitive.len() == MAX_SENSITIVE {
                notes.push(format!(
                    "ANOTA_SYSCALL note: toctou_sensitive lists more than {MAX_SENSITIVE} paths; the rest are ignored"
                ));
                break;
            }
            seen.insert(path.clone());
            config.sensitive.push(path);
        }
        (config, notes)
    }
    pub fn active(&self) -> bool {
        self.create_restrict || self.lost_race || !self.sensitive.is_empty()
    }
}

#[derive(Clone, Debug)]
struct Origin {
    pid: u32,
    tid: u32,
    name: String,
    ret: i64,
}

impl Origin {
    fn of(event: &Event, name: &str) -> Self {
        Self {
            pid: event.pid,
            tid: event.tid,
            name: name.to_owned(),
            ret: event.result,
        }
    }
}

#[derive(Clone, Debug)]
struct Created {
    f1: Option<u32>,
    f2: Option<u32>,
    initial: u32,
    written: bool,
}

#[derive(Clone, Debug)]
struct Found {
    pattern: u8,
    text: String,
    origin: Origin,
}

#[derive(Clone, Debug)]
struct Gap {
    reason: &'static str,
    origin: Origin,
}

struct Records<V> {
    items: HashMap<String, Vec<(u64, V)>>,
    order: BTreeMap<u64, String>,
    label: &'static str,
    unreported: u64,
    lines: u64,
}

impl<V> Records<V> {
    fn new(label: &'static str) -> Self {
        Self {
            items: HashMap::new(),
            order: BTreeMap::new(),
            label,
            unreported: 0,
            lines: 0,
        }
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.order.len()
    }
    fn add(&mut self, seq: u64, path: &str, value: V, replace: bool) -> bool {
        if replace {
            self.remove(path);
        }
        self.items.entry(path.to_owned()).or_default().push((seq, value));
        self.order.insert(seq, path.to_owned());
        if self.order.len() <= TOCTOU_LIMIT {
            return false;
        }
        if let Some((old, path)) = self.order.pop_first() {
            if let Some(list) = self.items.get_mut(&path) {
                list.retain(|(s, _)| *s != old);
                if list.is_empty() {
                    self.items.remove(&path);
                }
            }
        }
        self.unreported += 1;
        true
    }
    fn remove(&mut self, path: &str) -> Vec<V> {
        let list = self.items.remove(path).unwrap_or_default();
        for (seq, _) in &list {
            self.order.remove(seq);
        }
        list.into_iter().map(|(_, v)| v).collect()
    }
    fn get_mut(&mut self, path: &str) -> Option<&mut V> {
        self.items.get_mut(path).and_then(|l| l.last_mut()).map(|(_, v)| v)
    }
    #[cfg(test)]
    fn contains(&self, path: &str) -> bool {
        self.items.contains_key(path)
    }
    fn below(&self, path: &str) -> Vec<String> {
        let dir = format!("{path}/");
        self.items
            .keys()
            .filter(|p| *p == path || p.starts_with(&dir))
            .cloned()
            .collect()
    }
    fn remove_below(&mut self, path: &str) {
        for p in self.below(path) {
            self.remove(&p);
        }
    }
    fn clear(&mut self) {
        self.items.clear();
        self.order.clear();
    }
    fn rename(&mut self, from: &str, to: &str, exchange: bool) {
        let (from_dir, to_dir) = (format!("{from}/"), format!("{to}/"));
        let at = |p: &str, name: &str, dir: &str| p == name || p.starts_with(dir);
        let affected: Vec<String> = self
            .items
            .keys()
            .filter(|p| at(p, from, &from_dir) || at(p, to, &to_dir))
            .cloned()
            .collect();
        let mut moved = Vec::new();
        for path in affected {
            let list = self.items.remove(&path).unwrap_or_default();
            let new = if at(&path, from, &from_dir) {
                Some(format!("{to}{}", &path[from.len()..]))
            } else if exchange {
                Some(format!("{from}{}", &path[to.len()..]))
            } else {
                None
            };
            moved.push((new, list));
        }
        for (new, list) in moved {
            match new {
                Some(p) => {
                    for (seq, _) in &list {
                        self.order.insert(*seq, p.clone());
                    }
                    self.items.entry(p).or_default().extend(list);
                }
                None => {
                    for (seq, _) in &list {
                        self.order.remove(seq);
                    }
                }
            }
        }
    }
    fn forgot(&mut self, relevant: bool) -> Option<String> {
        if !relevant || (self.lines > 0 && self.unreported < TOCTOU_LIMIT as u64) {
            return None;
        }
        self.lines += 1;
        let n = std::mem::take(&mut self.unreported);
        Some(format!(
            "built-in TOCTOU history: limit of {TOCTOU_LIMIT} {} reached; {n} oldest forgotten",
            self.label
        ))
    }
    fn summary(&mut self, why: &str) -> Option<String> {
        if self.unreported == 0 {
            return None;
        }
        self.lines += 1;
        let n = std::mem::take(&mut self.unreported);
        Some(format!(
            "(built-in TOCTOU history: {n} {} were forgotten (limit {TOCTOU_LIMIT}) before {why}; \
             earlier events may be missing from its evaluation)",
            self.label
        ))
    }
}

struct History {
    seq: u64,
    checks: Records<String>,
    created: Records<Created>,
    found: Records<Found>,
    gaps: Records<Gap>,
}

impl Default for History {
    fn default() -> Self {
        Self {
            seq: 0,
            checks: Records::new("pending checks"),
            created: Records::new("creation records"),
            found: Records::new("findings on files not (yet) sensitive"),
            gaps: Records::new("gap records"),
        }
    }
}

#[derive(Default)]
struct Outcome {
    f1: Vec<(String, u8, String)>,
    f2: Vec<(String, String)>,
    gaps: Vec<(String, &'static str, bool)>,
    forgotten: Vec<String>,
}

impl History {
    fn next(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
    fn observe(&mut self, event: &Event, observation: &Observation, name: &str, f1: bool, f2: bool) -> Outcome {
        let mut out = Outcome::default();
        let nr = event.syscall;
        let paths: Vec<&str> = observation
            .paths
            .iter()
            .map(|t| t.value.as_str())
            .filter(|p| !observation.deleted.iter().any(|d| d == p))
            .collect();
        if event.flags & NO_RETURN != 0 {
            let for_checks = TOCTOU_CHECKS.contains(&nr) || TOCTOU_USES.contains(&nr);
            let for_creations = TOCTOU_CHMODS.contains(&nr)
                || observe::creates(event)
                || matches!(nr, 87 | 263 | 84 | 82 | 264 | 316 | 83 | 258 | 133 | 259);
            let mut gap_paths: Vec<String> = Vec::new();
            if for_checks || for_creations {
                gap_paths.extend(paths.iter().map(|p| p.to_string()));
            }
            for target in &observation.paths {
                if for_creations {
                    gap_paths.extend(self.created.below(&target.value));
                }
                if for_checks {
                    gap_paths.extend(self.checks.below(&target.value));
                }
            }
            gap_paths.sort();
            gap_paths.dedup();
            for path in gap_paths {
                out.gaps.push((path, "the syscall never returned, its outcome is unknown", for_creations));
            }
            return out;
        }
        let succeeded = event.result >= 0;
        if succeeded {
            match nr {
                87 | 263 | 84 => {
                    for target in &observation.paths {
                        self.created.remove_below(&target.value);
                    }
                }
                82 | 264 | 316 => {
                    if let [from, to] = &observation.operands[..] {
                        self.created.rename(from, to, nr == 316 && event.args[4] & 2 != 0);
                    }
                }
                _ => {}
            }
        }
        if paths.is_empty() {
            return out;
        }
        if succeeded && TOCTOU_USES.contains(&nr) && !observe::exclusive_create(event) {
            for path in &paths {
                if let Some(check) = self.checks.remove(path).pop() {
                    out.f1.push((
                        path.to_string(),
                        TOCTOU_CHECK_USE,
                        format!("{check} then {name} on {path:?} (check-then-use on a sensitive file)"),
                    ));
                }
            }
        }
        if TOCTOU_CHECKS.contains(&nr) && event.path_len[0] > 0 {
            for path in &paths {
                let seq = self.next();
                if self.checks.add(seq, path, name.to_owned(), true) {
                    out.forgotten.extend(self.checks.forgot(f1));
                }
            }
        }
        if succeeded && matches!(nr, 83 | 258 | 133 | 259) {
            for path in &paths {
                self.created.remove(path);
            }
        } else if succeeded && observe::creates(event) {
            match (observation.created, observation.created_mode) {
                (Some(true), Some(initial)) => {
                    for path in &paths {
                        self.created.remove(path);
                        if initial & 0o077 != 0 {
                            let record = Created {
                                f1: Some(initial),
                                f2: Some(initial),
                                initial,
                                written: false,
                            };
                            let seq = self.next();
                            if self.created.add(seq, path, record, true) {
                                out.forgotten.extend(self.created.forgot(f1 || f2));
                            }
                        }
                    }
                }
                (Some(false), _) => {}
                _ => {
                    for path in &paths {
                        self.created.remove(path);
                        out.gaps.push((path.to_string(), "creation outcome or initial mode unknown", true));
                    }
                }
            }
        }
        if succeeded && TOCTOU_CHMODS.contains(&nr) {
            if let Some(new) = observation.mode {
                for path in &paths {
                    let Some(record) = self.created.get_mut(path) else { continue };
                    if let Some(old) = record.f1 {
                        if old & !new & 0o077 != 0 {
                            out.f1.push((
                                path.to_string(),
                                TOCTOU_CREATE_RESTRICT,
                                format!(
                                    "{path:?} was created with mode {old:#o} and later restricted \
                                     to {new:#o} by {name} (exposed meanwhile)"
                                ),
                            ));
                            record.f1 = None;
                        } else {
                            record.f1 = Some(new);
                        }
                    }
                    if let Some(old) = record.f2 {
                        if record.written && new & old & 0o077 == 0 {
                            out.f2.push((
                                path.to_string(),
                                format!(
                                    "{path:?} was created with mode {:#o} and later restricted \
                                     to {new:#o} by {name} (written while exposed)",
                                    record.initial
                                ),
                            ));
                        }
                        record.f2 = (new & 0o077 != 0).then_some(new);
                    }
                    if record.f1.is_none() && record.f2.is_none() {
                        self.created.remove(path);
                    }
                }
            }
        }
        let output = TRANSFERS.contains(&nr);
        if event.result > 0 && (CONTENT_WRITES.contains(&nr) || output) {
            for target in &observation.paths {
                let written = !output || target.roles.iter().any(|r| r == "WRITE");
                if written && paths.contains(&target.value.as_str()) {
                    if let Some(record) = self.created.get_mut(&target.value) {
                        record.written = true;
                    }
                }
            }
        }
        out
    }
    fn clear(&mut self) {
        self.checks.clear();
        self.created.clear();
    }
    fn invalidate(&mut self, observation: &Observation) {
        for path in observation
            .paths
            .iter()
            .map(|t| t.value.as_str())
            .chain(observation.operands.iter().map(String::as_str))
        {
            self.checks.remove_below(path);
            self.created.remove_below(path);
        }
    }
}

struct Pending {
    check: String,
    absent: bool,
    at: Instant,
}

#[derive(Default)]
struct Races {
    tasks: HashMap<u32, HashMap<String, Pending>>,
    count: usize,
}

fn contradicting_act(event: &Event, slot: usize, absent: bool) -> bool {
    let creating = match event.syscall {
        2 => event.args[1] & 0x40 != 0,
        257 | 437 => event.args[2] & 0x40 != 0,
        _ => false,
    };
    match (event.syscall, absent) {
        (83 | 258, true) => slot == 0,
        (2 | 257 | 437, true) => slot == 0 && observe::exclusive_create(event),
        (88 | 266, true) => slot == 0,
        (86 | 265, true) => slot == 1,
        (82 | 264 | 316, true) => slot == 1,
        (87 | 263 | 84, false) => slot == 0,
        (2 | 257 | 437, false) => slot == 0 && !creating,
        _ => false,
    }
}

impl Races {
    fn forget_task(&mut self, tid: u32) {
        if let Some(pending) = self.tasks.remove(&tid) {
            self.count -= pending.len();
        }
    }
    fn clear(&mut self) {
        self.tasks.clear();
        self.count = 0;
    }
    fn observe(&mut self, event: &Event, observation: &Observation, name: &str, now: Instant) -> (Vec<String>, Vec<String>) {
        let (mut findings, mut gaps) = (Vec::new(), Vec::new());
        let returned = event.flags & NO_RETURN == 0;
        let operands: Vec<(usize, &str)> = observation
            .operand_slots
            .iter()
            .zip(&observation.operands)
            .filter(|(slot, _)| event.path_len[**slot] > 0)
            .map(|(slot, path)| (*slot, path.as_str()))
            .collect();
        if operands.is_empty() {
            return (findings, gaps);
        }
        if let Some(pending) = self.tasks.get_mut(&event.tid) {
            for (slot, path) in &operands {
                let Some(check) = pending.remove(*path) else { continue };
                self.count -= 1;
                if now.saturating_duration_since(check.at) > WINDOW
                    || !contradicting_act(event, *slot, check.absent)
                {
                    continue;
                }
                if !returned {
                    gaps.push("lost race: the syscall never returned, its outcome is unknown".to_owned());
                    continue;
                }
                let (said, failed) = if check.absent {
                    ("did not exist", EEXIST)
                } else {
                    ("existed", ENOENT)
                };
                if event.result == failed {
                    findings.push(format!(
                        "lost race (built-in): {} said {path:?} {said}; {name} then failed with {}",
                        check.check,
                        if check.absent { "EEXIST" } else { "ENOENT" }
                    ));
                }
            }
            if pending.is_empty() {
                self.tasks.remove(&event.tid);
            }
        }
        if returned && TOCTOU_CHECKS.contains(&event.syscall) && matches!(event.result, 0 | ENOENT) {
            if let Some((_, path)) = operands.iter().find(|(slot, _)| *slot == 0) {
                if self.count >= TOCTOU_LIMIT {
                    for pending in self.tasks.values_mut() {
                        pending.retain(|_, p| now.saturating_duration_since(p.at) <= WINDOW);
                    }
                    self.tasks.retain(|_, pending| !pending.is_empty());
                    self.count = self.tasks.values().map(HashMap::len).sum();
                    if self.count >= TOCTOU_LIMIT {
                        self.clear();
                        gaps.push("lost race: pending check limit reached, earlier checks forgotten".to_owned());
                    }
                }
                let previous = self.tasks.entry(event.tid).or_default().insert(
                    path.to_string(),
                    Pending {
                        check: name.to_owned(),
                        absent: event.result == ENOENT,
                        at: now,
                    },
                );
                if previous.is_none() {
                    self.count += 1;
                }
            }
        }
        (findings, gaps)
    }
}

#[derive(Default)]
pub struct Builtin {
    config: Config,
    sensitive: HashSet<String>,
    history: History,
    races: Races,
}

#[derive(Default)]
pub struct Retro {
    pub violations: Vec<String>,
    pub gaps: Vec<String>,
}

impl Builtin {
    pub fn active(&self) -> bool {
        self.config.active()
    }
    #[cfg(test)]
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn relevant(&self, nr: u64) -> bool {
        let toctou = TOCTOU_CHECKS.contains(&nr) || TOCTOU_USES.contains(&nr) || TOCTOU_CHMODS.contains(&nr);
        (toctou && (self.config.create_restrict || !self.sensitive.is_empty()))
            || (self.config.create_restrict && (CONTENT_WRITES.contains(&nr) || TRANSFERS.contains(&nr)))
            || (self.config.lost_race && (toctou || matches!(nr, 86 | 88 | 265 | 266)))
    }
    pub fn configure(&mut self, config: Config, trusted: bool) -> Retro {
        let mut retro = Retro::default();
        let f1_before = !self.sensitive.is_empty();
        let f2_before = self.config.create_restrict;
        let added: Vec<String> = config
            .sensitive
            .iter()
            .filter(|p| !self.sensitive.contains(*p))
            .cloned()
            .collect();
        self.sensitive = config.sensitive.iter().cloned().collect();
        if !config.lost_race {
            self.races.clear();
        }
        self.config = config;
        let (f1, f2) = (!self.sensitive.is_empty(), self.config.create_restrict);
        if f1 && !f1_before {
            let why = "the first sensitive file";
            let h = &mut self.history;
            for summary in [h.checks.summary(why), h.created.summary(why), h.found.summary(why), h.gaps.summary(why)] {
                retro.gaps.extend(summary);
            }
        } else if f2 && !f2_before && !f1 {
            retro.gaps.extend(self.history.created.summary("the built-in create-then-restrict rule was enabled"));
        }
        for path in added {
            let found = self.history.found.remove(&path);
            let gaps = self.history.gaps.remove(&path);
            if !trusted {
                continue;
            }
            for Found { pattern, text, origin: o } in found {
                if self.config.sensitive_patterns & pattern == 0 {
                    continue;
                }
                retro.violations.push(format!(
                    "ANOTA_SYSCALL violation: pid={} tid={} {} ret={} ({F1_PREFIX}: {text})",
                    o.pid, o.tid, o.name, o.ret
                ));
            }
            for Gap { reason, origin: o } in gaps {
                retro.gaps.push(format!(
                    "pid={} tid={} {} ret={} ({F1_PREFIX}: {reason}; {path:?} became sensitive later)",
                    o.pid, o.tid, o.name, o.ret
                ));
            }
        }
        retro
    }
    pub fn observe(
        &mut self,
        event: &Event,
        observation: &Observation,
        name: &str,
        reported: &[(String, u8)],
        now: Instant,
    ) -> (Vec<String>, Vec<String>) {
        let (f1, f2) = (!self.sensitive.is_empty(), self.config.create_restrict);
        let outcome = self.history.observe(event, observation, name, f1, f2);
        let mut reported: HashSet<(String, u8)> = reported.iter().cloned().collect();
        let mut findings = Vec::new();
        let mut deferred = Vec::new();
        for (path, pattern, text) in outcome.f1 {
            if reported.contains(&(path.clone(), pattern)) {
                continue;
            }
            if self.sensitive.contains(&path) {
                if self.config.sensitive_patterns & pattern != 0 {
                    findings.push(format!("{F1_PREFIX}: {text}"));
                    reported.insert((path, pattern));
                }
            } else {
                deferred.push((path, pattern, text));
            }
        }
        if f2 {
            for (path, text) in outcome.f2 {
                if reported.insert((path, TOCTOU_CREATE_RESTRICT)) {
                    findings.push(format!("{F2_PREFIX}: {text}"));
                }
            }
        }
        let mut gaps = outcome.forgotten;
        for (path, pattern, text) in deferred {
            if !reported.contains(&(path.clone(), pattern)) {
                let seq = self.history.next();
                let found = Found {
                    pattern,
                    text,
                    origin: Origin::of(event, name),
                };
                if self.history.found.add(seq, &path, found, false) {
                    gaps.extend(self.history.found.forgot(f1));
                }
            }
        }
        let mut live: Vec<String> = Vec::new();
        for (path, reason, creation) in outcome.gaps {
            let line = if self.sensitive.contains(&path) {
                format!("{F1_PREFIX}: {reason}")
            } else if creation && f2 {
                format!("{F2_PREFIX}: {reason}")
            } else {
                let seq = self.history.next();
                let gap = Gap {
                    reason,
                    origin: Origin::of(event, name),
                };
                if self.history.gaps.add(seq, &path, gap, true) {
                    gaps.extend(self.history.gaps.forgot(f1));
                }
                continue;
            };
            if !live.contains(&line) {
                live.push(line);
            }
        }
        gaps.extend(live);
        if self.config.lost_race {
            let (races, race_gaps) = self.races.observe(event, observation, name, now);
            findings.extend(races);
            gaps.extend(race_gaps);
        }
        (findings, gaps)
    }
    pub fn incomplete(&mut self, tid: u32, observation: &Observation, all: bool) {
        if all {
            self.history.clear();
        } else {
            self.history.invalidate(observation);
        }
        self.races.forget_task(tid);
    }
    pub fn task_exited(&mut self, tid: u32) {
        self.races.forget_task(tid);
    }
    pub fn clear(&mut self) {
        self.history.clear();
        self.history.found.clear();
        self.history.gaps.clear();
        self.races.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Request;
    use crate::tests::{assert_accounted, peer, replace, toctou_event, INCOMPLETE_LINES, SIGNAL_TESTS, VIOLATION_LINES};
    use crate::Monitor;
    use syscall_tracepoint_common::{AT_FDCWD, CREATED, CREATE_UNKNOWN};

    const CWD: u64 = AT_FDCWD as u64;

    fn dir(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("anota-builtin-{name}-{}", std::process::id()));
        d.to_string_lossy().into_owned()
    }
    fn request(rules: &[&str], sensitive: &[&str]) -> Request {
        let mut r = replace(&[]);
        r.builtin_rules = rules.iter().map(|s| s.to_string()).collect();
        r.toctou_sensitive = sensitive.iter().map(|s| s.to_string()).collect();
        r
    }
    thread_local! {
        static SEEN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    fn start(request: Request) -> (Monitor, u64, u64) {
        VIOLATION_LINES.take();
        INCOMPLETE_LINES.take();
        SEEN.set(0);
        let mut m = Monitor::default();
        m.apply(request, peer()).unwrap();
        let id = *m.sessions.keys().next().unwrap();
        let g = m.sessions[&id].generation;
        (m, id, g)
    }
    fn violations() -> Vec<String> {
        VIOLATION_LINES.take()
    }
    fn incompletes() -> Vec<String> {
        let lines: Vec<String> = INCOMPLETE_LINES.with(|l| l.borrow()[SEEN.get()..].iter().map(|(_, line)| line.clone()).collect());
        SEEN.set(SEEN.get() + lines.len());
        lines
    }
    fn stat(id: u64, g: u64, path: &str, result: i64) -> Event {
        toctou_event(id, g, 262, [CWD, 0, 0, 0, 0, 0], result, path)
    }
    fn create(id: u64, g: u64, path: &str, mode: u32, fd: i64) -> Event {
        let mut e = toctou_event(id, g, 257, [CWD, 0, 0x241, 0o666, 0, 0], fd, path);
        e.flags = CREATED;
        e.created_mode = mode;
        e
    }
    fn write(id: u64, g: u64, fd: u64) -> Event {
        toctou_event(id, g, 1, [fd, 0, 0, 0, 0, 0], 5, "")
    }
    fn chmod(id: u64, g: u64, path: &str, mode: u64) -> Event {
        toctou_event(id, g, 90, [0, mode, 0, 0, 0, 0], 0, path)
    }
    fn mkdir(id: u64, g: u64, path: &str, result: i64) -> Event {
        toctou_event(id, g, 83, [0, 0o755, 0, 0, 0, 0], result, path)
    }
    fn two(id: u64, g: u64, nr: u64, args: [u64; 6], result: i64, first: &str, second: &str) -> Event {
        let mut e = toctou_event(id, g, nr, args, result, first);
        e.paths[1][..second.len()].copy_from_slice(second.as_bytes());
        e.path_len[1] = second.len() as u32;
        e
    }

    #[test]
    fn snapshot_fields_parse_and_unknown_rule_names_are_noted_once() {
        let plain: Request = serde_json::from_str(r#"{"version":1,"action":"replace","pid":1}"#).unwrap();
        assert!(plain.builtin_rules.is_empty() && plain.toctou_sensitive.is_empty());
        let r: Request = serde_json::from_str(
            r#"{"version":1,"action":"replace","pid":1,"builtin_rules":["create-then-restrict","lost-race","bogus"],
                "toctou_sensitive":["/a//b/../c","relative","/a/c","/d"]}"#,
        )
        .unwrap();
        let (config, notes) = Config::parse(&r.builtin_rules, &r.toctou_sensitive, &r.toctou_sensitive_patterns);
        assert_eq!(
            config,
            Config {
                create_restrict: true,
                lost_race: true,
                sensitive: vec!["/a/c".into(), "/d".into()],
                sensitive_patterns: BOTH_PATTERNS,
            }
        );
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("unknown built-in rule \"bogus\" ignored"), "{notes:?}");
        assert!(notes[1].contains("\"relative\" ignored (not absolute)"), "{notes:?}");
        assert!(notes.iter().all(|n| n.starts_with("ANOTA_SYSCALL note: ") && !n.contains("violation")));
        let (mut m, id, g) = start(request(&[LOST_RACE, "bogus"], &[]));
        assert!(m.sessions[&id].builtin.config().lost_race && !m.sessions[&id].builtin.config().create_restrict);
        assert_eq!(m.notes.len(), 1);
        m.apply(request(&[LOST_RACE, "bogus"], &["/x"]), peer()).unwrap();
        assert_eq!(m.notes.len(), 1);
        assert_eq!(m.sessions[&id].generation, g);
        assert_eq!(m.sessions[&id].builtin.config().sensitive, vec!["/x".to_string()]);
        m.apply(request(&[], &[]), peer()).unwrap();
        assert!(!m.sessions[&id].builtin.active());
        let many: Vec<String> = (0..1100).map(|i| format!("/s/{i}")).collect();
        let (config, notes) = Config::parse(&[], &many, &[]);
        assert_eq!((config.sensitive.len(), notes.len()), (MAX_SENSITIVE, 1));
    }

    #[test]
    fn sensitive_files_are_judged_retroactively_in_either_order() {
        let d = dir("f1");
        let (key, early) = (format!("{d}/key"), format!("{d}/early"));
        let pid = std::process::id();
        let expected = [
            format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} OPENAT ret=701 (TOCTOU (sensitive data): \
                 NEWFSTATAT then OPENAT on {key:?} (check-then-use on a sensitive file))"
            ),
            format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} CHMOD ret=0 (TOCTOU (sensitive data): \
                 {key:?} was created with mode 0o644 and later restricted to 0o600 by CHMOD (exposed meanwhile))"
            ),
        ];
        let (mut m, id, g) = start(request(&[], &[]));
        m.event(stat(id, g, &key, -2));
        m.event(create(id, g, &key, 0o644, 701));
        assert!(violations().is_empty());
        m.apply(request(&[], &[&key]), peer()).unwrap();
        assert_eq!(violations(), expected[..1]);
        m.event(write(id, g, 701));
        m.event(chmod(id, g, &key, 0o600));
        assert_eq!(violations(), expected[1..]);
        assert_eq!(m.sessions[&id].stats.violations, 2);
        m.event(create(id, g, &early, 0o640, 702));
        m.event(chmod(id, g, &early, 0o600));
        assert!(violations().is_empty());
        m.apply(request(&[], &[&key, &early]), peer()).unwrap();
        assert_eq!(
            violations(),
            [format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} CHMOD ret=0 (TOCTOU (sensitive data): \
                 {early:?} was created with mode 0o640 and later restricted to 0o600 by CHMOD (exposed meanwhile))"
            )]
        );
        m.apply(request(&[], &[&key, &early]), peer()).unwrap();
        assert!(violations().is_empty());
        assert!(incompletes().is_empty());
        assert_accounted(&m);
        let (mut m, id, g) = start(request(&[], &[&key]));
        m.event(stat(id, g, &key, -2));
        m.event(create(id, g, &key, 0o644, 701));
        m.event(write(id, g, 701));
        m.event(chmod(id, g, &key, 0o600));
        assert_eq!(violations(), expected);
        let other = format!("{d}/other");
        m.event(stat(id, g, &other, -2));
        m.event(create(id, g, &other, 0o644, 703));
        m.event(chmod(id, g, &other, 0o600));
        assert!(violations().is_empty() && incompletes().is_empty());
        assert_accounted(&m);
    }

    #[test]
    fn the_pattern_selection_narrows_what_f1_reports() {
        let d = dir("patterns");
        let key = format!("{d}/key");
        let pid = std::process::id();
        let check_use = format!(
            "ANOTA_SYSCALL violation: pid={pid} tid={pid} OPENAT ret=701 (TOCTOU (sensitive data): \
             NEWFSTATAT then OPENAT on {key:?} (check-then-use on a sensitive file))"
        );
        let create_restrict = format!(
            "ANOTA_SYSCALL violation: pid={pid} tid={pid} CHMOD ret=0 (TOCTOU (sensitive data): \
             {key:?} was created with mode 0o644 and later restricted to 0o600 by CHMOD (exposed meanwhile))"
        );
        let with = |patterns: &[&str], sensitive: &[&str]| {
            let mut r = request(&[], sensitive);
            r.toctou_sensitive_patterns = patterns.iter().map(|s| s.to_string()).collect();
            r
        };
        let run = |patterns: &[&str], retro: bool| {
            let first: Vec<&str> = if retro { Vec::new() } else { vec![key.as_str()] };
            let (mut m, id, g) = start(with(patterns, &first));
            m.event(stat(id, g, &key, -2));
            m.event(create(id, g, &key, 0o644, 701));
            if retro {
                m.apply(with(patterns, &[&key]), peer()).unwrap();
            }
            m.event(write(id, g, 701));
            m.event(chmod(id, g, &key, 0o600));
            let lines = violations();
            assert_eq!(m.sessions[&id].stats.violations, lines.len() as u64);
            assert!(incompletes().is_empty());
            assert_accounted(&m);
            lines
        };
        for retro in [false, true] {
            for patterns in [&[][..], &[CHECK_THEN_USE, CREATE_THEN_RESTRICT][..], &["bogus"][..]] {
                assert_eq!(run(patterns, retro), [check_use.clone(), create_restrict.clone()], "{patterns:?} {retro}");
            }
            assert_eq!(run(&[CREATE_THEN_RESTRICT], retro), [create_restrict.clone()], "{retro}");
            assert_eq!(run(&[CHECK_THEN_USE], retro), [check_use.clone()], "{retro}");
            assert_eq!(run(&[CREATE_THEN_RESTRICT, "bogus"], retro), [create_restrict.clone()], "{retro}");
        }
        let (config, notes) = Config::parse(&[], &[], &["bogus".to_string()]);
        assert_eq!(config.sensitive_patterns, BOTH_PATTERNS);
        assert!(notes.len() == 1 && notes[0].contains("unknown toctou_sensitive pattern \"bogus\" ignored"), "{notes:?}");
        let plain: Request = serde_json::from_str(r#"{"version":1,"action":"replace","pid":1}"#).unwrap();
        assert!(plain.toctou_sensitive_patterns.is_empty());
    }

    #[test]
    fn a_growing_sensitive_set_resets_no_history() {
        let d = dir("keep");
        let (spool, key) = (format!("{d}/spool"), format!("{d}/key"));
        let annotated = |scope: &str, rule: &str, sensitive: &[&str]| {
            let mut r = request(&[], sensitive);
            r.operations.insert(scope.into(), (vec![], vec![(1, rule).into()]));
            r
        };
        let (mut m, id, g) = start(annotated("TOCTOU_CHECK", &spool, &[]));
        m.event(stat(id, g, &spool, -2));
        m.event(create(id, g, &key, 0o644, 704));
        m.apply(annotated("TOCTOU_CHECK", &spool, &[&key]), peer()).unwrap();
        assert_eq!(m.sessions[&id].generation, g);
        assert!(m.sessions[&id].toctou.checks.contains_key(&spool));
        m.event(mkdir(id, g, &spool, 0));
        let lines = violations();
        assert!(lines.len() == 1 && lines[0].contains("TOCTOU: NEWFSTATAT then MKDIR"), "{lines:?}");
        m.apply(annotated("TOCTOU", "/unrelated", &[&key]), peer()).unwrap();
        let g2 = m.sessions[&id].generation;
        assert_ne!(g2, g);
        m.event(chmod(id, g2, &key, 0o600));
        let lines = violations();
        assert!(lines.len() == 1 && lines[0].contains("TOCTOU (sensitive data): ") && lines[0].contains("by CHMOD"), "{lines:?}");
        assert!(incompletes().is_empty());
    }

    #[test]
    fn a_finding_is_reported_once() {
        let d = dir("once");
        let key = format!("{d}/key");
        let sequence = |m: &mut Monitor, id: u64, g: u64| {
            m.event(create(id, g, &key, 0o644, 705));
            m.event(write(id, g, 705));
            m.event(chmod(id, g, &key, 0o600));
            violations()
        };
        let mut r = request(&[CREATE_THEN_RESTRICT], &[&key]);
        r.operations.insert("TOCTOU".into(), (vec![], vec![(2, format!("{d}/").as_str()).into()]));
        let (mut m, id, g) = start(r);
        let lines = sequence(&mut m, id, g);
        assert!(lines.len() == 1 && lines[0].contains("(TOCTOU: "), "{lines:?}");
        let (mut m, id, g) = start(request(&[CREATE_THEN_RESTRICT], &[&key]));
        let lines = sequence(&mut m, id, g);
        assert!(lines.len() == 1 && lines[0].contains("(TOCTOU (sensitive data): "), "{lines:?}");
        let (mut m, id, g) = start(request(&[CREATE_THEN_RESTRICT], &[]));
        let lines = sequence(&mut m, id, g);
        assert!(lines.len() == 1 && lines[0].contains("(TOCTOU (built-in create-then-restrict): "), "{lines:?}");
        m.apply(request(&[CREATE_THEN_RESTRICT], &[&key]), peer()).unwrap();
        assert!(violations().is_empty());
    }

    #[test]
    fn builtin_create_then_restrict_needs_a_write_before_the_restriction() {
        let d = dir("f2");
        let pid = std::process::id();
        let (mut m, id, g) = start(request(&[CREATE_THEN_RESTRICT], &[]));
        let path = |name: &str| format!("{d}/{name}");
        let a = path("a");
        m.event(create(id, g, &a, 0o644, 710));
        m.event(write(id, g, 710));
        m.event(chmod(id, g, &a, 0o600));
        assert_eq!(
            violations(),
            [format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} CHMOD ret=0 (TOCTOU (built-in create-then-restrict): \
                 {a:?} was created with mode 0o644 and later restricted to 0o600 by CHMOD (written while exposed))"
            )]
        );
        let b = path("b");
        m.event(create(id, g, &b, 0o600, 711));
        m.event(write(id, g, 711));
        m.event(chmod(id, g, &b, 0o600));
        let c = path("c");
        m.event(create(id, g, &c, 0o644, 712));
        m.event(chmod(id, g, &c, 0o600));
        m.event(write(id, g, 712));
        m.event(chmod(id, g, &c, 0o600));
        let e = path("e");
        m.event(create(id, g, &e, 0o644, 713));
        m.event(write(id, g, 713));
        let (f, other) = (path("f"), path("f-other"));
        m.event(create(id, g, &f, 0o644, 714));
        m.event(create(id, g, &other, 0o644, 715));
        m.event(write(id, g, 715));
        m.event(chmod(id, g, &f, 0o600));
        assert!(violations().is_empty());
        let p = path("partial");
        m.event(create(id, g, &p, 0o644, 716));
        m.event(write(id, g, 716));
        m.event(chmod(id, g, &p, 0o640));
        assert!(violations().is_empty());
        m.event(chmod(id, g, &p, 0o600));
        let lines = violations();
        assert!(lines.len() == 1 && lines[0].contains("mode 0o644 and later restricted to 0o600"), "{lines:?}");
        let (tmp, fin) = (path("tmp"), path("final"));
        m.event(create(id, g, &tmp, 0o664, 717));
        m.event(write(id, g, 717));
        m.event(two(id, g, 82, [0; 6], 0, &tmp, &fin));
        m.event(toctou_event(id, g, 91, [717, 0o600, 0, 0, 0, 0], 0, ""));
        let lines = violations();
        assert!(lines.len() == 1 && lines[0].contains(" FCHMOD ret=0 ") && lines[0].contains(&format!("{fin:?} was created with mode 0o664")), "{lines:?}");
        let r = path("recreated");
        m.event(create(id, g, &r, 0o644, 718));
        m.event(write(id, g, 718));
        m.event(toctou_event(id, g, 87, [0; 6], 0, &r));
        m.event(create(id, g, &r, 0o600, 719));
        m.event(chmod(id, g, &r, 0o600));
        assert!(violations().is_empty());
        assert!(incompletes().is_empty());
        assert_accounted(&m);
        let (mut m, id, g) = start(request(&[], &[]));
        m.event(create(id, g, &a, 0o644, 710));
        m.event(write(id, g, 710));
        m.event(chmod(id, g, &a, 0o600));
        assert!(violations().is_empty() && incompletes().is_empty());
    }

    #[test]
    fn builtin_lost_race_pairs_a_check_with_the_contradicting_next_act() {
        let d = dir("f3");
        let pid = std::process::id();
        let (mut m, id, g) = start(request(&[LOST_RACE], &[]));
        let t0 = Instant::now();
        m.test_now = Some(t0);
        let path = |name: &str| format!("{d}/{name}");
        let p = path("dir");
        m.event(stat(id, g, &p, -2));
        m.event(mkdir(id, g, &p, -17));
        assert_eq!(
            violations(),
            [format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} MKDIR ret=-17 (lost race (built-in): \
                 NEWFSTATAT said {p:?} did not exist; MKDIR then failed with EEXIST)"
            )]
        );
        let q = path("gone");
        m.event(stat(id, g, &q, 0));
        m.event(toctou_event(id, g, 87, [0; 6], -2, &q));
        assert_eq!(
            violations(),
            [format!(
                "ANOTA_SYSCALL violation: pid={pid} tid={pid} UNLINK ret=-2 (lost race (built-in): \
                 NEWFSTATAT said {q:?} existed; UNLINK then failed with ENOENT)"
            )]
        );
        let r = path("opened");
        m.event(stat(id, g, &r, 0));
        m.event(toctou_event(id, g, 257, [CWD, 0, 0, 0, 0, 0], -2, &r));
        let x = path("exclusive");
        m.event(stat(id, g, &x, -2));
        m.event(toctou_event(id, g, 257, [CWD, 0, 0xC1, 0o600, 0, 0], -17, &x));
        let y = path("renamed-onto");
        m.event(toctou_event(id, g, 21, [0; 6], -2, &y));
        m.event(two(id, g, 316, [CWD, 0, CWD, 0, 1, 0], -17, &path("src"), &y));
        let z = path("symlinked");
        m.event(toctou_event(id, g, 6, [0; 6], -2, &z));
        m.event(toctou_event(id, g, 88, [0; 6], -17, &z));
        let w = path("linked");
        m.event(stat(id, g, &w, -2));
        m.event(two(id, g, 86, [0; 6], -17, &path("old"), &w));
        let lines = violations();
        assert_eq!(lines.len(), 5, "{lines:?}");
        for (line, needle) in lines.iter().zip([
            format!("OPENAT ret=-2 (lost race (built-in): NEWFSTATAT said {r:?} existed; OPENAT then failed with ENOENT)"),
            format!("OPENAT ret=-17 (lost race (built-in): NEWFSTATAT said {x:?} did not exist; OPENAT then failed with EEXIST)"),
            format!("RENAMEAT2 ret=-17 (lost race (built-in): ACCESS said {y:?} did not exist;"),
            format!("SYMLINK ret=-17 (lost race (built-in): LSTAT said {z:?} did not exist;"),
            format!("LINK ret=-17 (lost race (built-in): NEWFSTATAT said {w:?} did not exist;"),
        ]) {
            assert!(line.contains(&needle), "{line} lacks {needle}");
        }
        let a = path("ok");
        m.event(stat(id, g, &a, -2));
        m.event(mkdir(id, g, &a, 0));
        let b = path("other-thread");
        m.event(stat(id, g, &b, -2));
        let mut act = mkdir(id, g, &b, -17);
        act.tid = pid + 1_000_000;
        m.event(act);
        let c = path("late");
        m.event(stat(id, g, &c, -2));
        m.test_now = Some(t0 + Duration::from_millis(1500));
        m.event(mkdir(id, g, &c, -17));
        let e = path("not-first");
        m.event(stat(id, g, &e, -2));
        m.event(toctou_event(id, g, 257, [CWD, 0, 0, 0, 0, 0], -2, &e));
        m.event(mkdir(id, g, &e, -17));
        let f = path("denied");
        m.event(stat(id, g, &f, -13));
        m.event(mkdir(id, g, &f, -17));
        let h = path("link-source");
        m.event(stat(id, g, &h, -2));
        m.event(two(id, g, 86, [0; 6], -17, &h, &path("elsewhere")));
        assert!(violations().is_empty());
        let mut check = stat(id, g, &b, -2);
        check.tid = pid + 1_000_000;
        m.event(check);
        m.event(act);
        assert_eq!(violations().len(), 1);
        let mut check = stat(id, g, &b, -2);
        check.tid = pid + 1_000_000;
        m.event(check);
        let before = m.sessions[&id].builtin.races.count;
        let mut exit = Event::empty();
        exit.kind = syscall_tracepoint_common::EVENT_EXIT;
        exit.session = id;
        exit.pid = pid;
        exit.tid = pid + 1_000_000;
        m.event(exit);
        let races = &m.sessions[&id].builtin.races;
        assert!(races.count == before - 1 && !races.tasks.contains_key(&(pid + 1_000_000)));
        assert!(incompletes().is_empty());
        assert_accounted(&m);
        let (mut m, id, g) = start(request(&[], &[]));
        m.event(stat(id, g, &p, -2));
        m.event(mkdir(id, g, &p, -17));
        assert!(violations().is_empty());
    }

    #[test]
    fn a_dangling_symlink_at_the_checked_name_pairs() {
        let d = std::path::PathBuf::from(dir("dangling"));
        std::fs::create_dir_all(&d).unwrap();
        let link = d.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(d.join("missing-target"), &link).unwrap();
        let link = link.to_string_lossy().into_owned();
        let (mut m, id, g) = start(request(&[LOST_RACE], &[]));
        m.event(stat(id, g, &link, -2));
        m.event(mkdir(id, g, &link, -17));
        let lines = violations();
        std::fs::remove_dir_all(&d).unwrap();
        assert!(lines.len() == 1 && lines[0].contains("missing-target\" did not exist; MKDIR then failed with EEXIST"), "{lines:?}");
    }

    #[test]
    fn the_history_is_bounded_and_forgetting_is_incomplete_only_where_it_matters() {
        let d = dir("bound");
        let (mut m, id, g) = start(request(&[], &[]));
        for i in 0..TOCTOU_LIMIT + 10 {
            m.event(stat(id, g, &format!("{d}/c{i}"), -2));
        }
        let checks = |m: &Monitor| m.sessions[&id].builtin.history.checks.len();
        assert_eq!(checks(&m), TOCTOU_LIMIT);
        assert!(!m.sessions[&id].builtin.history.checks.contains(&format!("{d}/c9")));
        assert!(m.sessions[&id].builtin.history.checks.contains(&format!("{d}/c10")));
        assert!(incompletes().is_empty());
        m.apply(request(&[], &[&format!("{d}/secret")]), peer()).unwrap();
        let lines = incompletes();
        assert!(
            lines.len() == 1 && lines[0].contains(&format!("10 pending checks were forgotten (limit {TOCTOU_LIMIT}) before the first sensitive file")),
            "{lines:?}"
        );
        for i in 0..TOCTOU_LIMIT {
            m.event(stat(id, g, &format!("{d}/n{i}"), -2));
        }
        let lines = incompletes();
        assert!(lines.len() == 1 && lines[0].contains(&format!("limit of {TOCTOU_LIMIT} pending checks reached; {TOCTOU_LIMIT} oldest forgotten")), "{lines:?}");
        assert_eq!(checks(&m), TOCTOU_LIMIT);
        assert_accounted(&m);
        let (mut m, id, g) = start(request(&[], &[&format!("{d}/secret")]));
        for i in 0..=TOCTOU_LIMIT {
            m.event(stat(id, g, &format!("{d}/c{i}"), -2));
        }
        let lines = incompletes();
        assert!(lines.len() == 1 && lines[0].contains(&format!(" NEWFSTATAT ret=-2 (built-in TOCTOU history: limit of {TOCTOU_LIMIT} pending checks reached; 1 oldest forgotten)")), "{lines:?}");
        let (mut m, id, g) = start(request(&[CREATE_THEN_RESTRICT], &[]));
        for i in 0..=TOCTOU_LIMIT {
            m.event(stat(id, g, &format!("{d}/c{i}"), -2));
        }
        assert!(incompletes().is_empty());
        for i in 0..=TOCTOU_LIMIT {
            m.event(create(id, g, &format!("{d}/k{i}"), 0o644, 720));
        }
        let lines = incompletes();
        assert!(lines.len() == 1 && lines[0].contains(&format!("limit of {TOCTOU_LIMIT} creation records reached")), "{lines:?}");
        assert_accounted(&m);
        let (mut m, id, g) = start(request(&[LOST_RACE], &[]));
        let t0 = Instant::now();
        m.test_now = Some(t0);
        for i in 0..TOCTOU_LIMIT {
            m.event(stat(id, g, &format!("{d}/r{i}"), -2));
        }
        m.test_now = Some(t0 + Duration::from_secs(2));
        for i in 0..TOCTOU_LIMIT {
            m.event(stat(id, g, &format!("{d}/s{i}"), -2));
        }
        assert!(incompletes().is_empty());
        assert_eq!(m.sessions[&id].builtin.races.count, TOCTOU_LIMIT);
        m.event(stat(id, g, &format!("{d}/one-more"), -2));
        let lines = incompletes();
        assert!(lines.len() == 1 && lines[0].contains("lost race: pending check limit reached"), "{lines:?}");
        assert_accounted(&m);
    }

    #[test]
    fn gaps_in_a_files_history_are_reported_when_it_becomes_sensitive() {
        let d = dir("gap");
        let key = format!("{d}/key");
        let pid = std::process::id();
        let unknown = |id: u64, g: u64| {
            let mut e = create(id, g, &key, 0, 706);
            e.flags = CREATE_UNKNOWN;
            e
        };
        let (mut m, id, g) = start(request(&[], &[]));
        m.event(unknown(id, g));
        assert!(incompletes().is_empty());
        m.apply(request(&[], &[&key]), peer()).unwrap();
        assert_eq!(
            incompletes(),
            [format!(
                "ANOTA_SYSCALL incomplete: session={id} pid={pid} tid={pid} OPENAT ret=706 (TOCTOU (sensitive data): \
                 creation outcome or initial mode unknown; {key:?} became sensitive later)"
            )]
        );
        m.event(unknown(id, g));
        let lines = incompletes();
        assert!(lines.len() == 1 && lines[0].ends_with("(TOCTOU (sensitive data): creation outcome or initial mode unknown)"), "{lines:?}");
        let (mut m, id, g) = start(request(&[CREATE_THEN_RESTRICT], &[]));
        m.event(unknown(id, g));
        let lines = incompletes();
        assert!(
            lines.len() == 1 && lines[0].ends_with("(TOCTOU (built-in create-then-restrict): creation outcome or initial mode unknown)"),
            "{lines:?}"
        );
        let mut gone = chmod(id, g, &format!("{d}/nr"), 0o600);
        gone.flags = NO_RETURN;
        m.event(gone);
        assert_eq!(incompletes().len(), 1);
        assert_accounted(&m);
    }

    #[test]
    fn records_follow_renames_and_stay_bounded() {
        let mut r: Records<u32> = Records::new("test records");
        r.add(1, "/d/a", 1, true);
        r.add(2, "/d/b", 2, true);
        r.add(3, "/e", 3, true);
        r.add(4, "/dx", 4, true);
        r.rename("/d", "/n", false);
        assert!(r.contains("/n/a") && r.contains("/n/b") && r.contains("/dx") && !r.contains("/d/a"));
        r.rename("/n/a", "/e", false);
        assert_eq!(r.remove("/e"), vec![1]);
        r.add(5, "/x", 5, true);
        r.add(6, "/y", 6, true);
        r.rename("/x", "/y", true);
        assert_eq!((r.remove("/x"), r.remove("/y")), (vec![6], vec![5]));
        assert_eq!(r.order.len(), r.items.values().map(Vec::len).sum::<usize>());
        let mut r: Records<u32> = Records::new("test records");
        for i in 0..TOCTOU_LIMIT as u64 {
            assert!(!r.add(i, &format!("/p{i}"), 0, true));
        }
        r.rename("/p0", "/moved", false);
        assert!(r.add(TOCTOU_LIMIT as u64, "/new", 0, true));
        assert!(!r.contains("/moved") && r.contains("/p1") && r.contains("/new") && r.len() == TOCTOU_LIMIT);
    }

    #[test]
    fn without_the_new_fields_nothing_is_reported() {
        let d = dir("old");
        let (mut m, id, g) = start(replace(&[]));
        let p = format!("{d}/p");
        m.event(stat(id, g, &p, -2));
        m.event(create(id, g, &p, 0o644, 707));
        m.event(write(id, g, 707));
        m.event(chmod(id, g, &p, 0o600));
        m.event(stat(id, g, &p, -2));
        m.event(mkdir(id, g, &p, -17));
        let mut e = create(id, g, &format!("{d}/u"), 0, 708);
        e.flags = CREATE_UNKNOWN;
        m.event(e);
        let mut e = chmod(id, g, &p, 0o600);
        e.flags = NO_RETURN;
        m.event(e);
        let session = &m.sessions[&id];
        assert!(!session.builtin.active());
        assert_eq!((session.stats.violations, session.stats.incomplete()), (0, 0));
        assert!(violations().is_empty() && incompletes().is_empty());
        assert!([1u64, 2, 4, 83, 86, 88, 90, 257, 262].iter().all(|nr| !session.builtin.relevant(*nr)));
    }

    #[test]
    fn retroactive_findings_get_the_violation_response_unless_the_session_is_untrusted() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let d = dir("abort");
        let key = format!("{d}/key");
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let abort = |sensitive: &[&str], pid: u32| Request {
            pid,
            on_violation: "abort".into(),
            ..request(&[], sensitive)
        };
        let (mut m, id, g) = start(abort(&[], root.id()));
        m.event(create(id, g, &key, 0o644, 709));
        m.event(chmod(id, g, &key, 0o600));
        m.apply(abort(&[&key], root.id()), peer()).unwrap();
        assert_eq!(violations().len(), 1);
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut m, id, g) = start(abort(&[], other.id()));
        m.event(create(id, g, &key, 0o644, 709));
        m.event(chmod(id, g, &key, 0o600));
        m.injected_losses = 1;
        m.apply(abort(&[&key], other.id()), peer()).unwrap();
        assert!(violations().is_empty() && m.sessions[&id].untrusted);
        std::thread::sleep(Duration::from_millis(100));
        assert!(other.try_wait().unwrap().is_none());
        other.kill().unwrap();
        other.wait().unwrap();
    }
}
