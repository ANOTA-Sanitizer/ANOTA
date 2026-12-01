mod backend;
mod btf;
mod builtin;
mod observe;
mod policy;

use anyhow::{bail, ensure, Context, Result};
use backend::Kernel;
use observe::Observer;
use policy::{
    parse_import_marker, validate_request, Observation, Policy, Request, TOCTOU_CHECK_USE,
    TOCTOU_CREATE_RESTRICT,
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use syscall_tracepoint_common::{
    syscall_name, Event, EVENT_EXIT, EVENT_FORK, EVENT_SYSCALL, IDENTITY_UNVERIFIED, NO_RETURN,
};
#[cfg(test)]
use syscall_tracepoint_common::{CREATED, CREATE_UNKNOWN, UMASK_VALID};

const MAX_REQUEST: u64 = 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

const GRACE: Duration = Duration::from_secs(1);
const MAX_HISTORY: usize = 1 << 16;
const MARKER_SESSION: u64 = u64::MAX;

struct Barrier {
    tx: mpsc::Sender<u64>,
    nonce: u64,
    seen: u64,
}

impl Barrier {
    fn start(kernel: &mut Kernel) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<u64>();
        let (tid_tx, tid_rx) = mpsc::channel();
        thread::Builder::new()
            .name("anota-barrier".into())
            .spawn(move || {
                let _ = tid_tx.send(unsafe { libc::gettid() } as u32);
                while let Ok(nonce) = rx.recv() {
                    unsafe { libc::syscall(libc::SYS_getppid, nonce) };
                }
            })?;
        let tid = tid_rx.recv().context("start barrier thread")?;
        let start = task_birth(std::process::id(), tid).context("barrier thread start time")?;
        kernel.install(MARKER_SESSION, 0, &[(tid, start)])?;
        Ok(Self {
            tx,
            nonce: 0,
            seen: 0,
        })
    }
}

struct Snapshot {
    policy: Rc<Policy>,
    superseded: Option<Instant>,
}

mod stats {
    #[derive(Default, Debug, Clone, Copy, PartialEq)]
    pub struct Stats {
        pub events: u64,
        pub violations: u64,
        incomplete: u64,
        pub lost: u64,
    }

    impl Stats {
        pub fn incomplete(&self) -> u64 {
            self.incomplete
        }
        pub fn count_incomplete(&mut self, session: u64, detail: std::fmt::Arguments) {
            self.incomplete += 1;
            let line = format!("ANOTA_SYSCALL incomplete: session={session} {detail}");
            #[cfg(test)]
            super::tests::INCOMPLETE_LINES.with(|lines| lines.borrow_mut().push((session, line.clone())));
            eprintln!("{line}");
        }
    }
}
use stats::Stats;

struct Session {
    pid: u32,
    birth: u64,
    owner: u32,
    aborted: HashSet<(u32, u64)>,
    interned: HashMap<String, u64>,
    kernel_armed: bool,
    root_retry: Option<Instant>,
    abort_pending: bool,
    abort_attempts: u32,
    arm_attempts: u32,
    raise_noted: bool,
    untrusted: bool,
    generation: u64,
    history: HashMap<u64, Snapshot>,
    active: bool,
    stopped: Option<Instant>,
    stats: Stats,
    toctou: Toctou,
    builtin: builtin::Builtin,
    import_marker: Option<[u64; 2]>,
    importing: HashSet<u32>,
}

#[derive(Default)]
struct Toctou {
    since: [u64; 2],
    rules: [Vec<String>; 2],
    checks: HashMap<String, String>,
    created: HashMap<String, u32>,
}

const TOCTOU_CHECKS: &[u64] = &[4, 6, 21, 262, 269, 332, 439];
const TOCTOU_USES: &[u64] = &[
    2, 257, 437, 85, 83, 258, 133, 259, 82, 264, 316, 87, 263, 84, 90, 268, 452, 92, 94, 260,
];
const TOCTOU_CHMODS: &[u64] = &[90, 91, 268, 452];
const TOCTOU_LIMIT: usize = 65536;

impl Toctou {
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
            let below = format!("{path}/");
            self.created.retain(|p, _| p != path && !p.starts_with(&below));
            self.checks.retain(|p, _| p != path && !p.starts_with(&below));
        }
    }
    fn forget(&mut self, path: &str) {
        let below = format!("{path}/");
        self.created.retain(|p, _| p != path && !p.starts_with(&below));
    }
    fn rename(&mut self, from: &str, to: &str, exchange: bool, policy: &Policy) {
        let moved = |p: &str, a: &str, b: &str| -> Option<String> {
            if p == a {
                Some(b.to_owned())
            } else {
                p.strip_prefix(&format!("{a}/")).map(|rest| format!("{b}/{rest}"))
            }
        };
        let old = std::mem::take(&mut self.created);
        for (path, mode) in old {
            let new = match moved(&path, from, to) {
                Some(p) => Some(p),
                None if exchange => Some(moved(&path, to, from).unwrap_or(path)),
                None if moved(&path, to, to).is_some() => None,
                None => Some(path),
            };
            if let Some(p) = new.filter(|p| policy.toctou(p) & TOCTOU_CREATE_RESTRICT != 0) {
                self.created.insert(p, mode);
            }
        }
    }
    fn new_generation(&mut self, policy: &Policy, generation: u64) {
        let [check, create] = policy.toctou_rules();
        if check != self.rules[0] {
            self.checks.clear();
            self.rules[0] = check;
            self.since[0] = generation;
        }
        if create != self.rules[1] {
            self.created.clear();
            self.rules[1] = create;
            self.since[1] = generation;
        }
    }

    fn observe(
        &mut self,
        event: &Event,
        observation: &Observation,
        policy: &Policy,
        current: &Policy,
        name: &str,
        incomplete: &mut Vec<&'static str>,
    ) -> Vec<(String, u8, String)> {
        let nr = event.syscall;
        let patterns: Vec<(&str, u8)> = observation
            .paths
            .iter()
            .map(|t| (t.value.as_str(), policy.toctou(&t.value)))
            .filter(|(p, m)| *m != 0 && !observation.deleted.iter().any(|d| d == p))
            .collect();
        let annotated: Vec<&str> = patterns.iter().map(|(p, _)| *p).collect();
        let selected = |pattern: u8| -> Vec<&str> {
            patterns.iter().filter(|(_, m)| m & pattern != 0).map(|(p, _)| *p).collect()
        };
        let check_use = selected(TOCTOU_CHECK_USE);
        let create_restrict = selected(TOCTOU_CREATE_RESTRICT);
        let mut findings = Vec::new();
        let returned = event.flags & NO_RETURN == 0;
        if !returned {
            let for_checks = TOCTOU_CHECKS.contains(&nr) || TOCTOU_USES.contains(&nr);
            let for_creations = TOCTOU_CHMODS.contains(&nr)
                || observe::creates(event)
                || matches!(nr, 87 | 263 | 84 | 82 | 264 | 316 | 83 | 258 | 133 | 259);
            let relevant = (for_checks && !check_use.is_empty())
                || (for_creations && !create_restrict.is_empty());
            let below = |p: &String, path: &str| p == path || p.starts_with(&format!("{path}/"));
            let tracked = |path: &str| {
                (for_creations && self.created.keys().any(|p| below(p, path)))
                    || (for_checks && self.checks.keys().any(|p| below(p, path)))
            };
            if relevant || observation.paths.iter().any(|t| tracked(&t.value)) {
                incomplete.push("TOCTOU: the syscall never returned, its outcome is unknown");
            }
            return findings;
        }
        let succeeded = event.result >= 0;
        if succeeded {
            match nr {
                87 | 263 | 84 => {
                    for target in &observation.paths {
                        self.forget(&target.value);
                    }
                }
                82 | 264 | 316 => {
                    if let [from, to] = &observation.operands[..] {
                        self.rename(from, to, nr == 316 && event.args[4] & 2 != 0, current);
                    }
                }
                _ => {}
            }
        }
        if annotated.is_empty() {
            return findings;
        }
        let seeds_checks = event.generation >= self.since[0];
        let seeds_creations = event.generation >= self.since[1];
        if succeeded && TOCTOU_USES.contains(&nr) && !observe::exclusive_create(event) {
            for path in &check_use {
                if let Some(check) = self.checks.remove(*path) {
                    findings.push((
                        path.to_string(),
                        TOCTOU_CHECK_USE,
                        format!("TOCTOU: {check} then {name} on {path:?} (check-then-use on an annotated path)"),
                    ));
                }
            }
        }
        if seeds_checks && TOCTOU_CHECKS.contains(&nr) && event.path_len[0] > 0 && !check_use.is_empty()
        {
            if self.checks.len() >= TOCTOU_LIMIT {
                self.checks.clear();
                incomplete.push("TOCTOU: pending check limit reached, earlier checks forgotten");
            }
            for path in &check_use {
                self.checks.insert(path.to_string(), name.to_owned());
            }
        }
        if succeeded && matches!(nr, 83 | 258 | 133 | 259) {
            for path in &annotated {
                self.created.remove(*path);
            }
        } else if succeeded && observe::creates(event) {
            match (observation.created, observation.created_mode) {
                (Some(true), Some(initial)) if seeds_creations => {
                    for path in &annotated {
                        self.created.remove(*path);
                    }
                    if initial & 0o077 != 0 && !create_restrict.is_empty() {
                        if self.created.len() >= TOCTOU_LIMIT {
                            self.created.clear();
                            incomplete.push("TOCTOU: creation record limit reached, earlier creations forgotten");
                        }
                        for path in &create_restrict {
                            self.created.insert(path.to_string(), initial);
                        }
                    }
                }
                (Some(true), Some(_)) => {}
                (Some(false), _) => {}
                _ => {
                    let mut dropped = false;
                    for path in &annotated {
                        dropped |= self.created.remove(*path).is_some();
                    }
                    if !create_restrict.is_empty() || dropped {
                        incomplete.push("TOCTOU: creation outcome or initial mode unknown");
                    }
                }
            }
        }
        if succeeded && TOCTOU_CHMODS.contains(&nr) {
            if let Some(new) = observation.mode {
                for path in &create_restrict {
                    if let Some(old) = self.created.get(*path).copied() {
                        if old & !new & 0o077 != 0 {
                            self.created.remove(*path);
                            findings.push((
                                path.to_string(),
                                TOCTOU_CREATE_RESTRICT,
                                format!(
                                    "TOCTOU: {path:?} was created with mode {old:#o} and later \
                                     restricted to {new:#o} by {name} (exposed meanwhile)"
                                ),
                            ));
                        } else {
                            self.created.insert(path.to_string(), new);
                        }
                    }
                }
            }
        }
        findings
    }
}

fn summary_line(id: u64, pid: u32, s: &Stats, status: &str) -> String {
    format!(
        "ANOTA_SYSCALL session end: session={id} pid={pid} events={} viol={} incomplete={} lost={} status={status}",
        s.events,
        s.violations,
        s.incomplete(),
        s.lost
    )
}

impl Session {
    fn status(&self, captured: bool) -> &'static str {
        if !captured {
            "uncaptured"
        } else if self.stats.violations > 0 {
            "violated"
        } else if self.stats.incomplete() > 0 || self.stats.lost > 0 {
            "incomplete"
        } else {
            "clean"
        }
    }
}

#[derive(Default)]
struct Monitor {
    kernel: Option<Kernel>,
    sessions: HashMap<u64, Session>,
    observer: Observer,
    sequence: u64,
    deprecations: std::collections::HashSet<String>,
    notes: std::collections::HashSet<String>,
    unattributed: u64,
    barrier: Option<Barrier>,
    #[cfg(test)]
    test_queue: std::collections::VecDeque<Event>,
    #[cfg(test)]
    injected_losses: u64,
    #[cfg(test)]
    test_now: Option<Instant>,
}

fn birth(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')')
        .context("malformed proc stat")?
        .1
        .split_whitespace()
        .nth(19)
        .context("missing proc starttime")?
        .parse()
        .context("invalid proc starttime")
}
struct Target {
    fd: std::os::fd::OwnedFd,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

fn arm_without_kernel() -> std::result::Result<(), String> {
    #[cfg(test)]
    if tests::INJECT_ARM_FAILURES
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return Err("injected arming failure".into());
    }
    Ok(())
}

fn drop_to(owner: u32) -> std::result::Result<(), i32> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    if unsafe { libc::syscall(libc::SYS_setresuid, owner, owner, owner) } != 0 {
        return Err(errno());
    }
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        return Err(errno());
    }
    Ok(())
}

fn signal_as(owner: u32, targets: Vec<Target>) -> Vec<std::result::Result<(), i32>> {
    if targets.is_empty() {
        return Vec::new();
    }
    let count = targets.len();
    #[cfg(test)]
    if tests::INJECT_SIGNAL_FAILURES
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return vec![Err(libc::EAGAIN); count];
    }
    let spawned = thread::Builder::new()
        .name("anota-abort".into())
        .spawn(move || {
            let dropped = drop_to(owner);
            targets
                .into_iter()
                .map(|target| {
                    let result = dropped.and_then(|()| {
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_pidfd_send_signal,
                                target.fd.as_raw_fd(),
                                libc::SIGABRT,
                                std::ptr::null::<libc::siginfo_t>(),
                                0,
                            )
                        };
                        if rc == 0 {
                            Ok(())
                        } else {
                            Err(errno())
                        }
                    });
                    result
                })
                .collect::<Vec<_>>()
        });
    let results = match spawned.map_err(|e| e.raw_os_error().unwrap_or(libc::EAGAIN)) {
        Ok(worker) => worker.join().map_err(|_| libc::EIO),
        Err(e) => Err(e),
    };
    match results {
        Ok(results) => results,
        Err(e) => vec![Err(e); count],
    }
}

#[cfg(test)]
fn status_field(status: &str, name: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .map(|v| v.split_whitespace().filter_map(|n| n.parse().ok()).collect())
        .unwrap_or_default()
}

fn tids(pid: u32) -> Result<Vec<u32>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        result.push(entry?.file_name().to_string_lossy().parse()?);
    }
    ensure!(!result.is_empty(), "target has no tasks");
    Ok(result)
}

fn task_birth(pid: u32, tid: u32) -> Option<u64> {
    const PF_EXITING: u64 = 0x4;
    let stat = fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?;
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let flags: u64 = fields.get(6)?.parse().ok()?;
    if flags & PF_EXITING != 0 || matches!(fields.first(), Some(&"Z" | &"X" | &"x")) {
        return None;
    }
    fields.get(19)?.parse().ok()
}

fn install_tasks(kernel: &mut Kernel, session: u64, generation: u64, pid: u32, tids: &[u32]) -> Result<()> {
    let births: Vec<_> = tids.iter().map(|tid| task_birth(pid, *tid)).collect();
    let entries: Vec<(u32, u64)> = tids
        .iter()
        .zip(&births)
        .filter_map(|(tid, birth)| birth.map(|b| (*tid, b)))
        .collect();
    kernel.install(session, generation, &entries)?;
    for (tid, birth) in tids.iter().zip(births) {
        if birth.is_none() || task_birth(pid, *tid) != birth {
            kernel.unwatch(*tid, session);
        }
    }
    Ok(())
}

impl Monitor {
    fn apply(&mut self, request: Request, peer: libc::ucred) -> Result<()> {
        validate_request(&request)?;
        let owner = fs::metadata(format!("/proc/{}", request.pid))
            .context("target process disappeared")?
            .uid();
        ensure!(
            peer.uid == 0 || owner == peer.uid,
            "target is owned by a different user"
        );
        let started = birth(request.pid)?;
        let import_marker = request.import_marker.as_deref().map(parse_import_marker).transpose()?;
        let existing = self.sessions.iter().find_map(|(id, s)| {
            (s.pid == request.pid && s.birth == started && s.active).then_some(*id)
        });
        if request.action == "stop" {
            if let Some(id) = existing {
                self.end_session(id)?;
            }
            return Ok(());
        }
        let cwd = fs::read_link(format!("/proc/{}/cwd", request.pid))?;
        let key = request.snapshot_key(&cwd)?;
        let (config, notes) = builtin::Config::parse(&request.builtin_rules, &request.toctou_sensitive, &request.toctou_sensitive_patterns);
        for note in notes {
            if self.notes.len() < 1024 && self.notes.insert(note.clone()) {
                eprintln!("{note}");
            }
        }
        if let Some(id) = existing {
            let session = self.sessions.get_mut(&id).unwrap();
            if let Some(&known) = session.interned.get(&key) {
                let same_lifetime = known >= session.toctou.since[0].max(session.toctou.since[1])
                    && session
                        .history
                        .get(&known)
                        .is_some_and(|snap| snap.policy.toctou_rules() == session.toctou.rules);
                if same_lifetime {
                    if known != session.generation {
                        if let Some(kernel) = &mut self.kernel {
                            kernel.update(id, known)?;
                        }
                        let now = Instant::now();
                        if let Some(old) = session.history.get_mut(&session.generation) {
                            old.superseded = Some(now);
                        }
                        session.history.get_mut(&known).unwrap().superseded = None;
                        session.generation = known;
                        let policy = session.history[&known].policy.clone();
                        session.toctou.new_generation(&policy, known);
                    }
                    self.configure(id, config);
                    self.set_import_marker(id, import_marker);
                    return Ok(());
                }
            }
        }
        let policy = Policy::compile(&request, &cwd)?;
        if let Some(id) = existing {
            if self.sessions[&id].toctou.rules != policy.toctou_rules() && !self.sync_ring() {
                self.sessions.get_mut(&id).unwrap().stats.count_incomplete(
                    id,
                    format_args!(
                        "(events before a TOCTOU scope change were not all processed in time; \
                         their TOCTOU correlation may be missing)"
                    ),
                );
            }
        }
        if let Some(kernel) = &self.kernel {
            ensure!(
                !policy.abort || kernel.lifetimes_verified,
                "the abort response needs task identity verification (kernel BTF with \
                 task_struct.start_boottime); not available on this kernel"
            );
        }
        for rule in &policy.deprecated {
            if self.deprecations.len() < 1024 && self.deprecations.insert(rule.clone()) {
                eprintln!(
                    "ANOTA_SYSCALL deprecation: {rule} uses policy_version 1 semantics \
                     (recursive '*', textual IP); set ANOTA_POLICY_VERSION=2"
                );
            }
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("session counter overflow")?;
        let generation = self.sequence;
        let toctou_rules = policy.toctou_rules();
        let policy = Rc::new(policy);
        if let Some(id) = existing {
            let session = self.sessions.get_mut(&id).unwrap();
            ensure!(
                session.history.len() < MAX_HISTORY,
                "policy history limit reached: {} snapshots are still referenced",
                session.history.len()
            );
            session.history.insert(
                generation,
                Snapshot {
                    policy,
                    superseded: None,
                },
            );
            if let Some(kernel) = &mut self.kernel {
                if let Err(e) = kernel.update(id, generation) {
                    session.history.remove(&generation);
                    return Err(e);
                }
            }
            if let Some(old) = session.history.get_mut(&session.generation) {
                old.superseded = Some(Instant::now());
            }
            session.generation = generation;
            session.interned.insert(key, generation);
            if let Some(snapshot) = session.history.get(&generation) {
                let policy = snapshot.policy.clone();
                session.toctou.new_generation(&policy, generation);
            }
            self.configure(id, config);
            self.set_import_marker(id, import_marker);
        } else {
            let task_ids = tids(request.pid)?;
            let id = generation;
            self.observer.seed(id, request.pid, &task_ids)?;
            self.sessions.insert(
                id,
                Session {
                    pid: request.pid,
                    birth: started,
                    generation,
                    history: HashMap::from([(
                        generation,
                        Snapshot {
                            policy,
                            superseded: None,
                        },
                    )]),
                    active: true,
                    stopped: None,
                    stats: Stats::default(),
                    toctou: Toctou {
                        since: [generation; 2],
                        rules: toctou_rules,
                        ..Toctou::default()
                    },
                    owner: peer.uid,
                    interned: HashMap::from([(key.clone(), generation)]),
                    aborted: HashSet::new(),
                    kernel_armed: false,
                    root_retry: None,
                    abort_pending: false,
                    abort_attempts: 0,
                    arm_attempts: 0,
                    raise_noted: false,
                    untrusted: false,
                    builtin: builtin::Builtin::default(),
                    import_marker: None,
                    importing: HashSet::new(),
                },
            );
            if let Some(kernel) = &mut self.kernel {
                if let Err(e) = install_tasks(kernel, id, generation, request.pid, &task_ids) {
                    let _ = kernel.disable(id);
                    kernel.forget(id);
                    self.sessions.remove(&id);
                    return Err(e);
                }
                let extra = tids(request.pid)?;
                install_tasks(kernel, id, generation, request.pid, &extra)?;
            }
            self.configure(id, config);
            self.set_import_marker(id, import_marker);
        }
        Ok(())
    }
    fn set_import_marker(&mut self, id: u64, marker: Option<[u64; 2]>) {
        if let Some(session) = self.sessions.get_mut(&id) {
            if session.import_marker != marker {
                session.importing.clear();
            }
            session.import_marker = marker;
        }
    }
    fn configure(&mut self, id: u64, config: builtin::Config) {
        if config.active() {
            self.record_losses();
        }
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        let trusted = !session.untrusted;
        let retro = session.builtin.configure(config, trusted);
        for gap in &retro.gaps {
            session.stats.count_incomplete(id, format_args!("{gap}"));
        }
        if retro.violations.is_empty() {
            return;
        }
        session.stats.violations += retro.violations.len() as u64;
        for line in &retro.violations {
            #[cfg(test)]
            tests::VIOLATION_LINES.with(|lines| lines.borrow_mut().push(line.clone()));
            eprintln!("{line}");
        }
        let policy = session.history.get(&session.generation).map(|s| s.policy.clone());
        if policy.as_ref().is_some_and(|p| p.raise_requested) && !session.raise_noted {
            session.raise_noted = true;
            eprintln!(
                "ANOTA_SYSCALL note: the raise response cannot interrupt a completed syscall; \
                 kernel findings of session {id} are logged"
            );
        }
        if trusted && policy.is_some_and(|p| p.abort) {
            self.abort(id);
        }
    }
    fn end_session(&mut self, id: u64) -> Result<()> {
        if let Some(kernel) = &mut self.kernel {
            kernel.disable(id)?;
        }
        if let Some(session) = self.sessions.get_mut(&id) {
            session.active = false;
            session.stopped = Some(Instant::now());
            if let Some(current) = session.history.get_mut(&session.generation) {
                current.superseded = Some(Instant::now());
            }
        }
        Ok(())
    }

    fn event(&mut self, event: Event) {
        if event.session != MARKER_SESSION && event.flags & IDENTITY_UNVERIFIED != 0 {
            self.observer.distrust(event.tid);
            let consequence = if event.kind == EVENT_FORK {
                "the new child is not monitored"
            } else {
                "not evaluated"
            };
            let what = match event.kind {
                EVENT_SYSCALL => format!(
                    "{} ret={}",
                    syscall_name(event.syscall)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("SYSCALL_{}", event.syscall)),
                    event.result
                ),
                EVENT_FORK => format!("FORK child={}", event.result),
                _ => "EXIT".to_owned(),
            };
            if let Some(session) = self.sessions.get_mut(&event.session) {
                session.stats.count_incomplete(
                    event.session,
                    format_args!(
                        "pid={} tid={} {what} (task identity could not be verified; {consequence})",
                        event.pid, event.tid
                    ),
                );
                self.taint(event.session);
            } else {
                self.unattributed += 1;
                eprintln!(
                    "ANOTA_SYSCALL incomplete: unattributed pid={} tid={} {what} (task identity \
                     could not be verified, event of unknown session {}; {consequence})",
                    event.pid, event.tid, event.session
                );
            }
            return;
        }
        if event.session == MARKER_SESSION {
            if let Some(barrier) = &mut self.barrier {
                if event.kind == EVENT_SYSCALL && event.syscall == 110 {
                    barrier.seen = barrier.seen.max(event.args[0]);
                }
            }
            return;
        }
        let consequential = self
            .sessions
            .get(&event.session)
            .and_then(|s| s.history.get(&event.generation).map(|snap| (s, snap)))
            .is_some_and(|(s, snap)| snap.policy.abort || snap.policy.has_toctou() || s.builtin.active());
        if consequential {
            self.record_losses();
        }
        let observation = self.observer.observe(&event);
        if !observation.incomplete.is_empty()
            && event.result >= 0
            && event.flags & NO_RETURN == 0
            && matches!(event.syscall, 82 | 264 | 316 | 87 | 263 | 84 | 86 | 265 | 88 | 266 | 80 | 81)
            && self.sessions.contains_key(&event.session)
        {
            self.taint(event.session);
        }
        if event.kind != EVENT_SYSCALL {
            if event.kind == EVENT_EXIT {
                if let Some(session) = self.sessions.get_mut(&event.session) {
                    session.builtin.task_exited(event.tid);
                    session.importing.remove(&event.tid);
                }
            }
            return;
        }
        let now = self.now();
        if env::var_os("ANOTA_SYSCALL_TRACE").is_some() {
            eprintln!("ANOTA_SYSCALL trace: session={} generation={} pid={} tid={} syscall={} result={} {:?}",
                event.session,event.generation,event.pid,event.tid,event.syscall,event.result,observation);
        }
        let name = syscall_name(event.syscall)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("SYSCALL_{}", event.syscall));
        let Some(session) = self.sessions.get_mut(&event.session) else {
            self.unattributed += 1;
            eprintln!(
                "ANOTA_SYSCALL incomplete: unattributed pid={} tid={} {name} ret={} (event of unknown session {}; not evaluated)",
                event.pid, event.tid, event.result, event.session
            );
            return;
        };
        if event.syscall == 110 {
            if let Some([a, b]) = session.import_marker {
                if event.args[0] == a && event.args[1] == b {
                    if event.args[2] != 0 {
                        session.importing.insert(event.tid);
                    } else {
                        session.importing.remove(&event.tid);
                    }
                    return;
                }
            }
        }
        if matches!(event.syscall, 59 | 322) && event.result == 0 {
            session.importing.remove(&event.tid);
            session.importing.remove(&event.pid);
        }
        let importing = session.importing.contains(&event.tid);
        session.stats.events += 1;
        let Some(snapshot) = session.history.get(&event.generation) else {
            session.stats.count_incomplete(
                event.session,
                format_args!(
                    "pid={} tid={} {name} ret={} (policy generation {} unavailable; not evaluated)",
                    event.pid, event.tid, event.result, event.generation
                ),
            );
            return;
        };
        let policy = snapshot.policy.clone();
        let current = session
            .history
            .get(&session.generation)
            .map(|s| s.policy.clone())
            .unwrap_or_else(|| policy.clone());
        let mut violations = policy.evaluate_with(&event, &observation, importing);
        let mut gaps = Vec::new();
        let mut builtin_gaps = Vec::new();
        let findings = if session.untrusted || observation.untrusted {
            Vec::new()
        } else if !observation.incomplete.is_empty() {
            let lifetime = matches!(event.syscall, 82 | 264 | 316 | 87 | 263 | 84 | 90 | 91 | 268 | 452)
                || observe::creates(&event);
            if lifetime {
                session.toctou.clear();
            } else {
                session.toctou.invalidate(&observation);
            }
            session.builtin.incomplete(event.tid, &observation, lifetime);
            Vec::new()
        } else {
            let annotated = session
                .toctou
                .observe(&event, &observation, &policy, &current, &name, &mut gaps);
            let reported: Vec<(String, u8)> = annotated.iter().map(|(p, pattern, _)| (p.clone(), *pattern)).collect();
            let (builtin, more) = session.builtin.observe(&event, &observation, &name, &reported, now);
            builtin_gaps = more;
            annotated.into_iter().map(|(_, _, text)| text).chain(builtin).collect()
        };
        for finding in findings {
            violations.push(format!(
                "ANOTA_SYSCALL violation: pid={} tid={} {name} ret={} ({finding})",
                event.pid, event.tid, event.result
            ));
        }
        for gap in gaps.into_iter().map(str::to_owned).chain(builtin_gaps) {
            session.stats.count_incomplete(
                event.session,
                format_args!("pid={} tid={} {name} ret={} ({gap})", event.pid, event.tid, event.result),
            );
        }
        session.stats.violations += violations.len() as u64;
        for message in &violations {
            #[cfg(test)]
            tests::VIOLATION_LINES.with(|lines| lines.borrow_mut().push(message.clone()));
            eprintln!("{message}");
        }
        if !violations.is_empty() && policy.raise_requested && !session.raise_noted {
            session.raise_noted = true;
            eprintln!(
                "ANOTA_SYSCALL note: the raise response cannot interrupt a completed syscall; \
                 kernel findings of session {} are logged",
                event.session
            );
        }
        let abort = !violations.is_empty()
            && policy.abort
            && !observation.untrusted
            && !session.untrusted
            && observation.incomplete.is_empty();
        if !observation.incomplete.is_empty() {
            let toctou_relevant = (policy.has_toctou()
                && (TOCTOU_CHECKS.contains(&event.syscall)
                    || TOCTOU_USES.contains(&event.syscall)
                    || TOCTOU_CHMODS.contains(&event.syscall)))
                || session.builtin.relevant(event.syscall);
            let effect = if policy.constrains_with(&event, &observation, importing) || toctou_relevant {
                "the policy could not be fully evaluated"
            } else {
                "no rule applied to this operation"
            };
            session.stats.count_incomplete(
                event.session,
                format_args!(
                    "pid={} tid={} {name} ret={} ({}; {effect})",
                    event.pid,
                    event.tid,
                    event.result,
                    observation.incomplete.join("; ")
                ),
            );
        }
        if abort {
            self.record_losses();
        }
        if abort && self.sessions.get(&event.session).is_some_and(|s| !s.untrusted) {
            self.abort(event.session);
        }
    }
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.test_now {
            return now;
        }
        Instant::now()
    }
    fn abort(&mut self, id: u64) {
        if let Some(session) = self.sessions.get_mut(&id) {
            session.abort_pending = true;
        }
        self.deliver_abort(id);
    }
    fn deliver_abort(&mut self, id: u64) {
        const ATTEMPTS: u32 = 10;
        self.record_losses();
        let Some(session) = self.sessions.get(&id) else {
            return;
        };
        if !session.abort_pending || session.untrusted {
            return;
        }
        let (owner, pid, start, armed) = (session.owner, session.pid, session.birth, session.kernel_armed);
        if !armed {
            let result = match &mut self.kernel {
                Some(kernel) => kernel.abort(id, owner).map_err(|e| format!("{e:#}")),
                None => arm_without_kernel(),
            };
            let session = self.sessions.get_mut(&id).unwrap();
            match result {
                Ok(()) => session.kernel_armed = true,
                Err(e) => {
                    session.arm_attempts += 1;
                    let terminal = session.arm_attempts >= ATTEMPTS;
                    eprintln!(
                        "ANOTA_SYSCALL abort: session={id} could not arm the kernel ({e}; {})",
                        if terminal { "giving up" } else { "will retry" }
                    );
                    if terminal {
                        session.kernel_armed = true;
                        session.stats.count_incomplete(
                            id,
                            format_args!("(abort feedback: could not arm the kernel ({e}); descendants are not aborted)"),
                        );
                    }
                }
            }
        }
        let session = &self.sessions[&id];
        let root_done = session.aborted.contains(&(pid, start));
        if !root_done
            && !session.root_retry.is_some_and(|t| t.elapsed() < Duration::from_millis(100))
        {
            let root = pidfd(pid)
                .ok_or_else(errno)
                .and_then(|fd| match birth(pid) {
                    Ok(b) if b == start => Ok(Target { fd }),
                    _ => Err(libc::ESRCH),
                });
            let result = match root {
                Ok(target) => signal_as(owner, vec![target]).pop().unwrap_or(Err(libc::EIO)),
                Err(e) => Err(e),
            };
            let session = self.sessions.get_mut(&id).unwrap();
            match result {
                Ok(()) => {
                    session.aborted.insert((pid, start));
                    eprintln!(
                        "ANOTA_SYSCALL abort: session={id} sent SIGABRT to root pid {pid}; other monitored \
                         tasks receive it at their next syscall (post-effect: the syscall already completed)"
                    );
                }
                Err(libc::ESRCH) => {
                    session.aborted.insert((pid, start));
                    eprintln!(
                        "ANOTA_SYSCALL abort: session={id} root pid {pid} already exited; monitored tasks \
                         receive SIGABRT at their next syscall"
                    );
                }
                Err(e) => {
                    session.abort_attempts += 1;
                    session.root_retry = Some(Instant::now());
                    let terminal = e == libc::EPERM || session.abort_attempts >= ATTEMPTS;
                    eprintln!(
                        "ANOTA_SYSCALL abort: session={id} could not signal root pid {pid} (errno {e}; {})",
                        if terminal { "giving up" } else { "will retry" }
                    );
                    if terminal {
                        session.aborted.insert((pid, start));
                        session.stats.count_incomplete(
                            id,
                            format_args!("(abort feedback: could not signal root pid {pid}, errno {e})"),
                        );
                    }
                }
            }
        }
        let session = self.sessions.get_mut(&id).unwrap();
        if session.kernel_armed && session.aborted.contains(&(pid, start)) {
            session.abort_pending = false;
        }
    }
    fn taint(&mut self, id: u64) {
        if let Some(session) = self.sessions.get_mut(&id) {
            session.untrusted = true;
            session.abort_pending = false;
            session.toctou.clear();
            session.builtin.clear();
        }
        if let Some(kernel) = &mut self.kernel {
            kernel.disarm(id);
        }
    }
    fn record_losses(&mut self) {
        #[allow(unused_mut)]
        let mut lost = self.kernel.as_mut().map(Kernel::new_losses).unwrap_or(0);
        #[cfg(test)]
        {
            lost += std::mem::take(&mut self.injected_losses);
        }
        if lost == 0 {
            return;
        }
        self.account_losses(lost);
    }
    fn account_losses(&mut self, lost: u64) {
        let ids: Vec<_> = self.sessions.keys().copied().collect();
        for id in &ids {
            self.sessions.get_mut(id).unwrap().stats.lost += lost;
            self.taint(*id);
        }
        eprintln!(
            "ANOTA_SYSCALL incomplete: {lost} events lost (ring/map capacity); coverage is incomplete for sessions {ids:?}"
        );
    }
    fn maintain(&mut self, now: Instant) {
        let pending: Vec<u64> = self
            .sessions
            .iter()
            .filter_map(|(id, s)| s.abort_pending.then_some(*id))
            .collect();
        for id in pending {
            self.deliver_abort(id);
        }
        let in_flight = self.in_flight();
        if self.sync_ring() {
            self.maintain_with(now, false, in_flight, true);
        }
    }
    fn in_flight(&self) -> HashSet<(u64, u64)> {
        match &self.kernel {
            Some(kernel) => kernel.in_flight(),
            None => HashSet::new(),
        }
    }
    fn sync_ring(&mut self) -> bool {
        let Some(barrier) = &mut self.barrier else {
            return self.drain_all();
        };
        barrier.nonce += 1;
        let target = barrier.nonce;
        if barrier.tx.send(target).is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            let more = self.drain();
            if self.barrier.as_ref().is_some_and(|b| b.seen >= target) {
                return true;
            }
            if !more {
                thread::sleep(Duration::from_millis(1));
            }
        }
        false
    }
    fn shutdown(&mut self) -> Vec<(u64, Stats, &'static str)> {
        let active: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(id, s)| s.active.then_some(*id))
            .collect();
        for id in active {
            if let Err(e) = self.end_session(id) {
                eprintln!("ANOTA_SYSCALL monitor warning: ending session {id}: {e:#}");
            }
        }
        if self.sessions.is_empty() {
            return Vec::new();
        }
        thread::sleep(GRACE);
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let in_flight = self.in_flight();
            let synced = self.sync_ring();
            let done = synced && !in_flight.iter().any(|(s, _)| self.sessions.contains_key(s));
            if done || Instant::now() >= deadline {
                self.finish_aborts();
                return self.maintain_with(Instant::now(), true, in_flight, synced);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn finish_aborts(&mut self) {
        for _ in 0..10 {
            let pending: Vec<u64> = self
                .sessions
                .iter()
                .filter_map(|(id, s)| s.abort_pending.then_some(*id))
                .collect();
            if pending.is_empty() {
                break;
            }
            for id in pending {
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.root_retry = None;
                }
                self.deliver_abort(id);
            }
        }
        for (id, session) in &mut self.sessions {
            if session.abort_pending {
                session.stats.count_incomplete(*id, format_args!("(ended with abort feedback undelivered)"));
            }
        }
    }
    fn maintain_with(
        &mut self,
        now: Instant,
        shutdown: bool,
        in_flight: HashSet<(u64, u64)>,
        synced: bool,
    ) -> Vec<(u64, Stats, &'static str)> {
        self.record_losses();
        let captured = self.kernel.is_some();
        let old = |t: Option<Instant>| t.is_some_and(|t| now.saturating_duration_since(t) >= GRACE);
        let mut ended = Vec::new();
        for (id, session) in &mut self.sessions {
            let id = *id;
            session.history.retain(|generation, snapshot| {
                !old(snapshot.superseded) || in_flight.contains(&(id, *generation))
            });
            let history = &session.history;
            session.interned.retain(|_, generation| history.contains_key(generation));
            let busy = in_flight.iter().filter(|(s, _)| *s == id).count();
            if shutdown {
                if busy > 0 || !synced {
                    session.stats.count_incomplete(
                        id,
                        format_args!(
                            "(ended by daemon shutdown with {busy} syscall(s) in flight{}; not evaluated)",
                            if synced { "" } else { " and undrained events" }
                        ),
                    );
                }
                ended.push(id);
            } else if !session.active && old(session.stopped) && busy == 0 && !session.abort_pending {
                ended.push(id);
            }
        }
        let mut summaries = Vec::new();
        for id in ended {
            let session = self.sessions.remove(&id).unwrap();
            self.observer.forget_session(id);
            if let Some(kernel) = &mut self.kernel {
                kernel.forget(id);
            }
            let s = session.stats;
            summaries.push((id, s, session.status(captured)));
            eprintln!("{}", summary_line(id, session.pid, &s, session.status(captured)));
        }
        summaries
    }
    fn drain_all(&mut self) -> bool {
        for _ in 0..256 {
            if !self.drain() {
                return true;
            }
        }
        false
    }
    fn drain(&mut self) -> bool {
        for _ in 0..4096 {
            #[cfg(test)]
            if let Some(event) = self.test_queue.pop_front() {
                self.event(event);
                continue;
            }
            let event = self.kernel.as_mut().and_then(Kernel::next);
            if let Some(event) = event {
                self.event(event);
            } else {
                return false;
            }
        }
        true
    }
}

struct Command {
    request: Request,
    peer: libc::ucred,
    reply: mpsc::SyncSender<String>,
}

fn connection(mut stream: UnixStream, tx: mpsc::Sender<Command>, allowed_uid: u32) -> Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    ensure!(rc == 0, "SO_PEERCRED failed");
    ensure!(
        peer.uid == allowed_uid || peer.uid == 0,
        "unauthorized control client"
    );
    let mut reader = BufReader::new(stream.try_clone()?);
    loop {
        stream.set_read_timeout(None)?;
        if reader.fill_buf()?.is_empty() {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut framed = true;
        let outcome = (|| -> Result<String> {
            let mut line = Vec::new();
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "control message not completed within 3 s");
                stream.set_read_timeout(Some(remaining))?;
                let available = match reader.fill_buf() {
                    Ok(bytes) => bytes,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        bail!("control message not completed within 3 s")
                    }
                    Err(e) => return Err(e.into()),
                };
                ensure!(!available.is_empty(), "connection closed inside a control message");
                if let Some(end) = available.iter().position(|b| *b == b'\n') {
                    line.extend_from_slice(&available[..=end]);
                    reader.consume(end + 1);
                    break;
                }
                let n = available.len();
                line.extend_from_slice(available);
                reader.consume(n);
                ensure!(line.len() as u64 <= MAX_REQUEST, "oversized control message");
            }
            ensure!(line.len() as u64 <= MAX_REQUEST, "oversized control message");
            let request: Request =
                serde_json::from_slice(&line).context("invalid policy JSON")?;
            framed = false;
            let (reply, rx) = mpsc::sync_channel(1);
            tx.send(Command {
                request,
                peer,
                reply,
            })?;
            rx.recv_timeout(Duration::from_secs(10))
                .context("monitor did not acknowledge policy")
        })();
        let (reply, fatal) = match outcome {
            Ok(reply) => (reply, false),
            Err(e) => (
                format!("ERR {}\n", format!("{e:#}").replace(['\n', '\r'], " ")),
                framed,
            ),
        };
        stream.write_all(reply.as_bytes())?;
        if fatal {
            return Ok(());
        }
    }
}

fn main() -> Result<()> {
    let mut socket = PathBuf::from(
        env::var("ANOTA_SYSCALL_SOCKET").unwrap_or_else(|_| "/tmp/anota_syscall.sock".into()),
    );
    let mut bpf = PathBuf::from("target/bpfel-unknown-none/release/syscall-tracepoint");
    let mut control_only = env::var_os("ANOTA_SYSCALL_SKIP_EBPF").is_some();
    let mut ring_bytes = None;
    let mut uid = env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| unsafe { libc::geteuid() });
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = args.next().context("--socket requires a path")?.into(),
            "--bpf" => bpf = args.next().context("--bpf requires an object path")?.into(),
            "--uid" => uid = args.next().context("--uid requires a uid")?.parse()?,
            "--control-only" => control_only = true,
            "--ring-bytes" => {
                ring_bytes = Some(args.next().context("--ring-bytes requires a size")?.parse()?)
            }
            "--help" => {
                println!("syscall-tracepoint [--bpf OBJECT] [--socket PATH] [--uid UID] [--control-only] [--ring-bytes N]");
                return Ok(());
            }
            _ => bail!("unknown argument {arg}"),
        }
    }
    let mut monitor = Monitor::default();
    if control_only {
        eprintln!("ANOTA_SYSCALL control-only mode: NO kernel syscall capture");
    } else {
        let mut kernel = Kernel::load(&bpf, ring_bytes)?;
        monitor.barrier = Some(Barrier::start(&mut kernel)?);
        monitor.kernel = Some(kernel);
    }
    let listener = UnixListener::bind(&socket).with_context(|| {
        format!(
            "bind {}; remove a stale socket only after checking no daemon owns it",
            socket.display()
        )
    })?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(socket.as_os_str().as_bytes())?;
        ensure!(
            unsafe { libc::chown(path.as_ptr(), uid, u32::MAX) } == 0,
            "chown control socket failed"
        );
    }
    let inode = fs::metadata(&socket)?.ino();

    unsafe {
        libc::signal(libc::SIGINT, stop_signal as *const () as libc::sighandler_t);
        libc::signal(
            libc::SIGTERM,
            stop_signal as *const () as libc::sighandler_t,
        );
    }
    let (tx, rx) = mpsc::channel();
    eprintln!(
        "ANOTA_SYSCALL monitor ready: {} (client uid={uid})",
        socket.display()
    );
    {
        let tx = tx.clone();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    let mut stream = stream;
                    let _ = stream.write_all(b"ERR too many control connections\n");
                    continue;
                }
                connections.fetch_add(1, Ordering::Relaxed);
                let (tx, connections) = (tx.clone(), connections.clone());
                thread::spawn(move || {
                    if let Err(e) = connection(stream, tx, uid) {
                        eprintln!("ANOTA_SYSCALL control error: {e:#}");
                    }
                    connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
    }
    let mut last_report = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(2)) {
            Ok(command) => {
                let command: Command = command;
                let reply = match monitor.apply(command.request, command.peer) {
                    Ok(()) => "OK\n".to_string(),
                    Err(e) => format!("ERR {}\n", format!("{e:#}").replace(['\n', '\r'], " ")),
                };
                let _ = command.reply.send(reply);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        monitor.drain();
        if last_report.elapsed() > Duration::from_secs(1) {
            if let Some(kernel) = &monitor.kernel {
                let live = kernel.live_sessions();
                let ended: Vec<_> = monitor
                    .sessions
                    .iter()
                    .filter_map(|(id, s)| (s.active && !live.contains(id)).then_some(*id))
                    .collect();
                for id in ended {
                    if let Err(e) = monitor.end_session(id) {
                        eprintln!("ANOTA_SYSCALL monitor warning: ending session {id}: {e:#}");
                    }
                }
            }
            monitor.maintain(Instant::now());
            last_report = Instant::now();
        }
    }
    let _ = monitor.shutdown();
    if let Some(kernel) = &monitor.kernel {
        let (records, bytes) = (kernel.ring_records, kernel.ring_bytes);
        if records > 0 {
            eprintln!(
                "ANOTA_SYSCALL ring usage: records={records} bytes={bytes} average={} bytes/record \
                 ({} records per MiB of ring)",
                bytes / records,
                (1u64 << 20) * records / bytes
            );
        }
    }
    if fs::metadata(&socket).is_ok_and(|m| m.ino() == inode) {
        fs::remove_file(&socket)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    thread_local! {
        pub(crate) static INCOMPLETE_LINES: std::cell::RefCell<Vec<(u64, String)>> =
            const { std::cell::RefCell::new(Vec::new()) };
        pub(crate) static VIOLATION_LINES: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    fn reported(session: u64) -> u64 {
        INCOMPLETE_LINES.with(|lines| lines.borrow().iter().filter(|(s, _)| *s == session).count() as u64)
    }
    pub(crate) fn assert_accounted(monitor: &Monitor) {
        for (id, session) in &monitor.sessions {
            assert_eq!(session.stats.incomplete(), reported(*id), "session {id}: unreported increments");
        }
    }
    fn assert_ended_accounted(ended: &[(u64, Stats, &'static str)]) {
        for (id, stats, _) in ended {
            assert_eq!(stats.incomplete(), reported(*id), "session {id}: unreported increments");
        }
    }
    #[test]
    fn every_incomplete_increment_is_reported_with_its_reason() {
        INCOMPLETE_LINES.take();
        let dir = std::env::temp_dir().join(format!("anota-accounting-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let mut request = replace(&["getppid"]);
        request.operations.insert("READ".into(), (vec![], vec![(1, "/secret").into()]));
        request.operations.insert("TOCTOU".into(), (vec![], vec![(2, format!("{d}/").as_str()).into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let lines = || INCOMPLETE_LINES.with(|l| l.borrow().iter().map(|(_, l)| l.clone()).collect::<Vec<_>>());
        let last = || lines().last().cloned().unwrap_or_default();
        let mut chdir = toctou_event(id, g, 80, [0; 6], -2, "");
        chdir.flags = syscall_tracepoint_common::PATH_ERROR[0];
        monitor.event(chdir);
        assert!(last().contains("CHDIR ret=-2") && last().contains("no rule applied"), "{}", last());
        let mut read = toctou_event(id, g, 0, [987_654, 0, 0, 0, 0, 0], 4, "");
        read.path_len[0] = 0;
        monitor.event(read);
        assert!(last().contains("cannot resolve fd") && last().contains("could not be fully evaluated"), "{}", last());
        monitor.event(toctou_event(id, 999_999, 39, [0; 6], 1, ""));
        assert!(last().contains("policy generation 999999 unavailable"), "{}", last());
        let mut gone = toctou_event(id, g, 83, [0, 0o755, 0, 0, 0, 0], 0, &format!("{d}/never"));
        gone.flags = NO_RETURN;
        monitor.event(gone);
        assert!(last().contains("MKDIR") && last().contains("never returned"), "{}", last());
        let mut unknown = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &format!("{d}/new"));
        unknown.flags = CREATE_UNKNOWN;
        monitor.event(unknown);
        assert!(last().contains("OPENAT ret=3"), "{}", last());
        assert_accounted(&monitor);
        let mut unverified = toctou_event(id, g, 39, [0; 6], 1, "");
        unverified.flags = IDENTITY_UNVERIFIED;
        monitor.event(unverified);
        assert!(last().contains(" GETPID ret=1 (task identity could not be verified; not evaluated)"), "{}", last());
        let mut fork = unverified;
        fork.kind = EVENT_FORK;
        fork.result = 4_242;
        monitor.event(fork);
        assert!(last().contains(" FORK child=4242 (task identity could not be verified; the new child"), "{}", last());
        let before = lines().len();
        let mut stray = toctou_event(424_242, g, 39, [0; 6], 1, "");
        monitor.event(stray);
        stray.flags = IDENTITY_UNVERIFIED;
        monitor.event(stray);
        assert_eq!(lines().len(), before);
        assert_eq!(monitor.unattributed, 2);
        assert_accounted(&monitor);
        let ended = monitor.maintain_with(Instant::now(), true, HashSet::from([(id, g)]), true);
        assert!(last().contains("ended by daemon shutdown with 1 syscall(s) in flight"), "{}", last());
        assert_ended_accounted(&ended);
        assert!(ended[0].1.incomplete() >= 7, "{ended:?}");
        let prefix = format!("ANOTA_SYSCALL incomplete: session={id} ");
        assert!(lines().iter().all(|l| l.starts_with(&prefix) && !l.contains("violation")), "{:?}", lines());
    }
    #[test]
    fn acknowledged_replacement_retains_old_policy_versions_and_rejects_bad_updates() {
        let pid = std::process::id();
        let peer = libc::ucred {
            pid: pid as i32,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let mut monitor = Monitor::default();
        let request = || Request {
            version: 1,
            action: "replace".into(),
            pid,
            ..Default::default()
        };
        let mut blocked = request();
        blocked.blocked.push("getppid".into());
        monitor.apply(blocked, peer).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let old = monitor.sessions[&id].generation;
        let mut bad = request();
        bad.blocked.push("typo".into());
        assert!(monitor.apply(bad, peer).is_err());
        assert_eq!(monitor.sessions[&id].generation, old);
        monitor.apply(request(), peer).unwrap();
        let new = monitor.sessions[&id].generation;
        let mut event = Event::empty();
        event.syscall = 110;
        event.pid = pid;
        assert_eq!(
            monitor.sessions[&id].history[&old]
                .policy
                .evaluate(&event, &Default::default())
                .len(),
            1
        );
        assert!(monitor.sessions[&id].history[&new]
            .policy
            .evaluate(&event, &Default::default())
            .is_empty());
        let mut stop = request();
        stop.action = "stop".into();
        monitor.apply(stop, peer).unwrap();
        assert!(!monitor.sessions[&id].active);
        monitor.apply(request(), peer).unwrap();
        assert!(monitor
            .sessions
            .iter()
            .any(|(other, s)| *other != id && s.active));
    }

    pub(crate) fn peer() -> libc::ucred {
        libc::ucred {
            pid: std::process::id() as i32,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }
    pub(crate) fn replace(blocked: &[&str]) -> Request {
        Request {
            version: 1,
            action: "replace".into(),
            pid: std::process::id(),
            blocked: blocked.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }
    fn stop() -> Request {
        Request {
            action: "stop".into(),
            ..replace(&[])
        }
    }
    #[test]
    fn more_than_8192_scope_transitions_keep_history_bounded() {
        let mut monitor = Monitor::default();
        let later = || Instant::now() + 2 * GRACE;
        for i in 0..20_000 {
            let names: &[&str] = if i % 2 == 0 { &["getppid"] } else { &[] };
            monitor.apply(replace(names), peer()).unwrap();
            if i % 1000 == 999 {
                monitor.maintain_with(later(), false, HashSet::new(), true);
            }
        }
        assert_eq!(monitor.sessions.len(), 1);
        let session = monitor.sessions.values().next().unwrap();
        assert!(session.history.len() <= 1000, "{}", session.history.len());
        assert!(session.history.contains_key(&session.generation));
        monitor.maintain_with(later(), false, HashSet::new(), true);
        assert_eq!(monitor.sessions.values().next().unwrap().history.len(), 1);
    }
    #[test]
    fn snapshots_survive_while_recent_or_referenced_by_an_in_flight_syscall() {
        let mut monitor = Monitor::default();
        monitor.apply(replace(&["getppid"]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let first = monitor.sessions[&id].generation;
        monitor.apply(replace(&[]), peer()).unwrap();
        monitor.apply(replace(&["getpid"]), peer()).unwrap();
        let second = first + 1;
        monitor.maintain_with(Instant::now(), false, HashSet::new(), true);
        assert_eq!(monitor.sessions[&id].history.len(), 3);
        let later = Instant::now() + 2 * GRACE;
        monitor.maintain_with(later, false, HashSet::from([(id, first)]), true);
        let history = &monitor.sessions[&id].history;
        assert!(history.contains_key(&first) && !history.contains_key(&second));
        let mut event = Event::empty();
        event.kind = EVENT_SYSCALL;
        event.session = id;
        event.generation = first;
        event.syscall = 110;
        event.pid = std::process::id();
        event.tid = std::process::id();
        monitor.event(event);
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
        event.generation = second;
        monitor.event(event);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), 1);
        assert_eq!(monitor.sessions[&id].status(true), "violated");
        let line = summary_line(id, 7, &monitor.sessions[&id].stats, monitor.sessions[&id].status(true));
        assert!(line.contains(" viol=1 ") && line.ends_with(" status=violated"), "{line}");
        assert!(!line.contains("violation"), "{line}");
    }
    #[test]
    fn stop_start_cycles_retire_sessions() {
        let mut monitor = Monitor::default();
        for i in 0..10_000 {
            monitor.apply(replace(&["getppid"]), peer()).unwrap();
            monitor.apply(stop(), peer()).unwrap();
            if i % 500 == 499 {
                monitor.maintain_with(Instant::now() + 2 * GRACE, false, HashSet::new(), true);
                assert!(monitor.sessions.is_empty(), "{}", monitor.sessions.len());
            }
        }
        monitor.apply(replace(&[]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        monitor.apply(stop(), peer()).unwrap();
        monitor.maintain_with(Instant::now() + 2 * GRACE, false, HashSet::from([(id, id)]), true);
        assert!(monitor.sessions.contains_key(&id));
        monitor.maintain_with(Instant::now() + 2 * GRACE, false, HashSet::new(), true);
        assert!(monitor.sessions.is_empty());
    }
    #[test]
    fn incomplete_events_and_unknown_sessions_are_never_clean() {
        let mut monitor = Monitor::default();
        let mut request = replace(&[]);
        request
            .operations
            .insert("READ".into(), (vec![], vec![(1, "/secret").into()]));
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let mut event = Event::empty();
        event.kind = EVENT_SYSCALL;
        event.session = id;
        event.generation = monitor.sessions[&id].generation;
        event.pid = std::process::id();
        event.tid = std::process::id();
        event.syscall = 0;
        event.args[0] = 987_654;
        monitor.event(event);
        let session = &monitor.sessions[&id];
        assert_eq!((session.stats.events, session.stats.incomplete()), (1, 1));
        assert_accounted(&monitor);
        let session = &monitor.sessions[&id];
        assert_eq!(session.status(true), "incomplete");
        assert_eq!(session.status(false), "uncaptured");
        event.session = 12345;
        monitor.event(event);
        assert_eq!(monitor.unattributed, 1);
        monitor.maintain_with(Instant::now(), true, HashSet::new(), true);
        assert!(monitor.sessions.is_empty());
    }
    #[test]
    fn retirement_waits_for_the_ring_barrier_and_shutdown_never_certifies_unfinished() {
        let mut monitor = Monitor::default();
        let (tx, _rx) = mpsc::channel();
        monitor.barrier = Some(Barrier {
            tx,
            nonce: 0,
            seen: 0,
        });
        monitor.apply(replace(&["getppid"]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        monitor.apply(stop(), peer()).unwrap();
        monitor.sessions.get_mut(&id).unwrap().stopped = Some(Instant::now() - 2 * GRACE);
        monitor.maintain(Instant::now() + 2 * GRACE);
        assert!(monitor.sessions.contains_key(&id));
        let mut marker = Event::empty();
        marker.kind = EVENT_SYSCALL;
        marker.session = MARKER_SESSION;
        marker.syscall = 110;
        marker.args[0] = 1;
        marker.tid = 424242;
        monitor.event(marker);
        assert_eq!(monitor.barrier.as_ref().unwrap().seen, 1);
        assert_eq!(monitor.sessions[&id].stats.events, 0);
        let ended = monitor.maintain_with(Instant::now(), true, HashSet::from([(id, id)]), true);
        assert_eq!(ended.len(), 1);
        assert!(ended[0].1.incomplete() > 0 && ended[0].2 != "clean", "{ended:?}");
        assert_ended_accounted(&ended);
        monitor.apply(replace(&[]), peer()).unwrap();
        let ended = monitor.maintain_with(Instant::now(), true, HashSet::new(), false);
        assert!(ended[0].1.incomplete() > 0 && ended[0].2 != "clean", "{ended:?}");
        assert_ended_accounted(&ended);
        monitor.apply(replace(&[]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let ended = monitor.shutdown();
        assert!(monitor.sessions.is_empty());
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].0, id);
        assert!(ended[0].1.incomplete() > 0 && ended[0].2 != "clean", "{ended:?}");
        assert_ended_accounted(&ended);
    }
    #[test]
    fn shutdown_waits_the_grace_period_before_trusting_a_successful_drain() {
        let mut monitor = Monitor::default();
        monitor.apply(replace(&[]), peer()).unwrap();
        let started = Instant::now();
        let ended = monitor.shutdown();
        assert!(started.elapsed() >= GRACE, "finalized after {:?}", started.elapsed());
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].1.incomplete(), 0, "{ended:?}");
    }
    pub(crate) fn toctou_event(id: u64, generation: u64, nr: u64, args: [u64; 6], result: i64, path: &str) -> Event {
        let mut e = Event::empty();
        e.kind = EVENT_SYSCALL;
        e.session = id;
        e.generation = generation;
        e.pid = std::process::id();
        e.tid = std::process::id();
        e.syscall = nr;
        e.args = args;
        e.result = result;
        e.paths[0][..path.len()].copy_from_slice(path.as_bytes());
        e.path_len[0] = path.len() as u32;
        e
    }
    #[test]
    fn toctou_scopes_select_the_pattern() {
        let dir = std::env::temp_dir().join(format!("anota-toctou-scopes-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let mut request = replace(&[]);
        for (scope, sub) in [("TOCTOU_CHECK", "check"), ("TOCTOU_CREATE", "create"), ("TOCTOU", "both")] {
            request.operations.insert(
                scope.into(),
                (vec![], vec![(2, format!("{d}/{sub}/").as_str()).into()]),
            );
        }
        request
            .operations
            .get_mut("TOCTOU_CHECK")
            .unwrap()
            .1
            .push((1, format!("{d}/create/union").as_str()).into());
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let sequence = |m: &mut Monitor, path: &str| {
            m.event(toctou_event(id, g, 262, [cwd, 0, 0, 0, 0, 0], -2, path));
            let mut create = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, path);
            create.flags = CREATED;
            create.created_mode = 0o644;
            m.event(create);
            m.event(toctou_event(id, g, 262, [cwd, 0, 0, 0, 0, 0], 0, path));
            m.event(toctou_event(id, g, 257, [cwd, 0, 0, 0, 0, 0], 4, path));
            m.event(toctou_event(id, g, 90, [0, 0o600, 0, 0, 0, 0], 0, path));
            let stats = &m.sessions[&id].stats;
            (stats.violations, stats.incomplete())
        };
        assert_eq!(sequence(&mut monitor, &format!("{d}/check/key")), (2, 0));
        assert_eq!(sequence(&mut monitor, &format!("{d}/create/key")), (3, 0));
        assert_eq!(sequence(&mut monitor, &format!("{d}/both/key")), (6, 0));
        assert_eq!(sequence(&mut monitor, &format!("{d}/create/union")), (9, 0));
        let unknown = |m: &mut Monitor, path: &str| {
            let mut e = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, path);
            e.flags = CREATE_UNKNOWN;
            m.event(e);
            m.sessions[&id].stats.incomplete()
        };
        assert_eq!(unknown(&mut monitor, &format!("{d}/check/unknown")), 0);
        assert_eq!(unknown(&mut monitor, &format!("{d}/create/unknown")), 1);
        for i in 0..TOCTOU_LIMIT {
            monitor.event(toctou_event(id, g, 262, [cwd, 0, 0, 0, 0, 0], -2, &format!("{d}/check/c{i}")));
            let mut create =
                toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &format!("{d}/create/k{i}"));
            create.flags = CREATED;
            create.created_mode = 0o644;
            monitor.event(create);
        }
        let full = |m: &Monitor| {
            let t = &m.sessions[&id].toctou;
            (t.checks.len(), t.created.len(), m.sessions[&id].stats.incomplete())
        };
        let before = full(&monitor);
        assert_eq!((before.0, before.1), (TOCTOU_LIMIT, TOCTOU_LIMIT));
        monitor.event(toctou_event(id, g, 262, [cwd, 0, 0, 0, 0, 0], -2, &format!("{d}/create/other")));
        let mut create =
            toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &format!("{d}/check/other"));
        create.flags = CREATED;
        create.created_mode = 0o644;
        monitor.event(create);
        assert_eq!(full(&monitor), before);
        monitor.event(toctou_event(id, g, 262, [cwd, 0, 0, 0, 0, 0], -2, &format!("{d}/check/one-more")));
        assert_eq!(full(&monitor), (1, TOCTOU_LIMIT, before.2 + 1));
        let switch = format!("{d}/switch/key");
        let rule = |scope: &str| {
            let mut request = replace(&[]);
            request
                .operations
                .insert(scope.into(), (vec![], vec![(1, switch.as_str()).into()]));
            request
        };
        let mut monitor = Monitor::default();
        monitor.apply(rule("TOCTOU_CHECK"), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g_check = monitor.sessions[&id].generation;
        monitor.apply(rule("TOCTOU_CREATE"), peer()).unwrap();
        let g_create = monitor.sessions[&id].generation;
        assert_ne!(g_check, g_create);
        let mut create = toctou_event(id, g_create, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &switch);
        create.flags = CREATED;
        create.created_mode = 0o644;
        monitor.event(create);
        monitor.event(toctou_event(id, g_check, 90, [0, 0o600, 0, 0, 0, 0], 0, &switch));
        assert_eq!(monitor.sessions[&id].stats.violations, 0);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&switch));
        monitor.event(toctou_event(id, g_create, 90, [0, 0o600, 0, 0, 0, 0], 0, &switch));
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
        let mut create = toctou_event(id, g_create, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &switch);
        create.flags = CREATED;
        create.created_mode = 0o644;
        monitor.event(create);
        let before = monitor.sessions[&id].stats.incomplete();
        let mut unknown = toctou_event(id, g_check, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &switch);
        unknown.flags = CREATE_UNKNOWN;
        monitor.event(unknown);
        assert!(!monitor.sessions[&id].toctou.created.contains_key(&switch));
        assert_eq!(monitor.sessions[&id].stats.incomplete(), before + 1);
        let mut pending = toctou_event(id, g_create, 262, [cwd, 0, 0, 0, 0, 0], 0, &switch);
        pending.flags = NO_RETURN;
        monitor.event(pending);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), before + 1);
        let mut pending = toctou_event(id, g_create, 257, [cwd, 0, 0x241, 0o666, 0, 0], 0, &switch);
        pending.flags = NO_RETURN;
        monitor.event(pending);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), before + 2);
        let (key, spool) = (format!("{d}/life/key"), format!("{d}/life/spool"));
        let rules = |scopes: &[(&str, &str)]| {
            let mut request = replace(&[]);
            for (scope, path) in scopes {
                request.operations.insert((*scope).into(), (vec![], vec![(1, *path).into()]));
            }
            request
        };
        let mut monitor = Monitor::default();
        monitor.apply(rules(&[("TOCTOU_CREATE", key.as_str())]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g1 = monitor.sessions[&id].generation;
        let mut create = toctou_event(id, g1, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &key);
        create.flags = CREATED;
        create.created_mode = 0o644;
        monitor.event(create);
        monitor
            .apply(rules(&[("TOCTOU_CREATE", key.as_str()), ("TOCTOU_CHECK", spool.as_str())]), peer())
            .unwrap();
        let g2 = monitor.sessions[&id].generation;
        assert!(monitor.sessions[&id].toctou.created.contains_key(&key));
        monitor.event(toctou_event(id, g2, 262, [cwd, 0, 0, 0, 0, 0], -2, &spool));
        monitor.apply(rules(&[("TOCTOU_CHECK", spool.as_str())]), peer()).unwrap();
        let g3 = monitor.sessions[&id].generation;
        assert!(monitor.sessions[&id].toctou.created.is_empty());
        assert!(monitor.sessions[&id].toctou.checks.contains_key(&spool));
        monitor.event(toctou_event(id, g3, 83, [0, 0o755, 0, 0, 0, 0], 0, &spool));
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
        monitor.event(toctou_event(id, g2, 90, [0, 0o600, 0, 0, 0, 0], 0, &key));
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
        for scope in ["TOCTOU", "TOCTOU_CHECK", "TOCTOU_CREATE"] {
            assert!(Policy::compile(&replace(&[scope]), std::path::Path::new("/")).is_err());
            let mut allowed = replace(&[]);
            allowed.allowed = vec![scope.into()];
            assert!(Policy::compile(&allowed, std::path::Path::new("/")).is_err());
        }
        for scope in ["TOCTOU_CHECK", "TOCTOU_CREATE"] {
            let mut bad = replace(&[]);
            bad.operations.insert(scope.into(), (vec![(2, "/srv/").into()], vec![]));
            let error = Policy::compile(&bad, std::path::Path::new("/")).unwrap_err().to_string();
            assert!(error.contains(scope) && error.contains("BLOCK only"), "{error}");
        }
    }
    #[test]
    fn toctou_failed_operations_are_not_uses() {
        let dir = std::env::temp_dir().join(format!("anota-toctou-failed-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let mut request = replace(&[]);
        request.operations.insert(
            "TOCTOU".into(),
            (vec![], vec![(2, format!("{d}/").as_str()).into()]),
        );
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let run = |m: &mut Monitor, nr, args, result, path: &str| {
            m.event(toctou_event(id, g, nr, args, result, path));
            m.sessions[&id].stats.violations
        };
        let fixed = format!("{d}/fixed");
        assert_eq!(run(&mut monitor, 83, [0, 0o777, 0, 0, 0, 0], 0, &fixed), 0);
        assert_eq!(run(&mut monitor, 262, [cwd, 0, 0, 0, 0, 0], 0, &fixed), 0);
        assert_eq!(run(&mut monitor, 83, [0, 0o777, 0, 0, 0, 0], -17, &fixed), 0);
        assert_eq!(run(&mut monitor, 258, [cwd, 0, 0o777, 0, 0, 0], -17, &fixed), 0);
        assert_eq!(run(&mut monitor, 257, [cwd, 0, 0, 0, 0, 0], 3, &fixed), 1);
        let gone = format!("{d}/gone");
        assert_eq!(run(&mut monitor, 4, [0; 6], -2, &gone), 1);
        assert_eq!(run(&mut monitor, 257, [cwd, 0, 0, 0, 0, 0], -2, &gone), 1);
        assert_eq!(run(&mut monitor, 2, [0, 0x241, 0o600, 0, 0, 0], -13, &gone), 1);
        assert_eq!(run(&mut monitor, 87, [0; 6], -2, &gone), 1);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], -1, &gone), 1);
        assert_eq!(run(&mut monitor, 82, [0; 6], -2, &gone), 1);
        assert_eq!(run(&mut monitor, 84, [0; 6], -39, &gone), 1);
        assert_eq!(run(&mut monitor, 133, [0, 0o10644, 0, 0, 0, 0], -17, &gone), 1);
        assert_eq!(run(&mut monitor, 87, [0; 6], 0, &gone), 2);
        let new = format!("{d}/new");
        assert_eq!(run(&mut monitor, 262, [cwd, 0, 0, 0, 0, 0], -2, &new), 2);
        assert_eq!(run(&mut monitor, 83, [0, 0o777, 0, 0, 0, 0], 0, &new), 3);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), 0);
    }
    #[test]
    fn toctou_check_then_use_and_permissive_create_then_chmod() {
        let dir = std::env::temp_dir().join(format!("anota-toctou-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let mut request = replace(&[]);
        request.operations.insert(
            "TOCTOU".into(),
            (vec![], vec![(2, format!("{d}/").as_str()).into()]),
        );
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let run = |m: &mut Monitor, nr, args, result, path: &str| {
            m.event(toctou_event(id, g, nr, args, result, path));
            m.sessions[&id].stats.violations
        };
        let p = format!("{d}/race-dir");
        assert_eq!(run(&mut monitor, 262, [cwd, 0, 0, 0, 0, 0], -2, &p), 0);
        assert_eq!(run(&mut monitor, 83, [0, 0o755, 0, 0, 0, 0], 0, &p), 1);
        assert_eq!(run(&mut monitor, 83, [0, 0o755, 0, 0, 0, 0], -17, &p), 1);
        let q = format!("{d}/eafp");
        assert_eq!(run(&mut monitor, 83, [0, 0o755, 0, 0, 0, 0], 0, &q), 1);
        assert_eq!(run(&mut monitor, 21, [0; 6], -2, &q), 1);
        assert_eq!(run(&mut monitor, 257, [cwd, 0, 0xC1, 0o600, 0, 0], 3, &q), 1);
        assert_eq!(run(&mut monitor, 4, [0; 6], 0, "/tmp/elsewhere"), 1);
        assert_eq!(run(&mut monitor, 87, [0; 6], 0, "/tmp/elsewhere"), 1);
        let c = format!("{d}/cred");
        let mut create = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &c);
        create.flags = CREATED;
        create.created_mode = 0o644;
        monitor.event(create);
        let expected = 2;
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &c), expected);
        let s = format!("{d}/safe");
        let mut safe = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o600, 0, 0], 3, &s);
        safe.flags = CREATED;
        safe.created_mode = 0o600;
        monitor.event(safe);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &s), expected);
        let w = format!("{d}/widen");
        let mut widen = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o644, 0, 0], 3, &w);
        widen.flags = CREATED;
        widen.created_mode = 0o644;
        monitor.event(widen);
        assert_eq!(run(&mut monitor, 90, [0, 0o666, 0, 0, 0, 0], 0, &w), expected);
        let mut existing = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &format!("{d}/existing"));
        existing.reserved = UMASK_VALID | 0o022;
        monitor.event(existing);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &format!("{d}/existing")), expected);
        let created = |m: &mut Monitor, path: &str, mode: u64| {
            let mut e = toctou_event(id, g, 257, [cwd, 0, 0x241, mode, 0, 0], 3, path);
            e.flags = CREATED;
            e.created_mode = (mode as u32) & !0o022;
            m.event(e);
        };
        let h = format!("{d}/harmless");
        created(&mut monitor, &h, 0o644);
        assert_eq!(run(&mut monitor, 90, [0, 0o644, 0, 0, 0, 0], 0, &h), expected);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &h), expected + 1);
        let r = format!("{d}/recreated");
        created(&mut monitor, &r, 0o644);
        assert_eq!(run(&mut monitor, 87, [0; 6], 0, &r), expected + 1);
        created(&mut monitor, &r, 0o600);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &r), expected + 1);
        let (from, to) = (format!("{d}/tmpname"), format!("{d}/final"));
        created(&mut monitor, &from, 0o644);
        let mut mv = toctou_event(id, g, 82, [0; 6], 0, &from);
        mv.paths[1][..to.len()].copy_from_slice(to.as_bytes());
        mv.path_len[1] = to.len() as u32;
        monitor.event(mv);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &from), expected + 1);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &to), expected + 2);
        let (old_dir, new_dir) = (format!("{d}/olddir"), format!("{d}/newdir"));
        created(&mut monitor, &format!("{old_dir}/key"), 0o644);
        let mut mv = toctou_event(id, g, 82, [0; 6], 0, &old_dir);
        mv.paths[1][..new_dir.len()].copy_from_slice(new_dir.as_bytes());
        mv.path_len[1] = new_dir.len() as u32;
        monitor.event(mv);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &format!("{new_dir}/key")), expected + 3);
        let (x, y) = (format!("{d}/x"), format!("{d}/y"));
        created(&mut monitor, &x, 0o600);
        created(&mut monitor, &y, 0o644);
        let mut ex = toctou_event(id, g, 316, [cwd, 0, cwd, 0, 2, 0], 0, &x);
        ex.paths[1][..y.len()].copy_from_slice(y.as_bytes());
        ex.path_len[1] = y.len() as u32;
        monitor.event(ex);
        assert_eq!(run(&mut monitor, 90, [0, 0o600, 0, 0, 0, 0], 0, &x), expected + 4);
        let keep = format!("{d}/keep");
        created(&mut monitor, &keep, 0o644);
        let (u1, u2) = (format!("{d}/u1"), format!("{d}/u2"));
        let mut ex = toctou_event(id, g, 316, [cwd, 0, cwd, 0, 2, 0], 0, &u1);
        ex.paths[1][..u2.len()].copy_from_slice(u2.as_bytes());
        ex.path_len[1] = u2.len() as u32;
        monitor.event(ex);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&keep));
        let outside = "/tmp/anota-outside-key".to_string();
        let mut out = toctou_event(id, g, 82, [0; 6], 0, &keep);
        out.paths[1][..outside.len()].copy_from_slice(outside.as_bytes());
        out.path_len[1] = outside.len() as u32;
        monitor.event(out);
        assert!(!monitor.sessions[&id].toctou.created.contains_key(&keep));
        assert!(!monitor.sessions[&id].toctou.created.contains_key(&outside));
        let p = format!("{d}/lifetime");
        created(&mut monitor, &p, 0o644);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&p));
        let mut cleared = replace(&[]);
        cleared.operations.insert("TOCTOU".into(), (vec![], vec![(1, "/unrelated").into()]));
        monitor.apply(cleared, peer()).unwrap();
        let g_unrelated = monitor.sessions[&id].generation;
        assert!(!monitor.sessions[&id].toctou.created.contains_key(&p));
        let mut reinstall = replace(&[]);
        reinstall.operations.insert("TOCTOU".into(), (vec![], vec![(2, format!("{d}/").as_str()).into()]));
        monitor.apply(reinstall, peer()).unwrap();
        let g2 = monitor.sessions[&id].generation;
        let fresh = format!("{d}/fresh");
        let mut make = toctou_event(id, g2, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &fresh);
        make.flags = CREATED;
        make.created_mode = 0o644;
        monitor.event(make);
        let (r1, r2) = (format!("{d}/r1"), format!("{d}/r2"));
        let mut old_mv = toctou_event(id, g_unrelated, 82, [0; 6], 0, &r1);
        old_mv.paths[1][..r2.len()].copy_from_slice(r2.as_bytes());
        old_mv.path_len[1] = r2.len() as u32;
        monitor.event(old_mv);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&fresh));
        let mut restrict = toctou_event(id, g2, 90, [0, 0o600, 0, 0, 0, 0], 0, &fresh);
        restrict.result = 0;
        let before = monitor.sessions[&id].stats.violations;
        monitor.event(restrict);
        assert_eq!(monitor.sessions[&id].stats.violations, before + 1);
        let mut stale = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &p);
        stale.flags = CREATED;
        stale.created_mode = 0o644;
        let before = monitor.sessions[&id].stats.incomplete();
        monitor.event(stale);
        assert!(!monitor.sessions[&id].toctou.created.contains_key(&p));
        assert_eq!(monitor.sessions[&id].stats.incomplete(), before);
        let nr_path = format!("{d}/noreturn");
        let gc = monitor.sessions[&id].generation;
        let mut make = toctou_event(id, gc, 257, [cwd, 0, 0x241, 0o644, 0, 0], 3, &nr_path);
        make.flags = CREATED;
        make.created_mode = 0o644;
        monitor.event(make);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&nr_path));
        let (v0, i0) = (monitor.sessions[&id].stats.violations, monitor.sessions[&id].stats.incomplete());
        for (nr, args) in [(90u64, [0u64, 0o600, 0, 0, 0, 0]), (87, [0; 6])] {
            let mut e = toctou_event(id, gc, nr, args, 0, &nr_path);
            e.flags = NO_RETURN;
            monitor.event(e);
        }
        let mut e = toctou_event(id, gc, 82, [0; 6], 0, &nr_path);
        let elsewhere = format!("{d}/elsewhere");
        e.paths[1][..elsewhere.len()].copy_from_slice(elsewhere.as_bytes());
        e.path_len[1] = elsewhere.len() as u32;
        e.flags = NO_RETURN;
        monitor.event(e);
        assert_eq!(monitor.sessions[&id].stats.violations, v0);
        assert!(monitor.sessions[&id].stats.incomplete() >= i0 + 3);
        assert!(monitor.sessions[&id].toctou.created.contains_key(&nr_path));
        let chk = format!("{d}/checked");
        monitor.event(toctou_event(id, gc, 21, [0; 6], -2, &chk));
        let mut use_nr = toctou_event(id, gc, 83, [0, 0o755, 0, 0, 0, 0], 0, &chk);
        use_nr.flags = NO_RETURN;
        monitor.event(use_nr);
        assert_eq!(monitor.sessions[&id].stats.violations, v0);
        monitor.event(toctou_event(id, gc, 83, [0, 0o755, 0, 0, 0, 0], 0, &chk));
        assert_eq!(monitor.sessions[&id].stats.violations, v0 + 1);
        let chk2 = format!("{d}/checked2");
        let mut check_nr = toctou_event(id, gc, 21, [0; 6], 0, &chk2);
        check_nr.flags = NO_RETURN;
        monitor.event(check_nr);
        monitor.event(toctou_event(id, gc, 83, [0, 0o755, 0, 0, 0, 0], 0, &chk2));
        assert_eq!(monitor.sessions[&id].stats.violations, v0 + 1);
        let before = monitor.sessions[&id].stats.incomplete();
        let mut unknown = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o666, 0, 0], 3, &format!("{d}/unknown"));
        unknown.flags = CREATE_UNKNOWN;
        unknown.reserved = UMASK_VALID | 0o022;
        monitor.event(unknown);
        assert!(monitor.sessions[&id].stats.incomplete() > before);
        let mut bad = replace(&[]);
        bad.operations.insert("TOCTOU".into(), (vec![(2, "/x/").into()], vec![]));
        assert!(Monitor::default().apply(bad, peer()).is_err());
        let mut bad = replace(&[]);
        bad.operations.insert("TOCTOU".into(), (vec![], vec![(4, "10.0.0.1").into()]));
        assert!(Monitor::default().apply(bad, peer()).is_err());
    }
    #[test]
    fn lost_events_and_incomplete_lifetime_events_end_trust_and_history() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, event) = abort_session("abort", root.id());
        monitor.sessions.get_mut(&id).unwrap().toctou.created.insert("/x".into(), 0o644);
        monitor.account_losses(3);
        let session = &monitor.sessions[&id];
        assert!(session.untrusted && session.toctou.created.is_empty() && session.stats.lost == 3);
        monitor.event(event);
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
        assert!(!monitor.sessions[&id].abort_pending);
        std::thread::sleep(Duration::from_millis(100));
        assert!(root.try_wait().unwrap().is_none());
        root.kill().unwrap();
        root.wait().unwrap();
        for path in ["maintain", "shutdown"] {
            let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
            let (mut monitor, id, event) = abort_session("abort", root.id());
            INJECT_SIGNAL_FAILURES.store(1, Ordering::SeqCst);
            monitor.event(event);
            assert!(monitor.sessions[&id].abort_pending);
            monitor.sessions.get_mut(&id).unwrap().root_retry = None;
            monitor.injected_losses = 1;
            if path == "maintain" {
                monitor.maintain(Instant::now());
                assert!(monitor.sessions[&id].untrusted);
            } else {
                let ended = monitor.shutdown();
                assert_eq!(ended[0].1.lost, 1);
            }
            std::thread::sleep(Duration::from_millis(100));
            assert!(root.try_wait().unwrap().is_none(), "signalled after a loss ({path})");
            root.kill().unwrap();
            root.wait().unwrap();
        }
        let p = "/tmp/anota-partial/a";
        let mut request = replace(&[]);
        request.operations.insert("TOCTOU".into(), (vec![], vec![(2, "/tmp/anota-partial/").into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        monitor.sessions.get_mut(&id).unwrap().toctou.created.insert(p.into(), 0o644);
        let mut mv = toctou_event(id, g, 82, [0; 6], 0, "/tmp/anota-partial/b");
        mv.flags = syscall_tracepoint_common::PATH_ERROR[1];
        monitor.event(mv);
        assert!(monitor.sessions[&id].toctou.created.is_empty());
        assert!(monitor.sessions[&id].untrusted);
        monitor.event(toctou_event(id, g, 90, [0, 0o600, 0, 0, 0, 0], 0, p));
        assert_eq!(monitor.sessions[&id].stats.violations, 0);
    }
    #[test]
    fn incomplete_observations_never_seed_toctou_history() {
        let p = "/tmp/anota-incomplete-check/x";
        let mut request = replace(&[]);
        request.operations.insert("TOCTOU".into(), (vec![], vec![(1, p).into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let mut check = toctou_event(id, g, 4, [0; 6], 0, p);
        check.flags = syscall_tracepoint_common::PATH_AT_EXIT;
        monitor.event(check);
        assert!(monitor.sessions[&id].toctou.checks.is_empty());
        monitor.event(toctou_event(id, g, 83, [0, 0o755, 0, 0, 0, 0], 0, p));
        assert_eq!(monitor.sessions[&id].stats.violations, 0);
    }
    #[test]
    fn non_returning_rename_of_a_tracked_files_parent_is_incomplete() {
        let key = "/tmp/anota-exact-only/a/key";
        let mut request = replace(&[]);
        request.operations.insert("TOCTOU".into(), (vec![], vec![(1, key).into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let mut make = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o644, 0, 0], 3, key);
        make.flags = CREATED;
        make.created_mode = 0o644;
        monitor.event(make);
        assert!(monitor.sessions[&id].toctou.created.contains_key(key));
        let before = monitor.sessions[&id].stats.incomplete();
        let mut mv = toctou_event(id, g, 82, [0; 6], 0, "/tmp/anota-exact-only/a");
        let to = "/tmp/anota-exact-only/b";
        mv.paths[1][..to.len()].copy_from_slice(to.as_bytes());
        mv.path_len[1] = to.len() as u32;
        mv.flags = NO_RETURN;
        monitor.event(mv);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), before + 1);
        assert!(monitor.sessions[&id].toctou.created.contains_key(key));
        assert_eq!(monitor.sessions[&id].stats.violations, 0);
    }
    #[test]
    fn abort_mode_terminates_the_monitored_process_with_sigabrt() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        for mode in ["log", "abort"] {
            let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id();
            let mut monitor = Monitor::default();
            let request = Request {
                pid,
                on_violation: mode.into(),
                ..replace(&["getppid"])
            };
            monitor.apply(request, peer()).unwrap();
            let id = *monitor.sessions.keys().next().unwrap();
            let mut event = Event::empty();
            event.kind = EVENT_SYSCALL;
            event.session = id;
            event.generation = monitor.sessions[&id].generation;
            event.syscall = 110;
            event.pid = pid;
            event.tid = pid;
            monitor.event(event);
            assert_eq!(monitor.sessions[&id].stats.violations, 1);
            if mode == "abort" {
                let status = child.wait().unwrap();
                assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?}");
                monitor.event(event);
                assert_eq!(monitor.sessions[&id].aborted.len(), 1);
            } else {
                std::thread::sleep(Duration::from_millis(100));
                assert!(child.try_wait().unwrap().is_none(), "log mode must not signal");
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
        let mut bad = replace(&[]);
        bad.on_violation = "crash".into();
        assert!(Monitor::default().apply(bad, peer()).is_err());
    }
    fn abort_session(mode: &str, pid: u32) -> (Monitor, u64, Event) {
        let mut monitor = Monitor::default();
        let request = Request {
            pid,
            on_violation: mode.into(),
            ..replace(&["getppid"])
        };
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let mut event = Event::empty();
        event.kind = EVENT_SYSCALL;
        event.session = id;
        event.generation = monitor.sessions[&id].generation;
        event.syscall = 110;
        event.pid = pid;
        event.tid = pid;
        (monitor, id, event)
    }
    #[test]
    fn abort_signals_only_the_validated_tree_as_its_owner() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let me = unsafe { libc::geteuid() };
        let init_uid = fs::read_to_string("/proc/1/status")
            .ok()
            .and_then(|s| status_field(&s, "Uid:").first().copied())
            .unwrap_or(me);
        if me != 0 && init_uid != me {
            let target = Target {
                fd: pidfd(1).unwrap(),
            };
            let results = signal_as(me, vec![target]);
            assert_eq!(results[0], Err(libc::EPERM));
        }
        let status = std::thread::spawn(move || {
            drop_to(me).unwrap();
            fs::read_to_string("/proc/thread-self/status").unwrap()
        })
        .join()
        .unwrap();
        assert!(status_field(&status, "Uid:")[..3].iter().all(|u| *u == me), "{status}");
        let cap_eff = status.lines().find(|l| l.starts_with("CapEff:")).unwrap();
        assert!(cap_eff.trim_end().ends_with("0000000000000000"), "{cap_eff}");
        if me != 0 {
            let r = std::thread::spawn(move || drop_to(me + 1)).join().unwrap();
            assert!(matches!(r, Err(libc::EPERM | libc::EINVAL)), "{r:?}");
        }
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let mut bystander = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, mut event) = abort_session("abort", root.id());
        event.pid = bystander.id();
        event.tid = bystander.id();
        monitor.event(event);
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        std::thread::sleep(Duration::from_millis(100));
        assert!(bystander.try_wait().unwrap().is_none(), "bystander was signalled");
        let session = monitor.sessions.get_mut(&id).unwrap();
        assert!(session.aborted.contains(&(root.id(), session.birth)));
        session.aborted.clear();
        session.aborted.insert((bystander.id(), 1));
        session.pid = bystander.id();
        session.birth = birth(bystander.id()).unwrap();
        monitor.abort(id);
        assert_eq!(bystander.wait().unwrap().signal(), Some(libc::SIGABRT));
        let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let session = monitor.sessions.get_mut(&id).unwrap();
        session.aborted.clear();
        session.pid = other.id();
        session.birth = 1;
        monitor.abort(id);
        std::thread::sleep(Duration::from_millis(100));
        assert!(other.try_wait().unwrap().is_none(), "stale root identity was signalled");
        other.kill().unwrap();
        other.wait().unwrap();
    }
    #[test]
    fn abort_after_stop_reaches_the_pinned_tree_and_ignored_sigabrt_is_documented() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, event) = abort_session("abort", root.id());
        let mut stop_request = stop();
        stop_request.pid = root.id();
        monitor.apply(stop_request, peer()).unwrap();
        assert!(!monitor.sessions[&id].active);
        monitor.event(event);
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        let mut stubborn = std::process::Command::new("sh")
            .args(["-c", "trap '' ABRT; exec sleep 30"])
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let (mut monitor, id, event) = abort_session("abort", stubborn.id());
        monitor.event(event);
        assert!(monitor.sessions[&id].aborted.iter().any(|(pid, _)| *pid == stubborn.id()));
        std::thread::sleep(Duration::from_millis(200));
        assert!(stubborn.try_wait().unwrap().is_none());
        stubborn.kill().unwrap();
        stubborn.wait().unwrap();
    }
    pub(crate) static SIGNAL_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub(super) static INJECT_ARM_FAILURES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    pub(super) static INJECT_SIGNAL_FAILURES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    #[test]
    fn transient_delivery_failures_are_retried_without_another_violation() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, event) = abort_session("abort", root.id());
        INJECT_SIGNAL_FAILURES.store(1, Ordering::SeqCst);
        monitor.event(event);
        assert!(monitor.sessions[&id].abort_pending);
        assert!(root.try_wait().unwrap().is_none());
        let mut stop_request = stop();
        stop_request.pid = root.id();
        monitor.apply(stop_request, peer()).unwrap();
        monitor.sessions.get_mut(&id).unwrap().stopped = Some(Instant::now() - 2 * GRACE);
        monitor.sessions.get_mut(&id).unwrap().root_retry = Some(Instant::now() - GRACE);
        monitor.maintain(Instant::now() + 2 * GRACE);
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        INCOMPLETE_LINES.take();
        let (mut monitor, id, event) = abort_session("abort", other.id());
        INJECT_SIGNAL_FAILURES.store(100, Ordering::SeqCst);
        monitor.event(event);
        for _ in 0..12 {
            monitor.sessions.get_mut(&id).unwrap().root_retry = Some(Instant::now() - GRACE);
            monitor.deliver_abort(id);
        }
        INJECT_SIGNAL_FAILURES.store(0, Ordering::SeqCst);
        assert!(!monitor.sessions[&id].abort_pending);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), 1);
        assert_accounted(&monitor);
        other.kill().unwrap();
        other.wait().unwrap();
    }
    #[test]
    fn kernel_arming_failures_are_bounded_and_unverified_events_never_abort() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, mut event) = abort_session("abort", root.id());
        let mut unverified = event;
        unverified.flags = IDENTITY_UNVERIFIED;
        unverified.tid = 4_242_424;
        monitor.event(unverified);
        let session = &monitor.sessions[&id];
        assert_eq!((session.stats.violations, session.stats.incomplete()), (0, 1));
        assert!(!session.abort_pending && !session.kernel_armed);
        std::thread::sleep(Duration::from_millis(100));
        assert!(root.try_wait().unwrap().is_none(), "unverified event aborted the root");
        let mut fork = unverified;
        fork.kind = EVENT_FORK;
        monitor.event(fork);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), 2);
        assert!(monitor.sessions[&id].untrusted);
        let (fresh, fresh_id, fresh_event) = abort_session("abort", root.id());
        let (mut monitor, id) = (fresh, fresh_id);
        event = fresh_event;
        INJECT_ARM_FAILURES.store(1, Ordering::SeqCst);
        event.flags = 0;
        monitor.event(event);
        assert!(monitor.sessions[&id].abort_pending && !monitor.sessions[&id].kernel_armed);
        monitor.maintain(Instant::now());
        assert!(monitor.sessions[&id].kernel_armed && !monitor.sessions[&id].abort_pending);
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        INCOMPLETE_LINES.take();
        let (mut monitor, id, event) = abort_session("abort", other.id());
        INJECT_ARM_FAILURES.store(100, Ordering::SeqCst);
        monitor.event(event);
        for _ in 0..12 {
            monitor.deliver_abort(id);
        }
        INJECT_ARM_FAILURES.store(0, Ordering::SeqCst);
        assert!(!monitor.sessions[&id].abort_pending);
        assert_eq!(monitor.sessions[&id].stats.incomplete(), 1);
        assert_accounted(&monitor);
        other.wait().unwrap();
        let mut third = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        INCOMPLETE_LINES.take();
        let (mut monitor, id, event) = abort_session("abort", third.id());
        INJECT_SIGNAL_FAILURES.store(100, Ordering::SeqCst);
        monitor.event(event);
        let ended = monitor.shutdown();
        INJECT_SIGNAL_FAILURES.store(0, Ordering::SeqCst);
        assert_eq!(ended[0].0, id);
        assert!(ended[0].1.incomplete() >= 1, "{ended:?}");
        assert_ended_accounted(&ended);
        third.kill().unwrap();
        third.wait().unwrap();
    }
    #[test]
    fn violations_found_during_shutdown_drain_still_get_bounded_delivery() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, event) = abort_session("abort", root.id());
        INJECT_SIGNAL_FAILURES.store(1, Ordering::SeqCst);
        monitor.test_queue.push_back(event);
        assert!(!monitor.sessions[&id].abort_pending);
        let ended = monitor.shutdown();
        INJECT_SIGNAL_FAILURES.store(0, Ordering::SeqCst);
        assert_eq!(ended.len(), 1);
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(root.wait().unwrap().signal(), Some(libc::SIGABRT));
        assert_eq!(ended[0].1.incomplete(), 0, "{ended:?}");
    }
    #[test]
    fn incomplete_evidence_never_aborts_and_unverified_events_taint_the_session() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let mut request = Request {
            pid: root.id(),
            on_violation: "abort".into(),
            ..replace(&[])
        };
        request.operations.insert("READ".into(), (vec![], vec![(1, "/blocked").into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let mut open = Event::empty();
        open.kind = EVENT_SYSCALL;
        open.session = id;
        open.generation = monitor.sessions[&id].generation;
        open.pid = 999_999;
        open.tid = 999_999;
        open.syscall = 2;
        open.result = 5;
        open.paths[0][..8].copy_from_slice(b"/blocked");
        open.path_len[0] = 8;
        monitor.event(open);
        assert!(monitor.sessions[&id].stats.violations >= 1);
        assert!(!monitor.sessions[&id].abort_pending, "incomplete evidence aborted");
        assert_eq!(monitor.sessions[&id].owner, peer().uid);
        monitor.sessions.get_mut(&id).unwrap().abort_pending = true;
        let mut unverified = open;
        unverified.tid = 999_998;
        unverified.flags = IDENTITY_UNVERIFIED;
        monitor.event(unverified);
        assert!(monitor.sessions[&id].untrusted);
        assert!(!monitor.sessions[&id].abort_pending);
        monitor.maintain(Instant::now());
        std::thread::sleep(Duration::from_millis(100));
        assert!(root.try_wait().unwrap().is_none());
        root.kill().unwrap();
        root.wait().unwrap();
    }
    #[test]
    fn untrusted_replay_state_never_aborts() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut root = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let (mut monitor, id, mut event) = abort_session("abort", root.id());
        let mut open = event;
        open.syscall = 2;
        open.result = 5;
        open.flags = IDENTITY_UNVERIFIED;
        monitor.event(open);
        event.flags = 0;
        monitor.event(event);
        let session = &monitor.sessions[&id];
        assert_eq!(session.stats.violations, 1);
        assert!(!session.abort_pending, "untrusted state triggered abort");
        std::thread::sleep(Duration::from_millis(100));
        assert!(root.try_wait().unwrap().is_none());
        root.kill().unwrap();
        root.wait().unwrap();
    }
    #[test]
    fn unread_loss_stops_log_mode_toctou_correlation() {
        let p = "/tmp/anota-loss-toctou/key";
        let mut request = replace(&[]);
        request.operations.insert("TOCTOU".into(), (vec![], vec![(1, p).into()]));
        let mut monitor = Monitor::default();
        monitor.apply(request, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let mut make = toctou_event(id, g, 257, [cwd, 0, 0x241, 0o644, 0, 0], 3, p);
        make.flags = CREATED;
        make.created_mode = 0o644;
        monitor.event(make);
        monitor.injected_losses = 1;
        monitor.event(toctou_event(id, g, 90, [0, 0o600, 0, 0, 0, 0], 0, p));
        assert_eq!(monitor.sessions[&id].stats.violations, 0);
        assert_eq!(monitor.sessions[&id].stats.lost, 1);
    }
    #[test]
    fn interned_generations_never_cross_annotation_lifetimes() {
        let p = "/tmp/anota-intern-lifetime/x";
        let with = |extra: &[&str]| {
            let mut r = replace(extra);
            r.operations.insert("TOCTOU".into(), (vec![], vec![(1, p).into()]));
            r
        };
        let mut monitor = Monitor::default();
        monitor.apply(with(&["getppid"]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let a_old = monitor.sessions[&id].generation;
        monitor.apply(with(&[]), peer()).unwrap();
        monitor.apply(replace(&[]), peer()).unwrap();
        monitor.apply(with(&[]), peer()).unwrap();
        monitor.apply(with(&["getppid"]), peer()).unwrap();
        let a_new = monitor.sessions[&id].generation;
        assert!(a_new > a_old && a_new >= monitor.sessions[&id].toctou.since[0].max(monitor.sessions[&id].toctou.since[1]));
        monitor.event(toctou_event(id, a_new, 4, [0; 6], 0, p));
        monitor.event(toctou_event(id, a_new, 87, [0; 6], 0, p));
        let violations = monitor.sessions[&id].stats.violations;
        assert_eq!(violations, 1, "check->use missed after re-entering the lifetime");
    }
    #[test]
    fn queued_events_are_correlated_before_a_toctou_scope_ends() {
        let p = "/tmp/anota-scope-exit/x";
        let mut annotated = replace(&[]);
        annotated.operations.insert("TOCTOU".into(), (vec![], vec![(1, p).into()]));
        let mut monitor = Monitor::default();
        monitor.apply(annotated, peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let g = monitor.sessions[&id].generation;
        monitor.test_queue.push_back(toctou_event(id, g, 4, [0; 6], 0, p));
        monitor.test_queue.push_back(toctou_event(id, g, 87, [0; 6], 0, p));
        monitor.apply(replace(&[]), peer()).unwrap();
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
    }
    #[test]
    fn identical_and_alternating_snapshots_reuse_generations() {
        let mut monitor = Monitor::default();
        monitor.apply(replace(&["getppid"]), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let a = monitor.sessions[&id].generation;
        monitor.apply(replace(&["getppid"]), peer()).unwrap();
        assert_eq!(monitor.sessions[&id].generation, a);
        monitor.apply(replace(&[]), peer()).unwrap();
        let b = monitor.sessions[&id].generation;
        for _ in 0..1000 {
            monitor.apply(replace(&["getppid"]), peer()).unwrap();
            assert_eq!(monitor.sessions[&id].generation, a);
            monitor.apply(replace(&[]), peer()).unwrap();
            assert_eq!(monitor.sessions[&id].generation, b);
        }
        assert_eq!(monitor.sessions[&id].history.len(), 2);
        let mut event = Event::empty();
        event.kind = EVENT_SYSCALL;
        event.session = id;
        event.generation = a;
        event.syscall = 110;
        event.pid = std::process::id();
        event.tid = std::process::id();
        monitor.event(event);
        assert_eq!(monitor.sessions[&id].stats.violations, 1);
    }
    #[test]
    fn import_markers_exempt_only_the_marking_threads_file_reads() {
        let cookie = "0123456789abcdef0011223344556677";
        let (a, b) = (0x0123456789abcdef_u64, 0x0011223344556677_u64);
        let request = |blocked: &[&str], marker: Option<&str>| {
            let mut r = replace(blocked);
            r.operations.insert("READ".into(), (vec![(2, "/anota-allowed/").into()], vec![]));
            r.operations.insert("WRITE".into(), (vec![(2, "/anota-allowed/").into()], vec![]));
            r.operations.insert("EXECVE".into(), (vec![], vec![(1, "/anota-exec/blocked").into()]));
            r.import_marker = marker.map(str::to_owned);
            r
        };
        let mut monitor = Monitor::default();
        monitor.apply(request(&[], Some(cookie)), peer()).unwrap();
        let id = *monitor.sessions.keys().next().unwrap();
        let cwd = syscall_tracepoint_common::AT_FDCWD as u64;
        let me = std::process::id();
        let other = me.wrapping_add(1);
        let run = |m: &mut Monitor, tid: u32, nr: u64, args: [u64; 6], path: &str| {
            let g = m.sessions[&id].generation;
            let mut e = toctou_event(id, g, nr, args, if nr == 110 { 1 } else { -2 }, path);
            e.tid = tid;
            let before = m.sessions[&id].stats.violations;
            m.event(e);
            m.sessions[&id].stats.violations - before
        };
        let read = [cwd, 0, 0, 0, 0, 0];
        let write = [cwd, 0, 0x41, 0o644, 0, 0];
        assert_eq!(run(&mut monitor, me, 257, read, "/outside/a"), 1, "no window yet");
        assert_eq!(run(&mut monitor, me, 110, [a, b, 1, 0, 0, 0], ""), 0);
        assert!(monitor.sessions[&id].importing.contains(&me));
        assert_eq!(run(&mut monitor, me, 257, read, "/outside/b"), 0, "the import system's read");
        assert_eq!(run(&mut monitor, me, 262, read, "/outside/b"), 0, "stat");
        assert_eq!(run(&mut monitor, other, 257, read, "/outside/c"), 1, "another thread");
        assert_eq!(run(&mut monitor, me, 257, write, "/outside/d"), 1, "a write is checked");
        assert_eq!(run(&mut monitor, me, 59, read, "/anota-exec/blocked"), 1, "an exec is checked");
        assert_eq!(run(&mut monitor, me, 110, [a ^ 1, b, 0, 0, 0, 0], ""), 0);
        assert_eq!(run(&mut monitor, me, 257, read, "/outside/e"), 0, "still inside");
        monitor.apply(request(&["getppid"], Some(cookie)), peer()).unwrap();
        assert!(monitor.sessions[&id].importing.contains(&me), "same cookie: window kept");
        assert_eq!(run(&mut monitor, me, 110, [a, b, 0, 0, 0, 0], ""), 0, "marker not evaluated");
        assert!(!monitor.sessions[&id].importing.contains(&me));
        assert_eq!(run(&mut monitor, me, 110, [0, 0, 0, 0, 0, 0], ""), 1, "getppid blocked");
        assert_eq!(run(&mut monitor, me, 257, read, "/outside/f"), 1, "window closed");
        assert_eq!(run(&mut monitor, other, 110, [a, b, 1, 0, 0, 0], ""), 0);
        let mut exit = toctou_event(id, monitor.sessions[&id].generation, 0, [0; 6], 0, "");
        exit.kind = EVENT_EXIT;
        exit.tid = other;
        monitor.event(exit);
        assert!(monitor.sessions[&id].importing.is_empty());
        assert_eq!(run(&mut monitor, me, 110, [a, b, 1, 0, 0, 0], ""), 0);
        monitor.apply(request(&[], None), peer()).unwrap();
        assert!(monitor.sessions[&id].importing.is_empty() && monitor.sessions[&id].import_marker.is_none());
        assert_eq!(run(&mut monitor, me, 257, read, "/outside/g"), 1, "option off");
        assert!(monitor.apply(request(&[], Some("xyz")), peer()).is_err());
        assert_accounted(&monitor);
    }
    #[test]
    fn a_control_connection_carries_several_requests() {
        let (client, server) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel::<Command>();
        let uid = unsafe { libc::geteuid() };
        let handler = thread::spawn(move || connection(server, tx, uid));
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);
        for i in 0..3 {
            let line = format!("{{\"version\":1,\"action\":\"stop\",\"pid\":{}}}\n", 1000 + i);
            writer.write_all(line.as_bytes()).unwrap();
            let command = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(command.request.pid, 1000 + i);
            command.reply.send(format!("OK\n")).unwrap();
            let mut reply = String::new();
            reader.read_line(&mut reply).unwrap();
            assert_eq!(reply, "OK\n");
        }
        writer.write_all(b"not json\n{\"version\":1,\"action\":\"stop\",\"pid\":7}\n").unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        assert!(reply.starts_with("ERR "), "{reply}");
        let mut rest = String::new();
        assert_eq!(reader.read_line(&mut rest).unwrap(), 0, "connection not closed: {rest}");
        handler.join().unwrap().unwrap();
        assert!(rx.try_recv().is_err());
        let (client, server) = UnixStream::pair().unwrap();
        let (tx, _rx) = mpsc::channel::<Command>();
        let handler = thread::spawn(move || connection(server, tx, uid));
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);
        thread::sleep(Duration::from_millis(3500));
        let started = Instant::now();
        let feeder = thread::spawn(move || {
            for _ in 0..8 {
                if writer.write_all(b"{").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(700));
            }
        });
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        let elapsed = started.elapsed();
        assert!(reply.starts_with("ERR ") && reply.contains("3 s"), "{reply}");
        assert!(elapsed >= Duration::from_millis(2900) && elapsed < Duration::from_secs(5), "{elapsed:?}");
        handler.join().unwrap().unwrap();
        feeder.join().unwrap();
    }
}
