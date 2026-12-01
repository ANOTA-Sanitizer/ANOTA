use crate::policy::{add_target, normalize, Observation};
use anyhow::{Context, Result};
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{CString, OsStr, OsString},
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    rc::Rc,
};
use syscall_tracepoint_common::*;

#[derive(Clone, Debug)]
enum Fd {
    File(PathBuf),
    Lexical(PathBuf),
    Deleted(PathBuf),
    Socket {
        protocol: Option<String>,
        ip: Option<String>,
    },
    Other,
    Unknown,
}

#[derive(Clone, Debug)]
struct FdEntry {
    fd: Fd,
    cloexec: bool,
}

impl FdEntry {
    fn new(fd: Fd, cloexec: bool) -> Self {
        Self { fd, cloexec }
    }
}

type FdTable = HashMap<i32, FdEntry>;

#[derive(Clone, Debug)]
struct FsState {
    cwd: Option<PathBuf>,
    untrusted: bool,
    root: Option<Rc<Root>>,
    view: u64,
}

fn new_view() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug)]
struct Root {
    dir: OwnedFd,
    _ns: OwnedFd,
    id: (u64, u64, u64),
}

impl Root {
    fn of(task_dir: &str) -> Option<Rc<Root>> {
        Root::pin(
            Path::new(&format!("{task_dir}/root")),
            Path::new(&format!("{task_dir}/ns/mnt")),
        )
    }

    fn pin(dir: &Path, ns: &Path) -> Option<Rc<Root>> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(dir)
            .ok()?;
        let ns = fs::File::open(ns).ok()?;
        let (d, n) = (dir.metadata().ok()?, ns.metadata().ok()?);
        Some(Rc::new(Root {
            id: (n.ino(), d.dev(), d.ino()),
            dir: dir.into(),
            _ns: ns.into(),
        }))
    }
}

#[derive(Clone)]
struct Task {
    fs: Rc<RefCell<FsState>>,
    fds: Rc<RefCell<FdTable>>,
    session: u64,
}

const O_CLOEXEC: u64 = 0x80000;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;

fn proc_fd(pid: u32, fd: i32) -> Option<Fd> {
    let path = fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()?;
    let text = path.to_string_lossy();
    if text.starts_with('/') {
        Some(match text.strip_suffix(" (deleted)") {
            Some(path) => Fd::Deleted(PathBuf::from(path)),
            None => Fd::File(PathBuf::from(text.as_ref())),
        })
    } else if text.starts_with("socket:") {
        Some(Fd::Socket {
            protocol: None,
            ip: None,
        })
    } else {
        Some(Fd::Other)
    }
}

fn proc_cloexec(pid: u32, fd: i32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}"))
        .ok()
        .and_then(|info| {
            info.lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 8).ok())
        })
        .is_some_and(|flags| flags & 0o2000000 != 0)
}

fn initial_task(pid: u32) -> Result<Task> {
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).context("read tracee cwd")?;
    let mut fds = HashMap::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))
        .context("read tracee fds")?
        .flatten()
    {
        if let Ok(fd) = entry.file_name().to_string_lossy().parse() {
            if let Some(info) = proc_fd(pid, fd) {
                fds.insert(fd, FdEntry::new(info, proc_cloexec(pid, fd)));
            }
        }
    }
    Ok(Task {
        fs: Rc::new(RefCell::new(FsState {
            cwd: Some(cwd),
            root: Root::of(&format!("/proc/{pid}")),
            view: new_view(),
            untrusted: false,
        })),
        fds: Rc::new(RefCell::new(fds)),
        session: 0,
    })
}

fn created_cloexec(event: &Event) -> Option<bool> {
    let a = &event.args;
    Some(match event.syscall {
        2 => a[1] & O_CLOEXEC != 0,
        257 | 437 | 428 => a[2] & O_CLOEXEC != 0,
        85 | 32 | 43 | 213 | 253 | 284 => false,
        292 => a[2] & O_CLOEXEC != 0,
        41 | 290 | 283 => a[1] & O_CLOEXEC != 0,
        288 | 289 => a[3] & O_CLOEXEC != 0,
        291 | 294 | 323 | 447 => a[0] & O_CLOEXEC != 0,
        282 => false,
        319 | 430 | 432 => a[1] & 1 != 0,
        433 => a[2] & 1 != 0,
        300 => a[0] & 1 != 0,
        298 => a[4] & 8 != 0,
        304 => a[2] & O_CLOEXEC != 0,
        240 | 434 | 438 | 425 => true,
        _ => return None,
    })
}

#[derive(Default)]
pub struct Observer {
    tasks: HashMap<u32, Task>,
}

impl Observer {
    pub fn seed(&mut self, session: u64, pid: u32, tids: &[u32]) -> Result<()> {
        let mut task = initial_task(pid)?;
        task.session = session;
        for tid in tids {
            self.tasks.insert(*tid, task.clone());
        }
        Ok(())
    }

    pub fn forget_session(&mut self, session: u64) {
        self.tasks.retain(|_, task| task.session != session);
    }

    #[cfg(test)]
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    fn rename(&mut self, renamer: &Task, from: &Path, to: &Path, exchange: bool) {
        if from == to {
            return;
        }
        let join = |base: &Path, rest: &Path| -> PathBuf {
            if rest.as_os_str().is_empty() {
                base.to_path_buf()
            } else {
                base.join(rest)
            }
        };
        let swap = |path: &PathBuf| -> Option<PathBuf> {
            if let Ok(rest) = path.strip_prefix(from) {
                Some(join(to, rest))
            } else if exchange {
                path.strip_prefix(to).ok().map(|rest| join(from, rest))
            } else {
                None
            }
        };
        let (root, view) = {
            let fs = renamer.fs.borrow();
            (fs.root.as_ref().map(|r| r.id), fs.view)
        };
        let same_view = |task: &Task| {
            let fs = task.fs.borrow();
            task.session == renamer.session
                && (fs.view == view || (root.is_some() && fs.root.as_ref().map(|r| r.id) == root))
        };
        let mut seen: Vec<*const RefCell<FdTable>> = Vec::new();
        let mut seen_fs: Vec<*const RefCell<FsState>> = Vec::new();
        for task in self.tasks.values().filter(|t| same_view(t)) {
            if !seen.contains(&Rc::as_ptr(&task.fds)) {
                seen.push(Rc::as_ptr(&task.fds));
                for entry in task.fds.borrow_mut().values_mut() {
                    let displaced = match &entry.fd {
                        Fd::File(path) | Fd::Lexical(path) => !exchange && path.starts_with(to),
                        _ => false,
                    };
                    if displaced {
                        if let Fd::File(path) | Fd::Lexical(path) = &entry.fd {
                            entry.fd = Fd::Deleted(path.clone());
                        }
                    } else if let Fd::File(path) | Fd::Lexical(path) = &mut entry.fd {
                        if let Some(new) = swap(path) {
                            *path = new;
                        }
                    }
                }
            }
            if seen_fs.contains(&Rc::as_ptr(&task.fs)) {
                continue;
            }
            seen_fs.push(Rc::as_ptr(&task.fs));
            let mut fs = task.fs.borrow_mut();
            if let Some(new) = fs.cwd.as_ref().and_then(swap) {
                fs.cwd = Some(new);
            }
        }
    }

    fn unlinked(&mut self, task: &Task, gone: &Path) {
        let view = task.fs.borrow().view;
        let mut seen: Vec<*const RefCell<FdTable>> = Vec::new();
        for other in self.tasks.values() {
            if other.session != task.session || other.fs.borrow().view != view {
                continue;
            }
            if seen.contains(&Rc::as_ptr(&other.fds)) {
                continue;
            }
            seen.push(Rc::as_ptr(&other.fds));
            for entry in other.fds.borrow_mut().values_mut() {
                if let Fd::File(path) | Fd::Lexical(path) = &entry.fd {
                    if path == gone {
                        entry.fd = Fd::Deleted(path.clone());
                    }
                }
            }
        }
    }

    pub fn distrust(&mut self, tid: u32) {
        if let Some(task) = self.tasks.get(&tid) {
            task.fs.borrow_mut().untrusted = true;
        }
    }

    pub fn observe(&mut self, event: &Event) -> Observation {
        let mut out = Observation::default();
        if event.kind == EVENT_EXIT {
            self.tasks.remove(&event.tid);
            return out;
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = self.tasks.entry(event.tid) {
            match initial_task(event.pid) {
                Ok(mut task) => {
                    task.session = event.session;
                    entry.insert(task);
                }
                Err(_) => {
                    out.incomplete
                        .push("cannot read tracee cwd/fd state".into());
                    entry.insert(Task {
                        fs: Rc::new(RefCell::new(FsState {
                            cwd: None,
                            root: None,
                            view: new_view(),
                            untrusted: false,
                        })),
                        fds: Rc::new(RefCell::new(HashMap::new())),
                        session: event.session,
                    });
                }
            }
        }
        let task = self.tasks[&event.tid].clone();
        if event.kind == EVENT_FORK {
            let flags = event.args[0];
            self.tasks.insert(
                event.result as u32,
                Task {
                    fs: if flags & 0x200 != 0 {
                        task.fs.clone()
                    } else {
                        let mut fs = task.fs.borrow().clone();
                        if flags & 0x20000 != 0 {
                            fs.root = Root::of(&format!("/proc/{}", event.result as u32));
                            fs.view = new_view();
                        }
                        Rc::new(RefCell::new(fs))
                    },
                    fds: if flags & 0x400 != 0 {
                        task.fds.clone()
                    } else {
                        Rc::new(RefCell::new(task.fds.borrow().clone()))
                    },
                    session: task.session,
                },
            );
            return out;
        }
        if event.flags & IDENTITY_UNVERIFIED != 0 {
            out.incomplete
                .push("task identity could not be verified".into());
        }
        if task.fs.borrow().untrusted {
            out.untrusted = true;
            out.incomplete
                .push("replayed process state includes unverified syscalls".into());
        }
        if event.flags & (CAPTURE_ERROR | PATH_TRUNCATED) != 0 {
            out.incomplete.push(format!(
                "argument capture failed (flags={})",
                event.flags & (CAPTURE_ERROR | PATH_TRUNCATED)
            ));
        }
        let nr = event.syscall;
        if event.flags & PATH_AT_EXIT != 0 && OUTPUT_OR_EXEC.contains(&nr) {
            out.incomplete
                .push("path re-read at syscall exit may not be the path the kernel used".into());
        }
        let mut path_values = Vec::new();
        for (slot, (arg, dirarg)) in path_arguments(nr).into_iter().enumerate() {
            if arg < 0 {
                continue;
            }
            let roles = path_roles(nr, slot, event);
            add_groups(&mut out.groups, &roles);
            let n = event.path_len[slot] as usize;
            if n >= PATH_LEN {
                out.incomplete.push("invalid path length".into());
                continue;
            }
            if event.flags & (PATH_NULL[slot] | PATH_ERROR[slot]) != 0 {
                let null = event.flags & PATH_NULL[slot] != 0;
                let on_fd = nr == 280 && slot == 0 && null;
                if !(null && event.result == EFAULT) && !on_fd {
                    out.incomplete
                        .push(format!("path operand {slot} not captured"));
                }
                continue;
            }
            let raw = String::from_utf8_lossy(&event.paths[slot][..n]);
            let base = if dirarg < 0 || event.args[dirarg as usize] as i32 == AT_FDCWD {
                task.fs.borrow().cwd.clone()
            } else {
                match get_fd(&task, event.pid, event.args[dirarg as usize] as i32) {
                    Some(Fd::File(path)) => Some(path),
                    Some(Fd::Lexical(path)) => {
                        out.incomplete
                            .push(format!("symlinks of directory {path:?} not resolved"));
                        Some(path)
                    }
                    Some(Fd::Socket { .. } | Fd::Other) if raw.is_empty() => continue,
                    _ => None,
                }
            };
            if raw.starts_with('/') || base.is_some() {
                let full = if raw.starts_with('/') {
                    PathBuf::from(raw.as_ref())
                } else {
                    base.unwrap().join(raw.as_ref())
                };
                let root = task.fs.borrow().root.clone();
                let (resolved, unresolved) = if entry_operation(event, slot) {
                    resolve_entry(root.as_deref(), &full)
                } else {
                    resolve_path(root.as_deref(), &full)
                };
                let exact = unresolved.is_none();
                if let Some(why) = unresolved {
                    out.incomplete
                        .push(format!("symlinks of {:?} not resolved ({why})", resolved));
                }
                path_values.push((resolved.clone(), exact));
                out.operands.push(resolved.to_string_lossy().into_owned());
                out.operand_slots.push(slot);
                add_target(
                    &mut out.paths,
                    resolved.to_string_lossy().into_owned(),
                    &roles,
                );
            } else {
                out.incomplete
                    .push(format!("cannot resolve the base directory of path {raw:?}"));
            }
        }
        for (fd, roles) in fd_operands(event) {
            add_groups(&mut out.groups, &roles);
            if event.result == EBADF {
                continue;
            }
            match get_fd(&task, event.pid, fd) {
                Some(Fd::File(path) | Fd::Lexical(path) | Fd::Deleted(path)) => {
                    if matches!(get_fd(&task, event.pid, fd), Some(Fd::Deleted(_))) {
                        out.deleted.push(path.to_string_lossy().into_owned());
                    }
                    if matches!(get_fd(&task, event.pid, fd), Some(Fd::Lexical(_))) {
                        out.incomplete
                            .push(format!("symlinks of fd {fd} target {path:?} not resolved"));
                    }
                    add_groups(&mut out.groups, &["FILE"]);
                    let mut roles = roles.clone();
                    roles.insert(0, "FILE");
                    add_target(&mut out.paths, path.to_string_lossy().into_owned(), &roles);
                }
                Some(Fd::Socket { protocol, ip }) => {
                    add_groups(&mut out.groups, &["NETWORK"]);
                    let mut roles = roles.clone();
                    roles.push("NETWORK");
                    if let Some(p) = protocol {
                        add_target(&mut out.protocols, p, &roles);
                    }
                    if let Some(ip) = ip {
                        add_target(&mut out.ips, ip, &roles);
                    }
                }
                Some(Fd::Other) => {}
                Some(Fd::Unknown) | None if fd >= 0 => {
                    out.incomplete.push(format!("cannot resolve fd {fd}"))
                }
                Some(Fd::Unknown) | None => {}
            }
        }
        if nr == 41 || nr == 53 {
            let proto = protocol(event.args[0], event.args[1], event.args[2]);
            if let Some(p) = proto {
                add_target(&mut out.protocols, p, &[]);
            }
        }
        let endpoint = address(event);
        if let Some(ip) = endpoint.as_ref() {
            let mut roles = fd_operands(event)
                .into_iter()
                .next()
                .map(|(_, roles)| roles)
                .unwrap_or_default();
            roles.push("NETWORK");
            out.ips.clear();
            add_target(&mut out.ips, ip.clone(), &roles);
        }
        if is_network(nr) {
            out.scopes.push("NETWORK".into());
        }
        if matches!(nr, 59 | 322) {
            out.scopes.push("EXECVE".into());
        }
        out.mode = requested_mode(event);
        if out.mode.is_some() && creates(event) {
            out.umask_captured = event.reserved & UMASK_VALID != 0;
            out.umask = if out.umask_captured {
                Some(event.reserved & 0o777)
            } else {
                umask(event.pid)
            };
            if event.result >= 0 {
                out.created = if matches!(nr, 83 | 258 | 133 | 259) {
                    Some(true)
                } else if event.flags & CREATED != 0 {
                    out.created_mode = Some(event.created_mode);
                    Some(true)
                } else if event.flags & CREATE_UNKNOWN != 0 {
                    None
                } else {
                    Some(false)
                };
            }
        }
        out.paths.sort_by(|a, b| a.value.cmp(&b.value));
        out.protocols.sort_by(|a, b| a.value.cmp(&b.value));
        if event.flags & NO_RETURN == 0 {
            self.update_descriptors(event, &task, &path_values, endpoint);
        }
        out
    }

    fn update_descriptors(
        &mut self,
        event: &Event,
        task: &Task,
        paths: &[(PathBuf, bool)],
        endpoint: Option<String>,
    ) {
        let path = paths.first();
        let (nr, a, result) = (event.syscall, &event.args, event.result);
        let source = |fd: u64| get_fd(task, event.pid, fd as i32).unwrap_or(Fd::Unknown);
        if nr == 3 && result != EBADF {
            task.fds.borrow_mut().remove(&(a[0] as i32));
        }
        if result < 0 {
            return;
        }
        if matches!(nr, 82 | 264 | 316) {
            if let (Some((from, _)), Some((to, _))) = (paths.first(), paths.get(1)) {
                let renamer = task.clone();
                self.rename(&renamer, from, to, nr == 316 && a[4] & 2 != 0);
            }
        }
        if matches!(nr, 87 | 263 | 84) {
            if let Some((gone, _)) = paths.first() {
                let renamer = task.clone();
                self.unlinked(&renamer, gone);
            }
        }
        let mut task = task.clone();
        if (nr == 272 && a[0] & 0x400 != 0) || (nr == 436 && a[2] & 2 != 0) {
            let copy = task.fds.borrow().clone();
            task.fds = Rc::new(RefCell::new(copy));
            self.tasks.insert(event.tid, task.clone());
        }
        if nr == 272 && a[0] & (0x200 | 0x20000) != 0 {
            let copy = task.fs.borrow().clone();
            task.fs = Rc::new(RefCell::new(copy));
            self.tasks.insert(event.tid, task.clone());
        }
        if matches!(nr, 161 | 155 | 308) || (nr == 272 && a[0] & 0x20000 != 0) {
            let mut fs = task.fs.borrow_mut();
            fs.root = Root::of(&format!("/proc/{}/task/{}", event.pid, event.tid));
            fs.view = new_view();
        }
        let created = created_cloexec(event);
        let new = match nr {
            2 | 257 | 437 | 85 | 428 => Some(match path {
                Some((path, true)) => Fd::File(path.clone()),
                Some((path, false)) => Fd::Lexical(path.clone()),
                None => Fd::Unknown,
            }),
            432 => Some(Fd::Unknown),
            33 if a[0] == a[1] => None,
            32 | 292 => Some(source(a[0])),
            33 => Some(source(a[0])),
            72 => match a[1] {
                0 | 1030 => Some(source(a[0])),
                _ => None,
            },
            41 => Some(Fd::Socket {
                protocol: protocol(a[0], a[1], a[2]),
                ip: None,
            }),
            43 | 288 => Some(match source(a[0]) {
                Fd::Socket { protocol, .. } => Fd::Socket { protocol, ip: None },
                _ => Fd::Socket {
                    protocol: None,
                    ip: None,
                },
            }),
            282 | 289 if a[0] as i32 != -1 => None,
            304 | 438 => Some(Fd::Unknown),
            _ if created.is_some() => Some(Fd::Other),
            _ => None,
        };
        let mut table = task.fds.borrow_mut();
        if let Some(fd) = new {
            let cloexec = match nr {
                72 => a[1] == 1030,
                _ => created.unwrap_or(false),
            };
            table.insert(result as i32, FdEntry::new(fd, cloexec));
        }
        match nr {
            22 | 293 | 53 => {
                let cloexec = match nr {
                    293 => a[1] & O_CLOEXEC != 0,
                    53 => a[1] & O_CLOEXEC != 0,
                    _ => false,
                };
                for fd in event.fds.into_iter().filter(|fd| *fd >= 0) {
                    let kind = if nr == 53 {
                        Fd::Socket {
                            protocol: None,
                            ip: None,
                        }
                    } else {
                        Fd::Other
                    };
                    table.insert(fd, FdEntry::new(kind, cloexec));
                }
            }
            72 if a[1] == 2 => {
                if let Some(entry) = table.get_mut(&(a[0] as i32)) {
                    entry.cloexec = a[2] & 1 != 0;
                }
            }
            16 if matches!(a[1], 0x5450 | 0x5451) => {
                if let Some(entry) = table.get_mut(&(a[0] as i32)) {
                    entry.cloexec = a[1] == 0x5451;
                }
            }
            436 => {
                let (first, last) = (a[0], a[1]);
                let in_range = |fd: &i32| (*fd as u64) >= first && (*fd as u64) <= last;
                if a[2] & 4 != 0 {
                    for (_, entry) in table.iter_mut().filter(|(fd, _)| in_range(fd)) {
                        entry.cloexec = true;
                    }
                } else {
                    table.retain(|fd, _| !in_range(fd));
                }
            }
            42 => {
                let fd = a[0] as i32;
                let (proto, cloexec) = match table.get(&fd) {
                    Some(FdEntry {
                        fd: Fd::Socket { protocol, .. },
                        cloexec,
                    }) => (protocol.clone(), *cloexec),
                    Some(entry) => (None, entry.cloexec),
                    None => (None, false),
                };
                table.insert(
                    fd,
                    FdEntry::new(
                        Fd::Socket {
                            protocol: proto,
                            ip: endpoint,
                        },
                        cloexec,
                    ),
                );
            }
            80 => {
                task.fs.borrow_mut().cwd = path.filter(|(_, exact)| *exact).map(|(p, _)| p.clone())
            }
            81 => {
                task.fs.borrow_mut().cwd = match table.get(&(a[0] as i32)) {
                    Some(FdEntry {
                        fd: Fd::File(path), ..
                    }) => Some(path.clone()),
                    _ => None,
                };
            }
            _ => {}
        }
        drop(table);
        if matches!(nr, 59 | 322) {
            let kept: FdTable = task
                .fds
                .borrow()
                .iter()
                .filter(|(_, entry)| !entry.cloexec)
                .map(|(fd, entry)| (*fd, entry.clone()))
                .collect();
            if event.tid != event.pid {
                self.tasks.remove(&event.tid);
            }
            self.tasks.insert(
                event.pid,
                Task {
                    fs: task.fs.clone(),
                    fds: Rc::new(RefCell::new(kept)),
                    session: task.session,
                },
            );
        }
    }
}

const O_CREAT: u64 = 0x40;
const O_TMPFILE: u64 = 0x400000;

fn open_creates(event: &Event) -> bool {
    let flags = match event.syscall {
        2 => event.args[1],
        257 | 437 => event.args[2],
        _ => return false,
    };
    flags & (O_CREAT | O_TMPFILE) != 0
}

pub fn creates(event: &Event) -> bool {
    open_creates(event) || matches!(event.syscall, 85 | 83 | 258 | 133 | 259)
}

pub fn exclusive_create(event: &Event) -> bool {
    let flags = match event.syscall {
        2 => event.args[1],
        257 | 437 => event.args[2],
        _ => return false,
    };
    flags & (O_CREAT | 0x80) == (O_CREAT | 0x80)
}

fn umask(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let value = status.lines().find_map(|l| l.strip_prefix("Umask:"))?;
    u32::from_str_radix(value.trim(), 8).ok()
}

fn requested_mode(event: &Event) -> Option<u32> {
    let a = &event.args;
    if event.syscall == 437 && event.flags & CAPTURE_ERROR != 0 {
        return None;
    }
    let bits = |m: u64| Some((m & 0o7777) as u32);
    match event.syscall {
        2 if open_creates(event) => bits(a[2]),
        257 | 437 if open_creates(event) => bits(a[3]),
        85 | 83 | 133 | 90 | 91 => bits(a[1]),
        258 | 259 | 268 | 452 => bits(a[2]),
        _ => None,
    }
}

fn add_groups(groups: &mut Vec<String>, roles: &[&str]) {
    for role in roles {
        if !groups.iter().any(|g| g == role) {
            groups.push(role.to_string());
        }
    }
}

const OUTPUT_OR_EXEC: &[u64] = &[
    4, 6, 59, 89, 137, 191, 192, 194, 195, 262, 267, 322, 332,
];

const METADATA_WRITE: &[u64] = &[
    76, 82, 83, 84, 87, 90, 92, 94, 132, 133, 188, 189, 197, 198, 235, 258, 259, 260, 261, 263,
    264, 268, 280, 316, 452,
];

fn path_roles(nr: u64, slot: usize, event: &Event) -> Vec<&'static str> {
    let mut roles = vec!["FILE"];
    match nr {
        2 | 257 | 437 => {
            roles.push("OPEN");
            let flags = if nr == 2 { event.args[1] } else { event.args[2] };
            if flags & 3 != 1 {
                roles.push("READ");
            }
            if flags & 3 != 0 || flags & (0x40 | 0x200) != 0 {
                roles.push("WRITE");
            }
        }
        85 => roles.extend(["OPEN", "WRITE"]),
        86 | 265 => {
            if slot == 1 {
                roles.push("WRITE");
            }
        }
        88 | 266 => roles.push("WRITE"),
        89 | 267 => roles.push("READ"),
        nr if METADATA_WRITE.contains(&nr) => roles.push("WRITE"),
        _ => {}
    }
    roles
}

fn fd_operands(event: &Event) -> Vec<(i32, Vec<&'static str>)> {
    let fd = |i: usize| event.args[i] as i32;
    let nr = event.syscall;
    match nr {
        0 | 17 | 19 | 78 | 187 | 217 | 295 | 327 | 45 | 47 | 299 => vec![(fd(0), vec!["READ"])],
        1 | 18 | 20 | 77 | 285 | 296 | 328 | 278 | 91 | 93 | 190 | 199 | 44 | 46 | 307 => {
            vec![(fd(0), vec!["WRITE"])]
        }
        40 => vec![(fd(0), vec!["WRITE"]), (fd(1), vec!["READ"])],
        280 if event.flags & PATH_NULL[0] != 0 => vec![(fd(0), vec!["WRITE"])],
        275 | 326 => vec![(fd(0), vec!["READ"]), (fd(2), vec!["WRITE"])],
        276 => vec![(fd(0), vec!["READ"]), (fd(1), vec!["WRITE"])],
        9 => {
            if event.args[3] & 0x20 != 0 {
                return Vec::new();
            }
            let (prot, kind) = (event.args[2], event.args[3] & 0xf);
            let mut roles = Vec::new();
            if prot & 1 != 0 {
                roles.push("READ");
            }
            if prot & 2 != 0 && matches!(kind, 1 | 3) {
                roles.push("WRITE");
            }
            vec![(fd(4), roles)]
        }
        _ => fd_argument(nr).map(|i| vec![(fd(i), Vec::new())]).unwrap_or_default(),
    }
}

fn get_fd(task: &Task, pid: u32, fd: i32) -> Option<Fd> {
    let known = task.fds.borrow().get(&fd).map(|entry| entry.fd.clone());
    match known {
        Some(Fd::Unknown) => None,
        Some(fd) => Some(fd),
        None => {
            let found = proc_fd(pid, fd)?;
            task.fds
                .borrow_mut()
                .insert(fd, FdEntry::new(found.clone(), proc_cloexec(pid, fd)));
            Some(found)
        }
    }
}

fn entry_operation(event: &Event, slot: usize) -> bool {
    const NOFOLLOW: u64 = 0x100;
    let a = &event.args;
    match event.syscall {
        82 | 264 | 316 | 87 | 263 | 84 | 6 | 89 | 267 | 94 | 88 | 266 => true,
        189 | 192 | 195 | 198 => true,
        86 => slot == 1,
        265 => slot == 1 || a[4] & 0x400 == 0,
        262 | 439 | 452 | 280 => a[3] & NOFOLLOW != 0,
        332 => a[2] & NOFOLLOW != 0,
        260 => a[4] & NOFOLLOW != 0,
        _ => false,
    }
}

fn resolve_entry(root: Option<&Root>, path: &Path) -> (PathBuf, Option<&'static str>) {
    use std::path::Component;
    let raw = path.as_os_str().as_bytes();
    if raw.ends_with(b"/") || raw.ends_with(b"/.") {
        return resolve_path(root, path);
    }
    match path.components().next_back() {
        Some(Component::Normal(name)) => {
            let parent = path.parent().unwrap_or(Path::new("/"));
            let (dir, unresolved) = resolve_path(root, parent);
            (dir.join(name), unresolved)
        }
        _ => resolve_path(root, path),
    }
}

fn resolve_path(root: Option<&Root>, path: &Path) -> (PathBuf, Option<&'static str>) {
    match root {
        Some(root) => resolve_in(root.dir.as_fd(), path),
        None => (normalize(path), Some("tracee root unavailable")),
    }
}

fn resolve_in(root: BorrowedFd, path: &Path) -> (PathBuf, Option<&'static str>) {
    fn push_components(todo: &mut Vec<OsString>, path: &[u8]) {
        todo.extend(path.split(|b| *b == b'/').rev().map(|c| OsString::from_vec(c.to_vec())));
    }
    let mut todo = Vec::new();
    push_components(&mut todo, path.as_os_str().as_bytes());
    let mut names: Vec<OsString> = Vec::new();
    let mut dirs: Vec<OwnedFd> = Vec::new();
    let (mut missing, mut in_proc, mut magic, mut links) = (false, false, false, 0);
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    while let Some(name) = todo.pop() {
        match name.as_bytes() {
            b"" | b"." => continue,
            b".." => {
                names.pop();
                dirs.truncate(names.len());
                in_proc &= names.len() > 1;
                continue;
            }
            _ => {}
        }
        if !missing && names.len() == 1 && names[0] == "proc" && proc_task_dir(&name) {
            in_proc = true;
        }
        if missing || in_proc {
            names.push(name);
            magic |= in_proc && follows_magic_link(&names);
            continue;
        }
        let dir = dirs.last().map_or(root, |d| d.as_fd());
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            return (normalize(path), Some("invalid path component"));
        };
        let n = unsafe {
            libc::readlinkat(dir.as_raw_fd(), c_name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n >= 0 {
            links += 1;
            if n as usize >= buf.len() || links > 40 {
                return (normalize(path), Some("symlink too long or nested too deeply"));
            }
            let target = &buf[..n as usize];
            if target.starts_with(b"/") {
                names.clear();
                dirs.clear();
            }
            push_components(&mut todo, target);
            continue;
        }
        match errno() {
            libc::EINVAL => {
                if !todo.is_empty() {
                    let fd = unsafe {
                        libc::openat(
                            dir.as_raw_fd(),
                            c_name.as_ptr(),
                            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd >= 0 {
                        dirs.push(unsafe { OwnedFd::from_raw_fd(fd) });
                    } else if matches!(errno(), libc::ENOENT | libc::ENOTDIR) {
                        missing = true;
                    } else {
                        return (normalize(path), Some("lookup in the tracee root failed"));
                    }
                }
                names.push(name);
            }
            libc::ENOENT | libc::ENOTDIR => {
                missing = true;
                names.push(name);
            }
            _ => return (normalize(path), Some("lookup in the tracee root failed")),
        }
    }
    let mut resolved = PathBuf::from("/");
    resolved.extend(&names);
    (resolved, magic.then_some("follows a /proc magic link"))
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn proc_task_dir(name: &OsStr) -> bool {
    let name = name.as_bytes();
    name == b"self" || name == b"thread-self" || (!name.is_empty() && name.iter().all(u8::is_ascii_digit))
}

fn follows_magic_link(names: &[OsString]) -> bool {
    if names.len() < 3 || names[0] != "proc" || !proc_task_dir(&names[1]) {
        return false;
    }
    let mut rest = &names[2..];
    if rest.len() > 2 && rest[0] == "task" {
        rest = &rest[2..];
    }
    match rest {
        [link] => matches!(link.as_bytes(), b"cwd" | b"root" | b"exe"),
        [dir, _] => matches!(dir.as_bytes(), b"fd" | b"map_files"),
        _ => false,
    }
}

fn protocol(family: u64, kind: u64, proto: u64) -> Option<String> {
    if !matches!(family, 2 | 10) {
        return None;
    }
    if proto != 0 {
        Some(proto.to_string())
    } else {
        match kind & 0xf {
            1 => Some("6".into()),
            2 => Some("17".into()),
            _ => None,
        }
    }
}

fn address(event: &Event) -> Option<String> {
    let family = u16::from_ne_bytes([event.address[0], event.address[1]]);
    match family {
        2 if event.address_len >= 16 => Some(
            Ipv4Addr::new(
                event.address[4],
                event.address[5],
                event.address[6],
                event.address[7],
            )
            .to_string(),
        ),
        10 if event.address_len >= 28 => {
            let bytes: [u8; 16] = event.address[8..24].try_into().ok()?;
            Some(Ipv6Addr::from(bytes).to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Target;
    const PATH_ERROR_FLAG: u32 = PATH_ERROR[0];
    fn syscall(nr: u64) -> Event {
        let mut e = Event::empty();
        e.pid = u32::MAX;
        e.tid = 100;
        e.kind = EVENT_SYSCALL;
        e.syscall = nr;
        e
    }
    fn exec(o: &mut Observer, tid: u32, file: &str) -> Observation {
        let mut e = syscall(59);
        e.tid = tid;
        e.pid = tid;
        path(&mut e, file);
        o.observe(&e)
    }
    fn observer() -> Observer {
        let mut o = Observer::default();
        o.tasks.insert(
            100,
            Task {
                fs: Rc::new(RefCell::new(FsState {
                    cwd: Some("/work".into()),
                    root: None,
                    view: new_view(),
                    untrusted: false,
                })),
                fds: Rc::new(RefCell::new(HashMap::new())),
                session: 0,
            },
        );
        o
    }
    fn own_root() -> Option<Rc<Root>> {
        let root = Root::of(&format!("/proc/{}", std::process::id()));
        assert!(root.is_some());
        root
    }
    fn open(o: &mut Observer, name: &str, flags: u64, fd: i64) {
        let mut e = syscall(2);
        path(&mut e, name);
        e.args[1] = flags;
        e.result = fd;
        o.observe(&e);
    }
    fn io(o: &mut Observer, nr: u64, fd: u64) -> Observation {
        let mut e = syscall(nr);
        e.args[0] = fd;
        o.observe(&e)
    }
    fn call(o: &mut Observer, nr: u64, args: [u64; 6], result: i64) -> Observation {
        let mut e = syscall(nr);
        e.args = args;
        e.result = result;
        o.observe(&e)
    }
    fn path(e: &mut Event, s: &str) {
        e.paths[0][..s.len()].copy_from_slice(s.as_bytes());
        e.path_len[0] = s.len() as u32;
    }
    #[test]
    fn dup_onto_stdout_is_checked_as_the_file() {
        let mut o = observer();
        o.tasks[&100].fds.borrow_mut().insert(1, FdEntry::new(Fd::Other, false));
        open(&mut o, "/secret", 1, 7);
        call(&mut o, 33, [7, 1, 0, 0, 0, 0], 1);
        let obs = io(&mut o, 1, 1);
        assert_eq!(obs.path_values(), vec!["/secret"]);
        assert_eq!(roles(&obs, "/secret"), vec!["FILE", "WRITE"]);
        o.tasks[&100].fds.borrow_mut().insert(1, FdEntry::new(Fd::File("/old".into()), false));
        call(&mut o, 33, [99, 1, 0, 0, 0, 0], 1);
        let obs = io(&mut o, 1, 1);
        assert!(obs.paths.is_empty() && !obs.incomplete.is_empty(), "{obs:?}");
        call(&mut o, 72, [7, 0, 10, 0, 0, 0], 10);
        call(&mut o, 292, [7, 11, O_CLOEXEC, 0, 0, 0], 11);
        assert_eq!(io(&mut o, 1, 10).path_values(), vec!["/secret"]);
        assert_eq!(io(&mut o, 1, 11).path_values(), vec!["/secret"]);
    }
    #[test]
    fn close_releases_the_descriptor_unless_it_was_invalid() {
        let mut o = observer();
        open(&mut o, "/a", 0, 5);
        call(&mut o, 3, [5, 0, 0, 0, 0, 0], -4);
        assert!(!io(&mut o, 0, 5).incomplete.is_empty());
        open(&mut o, "/b", 0, 5);
        call(&mut o, 3, [5, 0, 0, 0, 0, 0], EBADF);
        assert_eq!(io(&mut o, 0, 5).path_values(), vec!["/b"]);
        call(&mut o, 3, [5, 0, 0, 0, 0, 0], 0);
        open(&mut o, "/c", 0, 5);
        assert_eq!(io(&mut o, 0, 5).path_values(), vec!["/c"]);
        let mut e = syscall(0);
        e.args[0] = 42;
        e.result = EBADF;
        let obs = o.observe(&e);
        assert!(obs.paths.is_empty() && obs.incomplete.is_empty(), "{obs:?}");
        open(&mut o, "/d", 0, 6);
        call(&mut o, 436, [5, 6, 0, 0, 0, 0], 0);
        assert!(!io(&mut o, 0, 6).incomplete.is_empty());
    }
    #[test]
    fn exec_closes_only_close_on_exec_descriptors() {
        let mut o = observer();
        open(&mut o, "/keep", 0, 3);
        open(&mut o, "/cloexec", O_CLOEXEC, 4);
        open(&mut o, "/setfd", 0, 5);
        call(&mut o, 72, [5, 2, 1, 0, 0, 0], 0);
        open(&mut o, "/cleared", O_CLOEXEC, 6);
        call(&mut o, 72, [6, 2, 0, 0, 0, 0], 0);
        open(&mut o, "/ioctl", 0, 7);
        call(&mut o, 16, [7, 0x5451, 0, 0, 0, 0], 0);
        open(&mut o, "/range", 0, 8);
        call(&mut o, 436, [8, 8, 4, 0, 0, 0], 0);
        assert_eq!(io(&mut o, 0, 8).path_values(), vec!["/range"]);
        call(&mut o, 72, [3, 1030, 20, 0, 0, 0], 20);
        exec(&mut o, 100, "/bin/true");
        for (fd, expected) in [(3, Some("/keep")), (6, Some("/cleared")), (4, None), (5, None), (7, None), (8, None), (20, None)] {
            let obs = io(&mut o, 0, fd);
            match expected {
                Some(p) => assert_eq!(obs.path_values(), vec![p], "fd {fd}"),
                None => assert!(obs.paths.is_empty() && !obs.incomplete.is_empty(), "fd {fd}: {obs:?}"),
            }
        }
        open(&mut o, "/still", O_CLOEXEC, 9);
        let mut e = syscall(59);
        path(&mut e, "/missing");
        e.result = -2;
        o.observe(&e);
        assert_eq!(io(&mut o, 0, 9).path_values(), vec!["/still"]);
    }
    #[test]
    fn exec_gives_the_process_a_private_table() {
        let mut o = observer();
        let mut e = syscall(0);
        e.kind = EVENT_FORK;
        e.args[0] = 0x400;
        e.result = 101;
        o.observe(&e);
        open(&mut o, "/shared", 0, 3);
        exec(&mut o, 101, "/bin/true");
        open(&mut o, "/parent-only", 0, 4);
        let mut e = syscall(0);
        e.tid = 101;
        e.args[0] = 3;
        assert_eq!(o.observe(&e).path_values(), vec!["/shared"]);
        e.args[0] = 4;
        assert!(o.observe(&e).paths.is_empty());
    }
    #[test]
    fn pipes_socketpairs_and_unknown_creators() {
        let mut o = observer();
        let mut e = syscall(293);
        e.fds = [3, 4];
        o.observe(&e);
        for fd in [3, 4] {
            let obs = io(&mut o, 1, fd);
            assert!(obs.paths.is_empty() && obs.incomplete.is_empty(), "{obs:?}");
        }
        let mut e = syscall(53);
        e.args = [1, 1, 0, 0, 0, 0];
        e.fds = [5, 6];
        o.observe(&e);
        assert!(io(&mut o, 1, 6).names().contains(&"NETWORK".into()));
        call(&mut o, 290, [0, 0, 0, 0, 0, 0], 7);
        call(&mut o, 319, [0, 0, 0, 0, 0, 0], 8);
        call(&mut o, 304, [0, 0, 0, 0, 0, 0], 9);
        assert!(io(&mut o, 1, 7).incomplete.is_empty());
        assert!(io(&mut o, 1, 8).incomplete.is_empty());
        let obs = io(&mut o, 1, 9);
        assert!(obs.paths.is_empty() && !obs.incomplete.is_empty());
        open(&mut o, "/old", 0, 10);
        call(&mut o, 3, [10, 0, 0, 0, 0, 0], 0);
        let mut e = syscall(2);
        e.flags = PATH_ERROR[0];
        e.result = 10;
        o.observe(&e);
        let obs = io(&mut o, 0, 10);
        assert!(obs.paths.is_empty() && !obs.incomplete.is_empty());
        let mut e = syscall(262);
        e.args = [3, 0, 0, 0x1000, 0, 0];
        let obs = o.observe(&e);
        assert!(obs.paths.is_empty() && obs.incomplete.is_empty(), "{obs:?}");
    }
    #[test]
    fn open_tree_and_fchdir_keep_the_cwd_exact_or_unknown() {
        let mut o = observer();
        o.tasks[&100].fs.borrow_mut().root = own_root();
        let mut e = syscall(428);
        e.args[0] = AT_FDCWD as u64;
        path(&mut e, "/etc");
        e.result = 5;
        o.observe(&e);
        call(&mut o, 81, [5, 0, 0, 0, 0, 0], 0);
        let mut e = syscall(257);
        e.args[0] = AT_FDCWD as u64;
        path(&mut e, "hosts");
        e.result = 6;
        assert_eq!(o.observe(&e).path_values(), vec!["/etc/hosts"]);
        assert_eq!(io(&mut o, 0, 6).path_values(), vec!["/etc/hosts"]);
        call(&mut o, 290, [0; 6], 7);
        call(&mut o, 81, [7, 0, 0, 0, 0, 0], 0);
        let mut e = syscall(257);
        e.args[0] = AT_FDCWD as u64;
        path(&mut e, "hosts");
        let obs = o.observe(&e);
        assert!(obs.paths.is_empty() && !obs.incomplete.is_empty(), "{obs:?}");
        let mut e = syscall(80);
        e.flags = PATH_ERROR_FLAG;
        o.observe(&e);
        assert!(o.tasks[&100].fs.borrow().cwd.is_none());
    }
    #[test]
    fn resolution_stays_in_the_tracee_root() {
        use std::os::unix::fs::symlink;
        let top = std::env::temp_dir().join(format!("anota-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("x/a/b")).unwrap();
        fs::create_dir_all(top.join("proc")).unwrap();
        fs::create_dir_all(top.join("dev")).unwrap();
        fs::write(top.join("x/a/secret"), b"s").unwrap();
        symlink("/x/a/b", top.join("x/alias")).unwrap();
        symlink("/x/a/secret", top.join("x/link")).unwrap();
        symlink("../../../../x", top.join("x/up")).unwrap();
        symlink("/bin", top.join("x/hostlink")).unwrap();
        symlink("loop", top.join("x/loop")).unwrap();
        symlink("/proc/self/fd", top.join("dev/fd")).unwrap();
        let root = Root::pin(&top, Path::new("/proc/self/ns/mnt")).unwrap();
        let resolve = |p: &str| resolve_path(Some(&root), Path::new(p));
        let exact = |p: &str| (PathBuf::from(p), None);
        assert_eq!(resolve("/x/link"), exact("/x/a/secret"));
        assert_eq!(resolve("/x/alias/../secret"), exact("/x/a/secret"));
        assert_eq!(resolve("/../../x/link"), exact("/x/a/secret"));
        assert_eq!(resolve("/x/up/a/./secret"), exact("/x/a/secret"));
        assert_eq!(resolve("/x/hostlink/sh"), exact("/bin/sh"));
        assert_eq!(resolve("/x/a/secret/y"), exact("/x/a/secret/y"));
        assert_eq!(resolve("/x/new/../file"), exact("/x/file"));
        assert!(resolve("/x/loop").1.is_some());
        assert_eq!(
            resolve_entry(Some(&root), Path::new("/x/alias/../link")),
            exact("/x/a/link")
        );
        let magic = |p: &str| (PathBuf::from(p), Some("follows a /proc magic link"));
        assert_eq!(resolve("/dev/fd/3"), magic("/proc/self/fd/3"));
        assert_eq!(resolve("/proc/self/cwd/.."), magic("/proc/self"));
        assert_eq!(resolve("/proc/7/task/8/root/etc"), magic("/proc/7/task/8/root/etc"));
        assert_eq!(resolve("/dev/fd"), exact("/proc/self/fd"));
        assert_eq!(resolve("/proc/self/fd/../../../x/link"), exact("/x/a/secret"));
        assert_eq!(resolve("/proc/thread-self/status"), exact("/proc/thread-self/status"));
        assert_eq!(
            resolve_entry(Some(&root), Path::new("/proc/self/exe")),
            exact("/proc/self/exe")
        );
        assert_eq!(
            resolve_path(None, Path::new("/x/alias/../secret")),
            (PathBuf::from("/x/secret"), Some("tracee root unavailable"))
        );
        fs::remove_dir_all(&top).unwrap();
    }
    #[test]
    fn a_pinned_root_outlives_the_tracee() {
        let dir = std::env::temp_dir().join(format!("anota-pinned-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let root = Root::of(&format!("/proc/{}", child.id())).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(Root::of(&format!("/proc/{}", child.id())).is_none());
        let real = fs::canonicalize(dir.join("real")).unwrap();
        assert_eq!(resolve_path(Some(&root), &dir.join("link/f")), (real.join("f"), None));
        fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn unresolved_paths_stay_incomplete_in_cached_state() {
        let mut o = observer();
        open(&mut o, "/data/link", 0, 5);
        call(&mut o, 32, [5, 0, 0, 0, 0, 0], 6);
        for fd in [5, 6] {
            let obs = io(&mut o, 0, fd);
            assert_eq!(obs.path_values(), vec!["/data/link"]);
            assert!(obs.incomplete.iter().any(|m| m.contains("not resolved")), "{obs:?}");
        }
        let mut e = syscall(80);
        path(&mut e, "/data/dir");
        o.observe(&e);
        assert!(o.tasks[&100].fs.borrow().cwd.is_none());
    }
    #[test]
    fn new_mount_namespace_children_pin_their_own_root() {
        let mut o = observer();
        o.tasks[&100].fs.borrow_mut().root = own_root();
        let id = |o: &Observer, tid: u32| o.tasks[&tid].fs.borrow().root.as_ref().map(|r| r.id);
        let me = std::process::id();
        for (child, flags) in [(101u32, 0u64), (u32::MAX - 1, 0x20000), (me, 0x20000)] {
            let mut e = syscall(0);
            e.kind = EVENT_FORK;
            e.args[0] = flags;
            e.result = child as i64;
            o.observe(&e);
        }
        assert!(Rc::ptr_eq(
            o.tasks[&100].fs.borrow().root.as_ref().unwrap(),
            o.tasks[&101].fs.borrow().root.as_ref().unwrap()
        ));
        assert_eq!(id(&o, u32::MAX - 1), None);
        assert_eq!(id(&o, me), id(&o, 100));
        assert!(!Rc::ptr_eq(
            o.tasks[&100].fs.borrow().root.as_ref().unwrap(),
            o.tasks[&me].fs.borrow().root.as_ref().unwrap()
        ));
    }
    #[test]
    fn path_capture_failures_are_incomplete_unless_nothing_was_accessed() {
        let mut o = observer();
        o.tasks[&100].fs.borrow_mut().root = own_root();
        for (flags, result, incomplete) in [
            (PATH_ERROR[0], 0, true),
            (PATH_ERROR[0], EFAULT, true),
            (PATH_NULL[0], -2, true),
            (PATH_NULL[0], EFAULT, false),
            (PATH_TRUNCATED, 0, true),
        ] {
            let mut e = syscall(87);
            e.flags = flags;
            e.result = result;
            let obs = o.observe(&e);
            assert_eq!(!obs.incomplete.is_empty(), incomplete, "{flags} {result}: {obs:?}");
            assert!(obs.names().contains(&"WRITE".into()));
        }
        let mut e = syscall(257);
        e.args = [AT_FDCWD as u64, 0, 1, 0, 0, 0];
        e.path_len[0] = PATH_LEN as u32;
        let obs = o.observe(&e);
        assert!(obs.incomplete.iter().any(|m| m.contains("invalid path length")), "{obs:?}");
        assert!(obs.paths.is_empty());
        for group in ["FILE", "OPEN", "WRITE"] {
            assert!(obs.names().contains(&group.to_string()), "{group}: {obs:?}");
        }
        let mut e = syscall(87);
        e.flags = PATH_AT_EXIT;
        path(&mut e, "/tmp");
        let obs = o.observe(&e);
        assert!(obs.incomplete.is_empty() && obs.path_values() == vec!["/tmp"], "{obs:?}");
        for nr in [4u64, 262, 332, 89, 59] {
            let mut e = syscall(nr);
            e.flags = PATH_AT_EXIT;
            e.result = -2;
            e.args[0] = AT_FDCWD as u64;
            assert!(!o.observe(&e).incomplete.is_empty(), "{nr}");
        }
        let mut e = syscall(2);
        path(&mut e, "/tmp/never");
        e.flags = NO_RETURN;
        e.result = 9;
        o.observe(&e);
        assert!(o.tasks[&100].fds.borrow().get(&9).is_none());
        open(&mut o, "/tmp", 0, 5);
        let mut e = syscall(280);
        e.args[0] = 5;
        e.flags = PATH_NULL[0];
        let obs = o.observe(&e);
        assert!(obs.incomplete.is_empty(), "{obs:?}");
        assert_eq!(roles(&obs, "/tmp"), vec!["FILE", "WRITE"]);
    }
    #[test]
    fn session_state_is_dropped_with_the_session() {
        let mut o = observer();
        let mut e = syscall(0);
        e.kind = EVENT_FORK;
        e.result = 101;
        o.observe(&e);
        let mut e = syscall(39);
        e.tid = 200;
        e.session = 7;
        o.observe(&e);
        assert_eq!(o.task_count(), 3);
        o.forget_session(0);
        assert_eq!(o.task_count(), 1);
        o.forget_session(7);
        assert_eq!(o.task_count(), 0);
    }
    #[test]
    fn requested_modes_are_observed() {
        let mut o = observer();
        for (nr, args, expected) in [
            (257u64, [AT_FDCWD as u64, 0, 0x41, 0o666, 0, 0], Some(0o666)),
            (257, [AT_FDCWD as u64, 0, 0x1, 0o666, 0, 0], None),
            (437, [AT_FDCWD as u64, 0, 0x41, 0o600, 0, 0], Some(0o600)),
            (2, [0, 0x441, 0o644, 0, 0, 0], Some(0o644)),
            (2, [0, 0x2, 0o644, 0, 0, 0], None),
            (85, [0, 0o640, 0, 0, 0, 0], Some(0o640)),
            (83, [0, 0o755, 0, 0, 0, 0], Some(0o755)),
            (258, [AT_FDCWD as u64, 0, 0o700, 0, 0, 0], Some(0o700)),
            (133, [0, 0o100644, 0, 0, 0, 0], Some(0o644)),
            (90, [0, 0o4755, 0, 0, 0, 0], Some(0o4755)),
            (268, [AT_FDCWD as u64, 0, 0o600, 0, 0, 0], Some(0o600)),
            (1, [1, 0, 0, 0, 0, 0], None),
        ] {
            let mut e = syscall(nr);
            e.args = args;
            path(&mut e, "/tmp/m");
            assert_eq!(o.observe(&e).mode, expected, "{nr}");
        }
        let mut e = syscall(437);
        e.args = [AT_FDCWD as u64, 0, 0x7fff_0000_0041, 24, 0, 0];
        e.flags = CAPTURE_ERROR;
        path(&mut e, "/tmp/m");
        assert_eq!(o.observe(&e).mode, None);
        let mut e = syscall(257);
        e.args = [AT_FDCWD as u64, 0, 0x41, 0o666, 0, 0];
        e.reserved = UMASK_VALID | 0o077;
        path(&mut e, "/tmp/m");
        let obs = o.observe(&e);
        assert_eq!((obs.mode, obs.umask), (Some(0o666), Some(0o077)));
        let mut e = syscall(91);
        e.args = [1, 0o600, 0, 0, 0, 0];
        assert_eq!(o.observe(&e).mode, Some(0o600));
    }
    #[test]
    fn rename_is_replayed_into_descriptors_and_cwd() {
        let mut o = observer();
        open(&mut o, "/d/a", 0, 3);
        open(&mut o, "/old/key", 0, 4);
        open(&mut o, "/x", 0, 5);
        open(&mut o, "/y", 0, 6);
        let rename = |o: &mut Observer, nr: u64, from: &str, to: &str, flags: u64| {
            let mut e = syscall(nr);
            e.args = [AT_FDCWD as u64, 0, AT_FDCWD as u64, 0, flags, 0];
            path(&mut e, from);
            path2(&mut e, to);
            o.observe(&e);
        };
        rename(&mut o, 82, "/d/a", "/d/b", 0);
        rename(&mut o, 82, "/old", "/new", 0);
        rename(&mut o, 316, "/x", "/y", 2);
        let mut e = syscall(0);
        e.kind = EVENT_FORK;
        e.args[0] = 0x200;
        e.result = 101;
        o.observe(&e);
        o.tasks[&100].fs.borrow_mut().cwd = Some("/p".into());
        rename(&mut o, 316, "/p", "/q", 2);
        assert_eq!(o.tasks[&101].fs.borrow().cwd, Some(PathBuf::from("/q")));
        let mut e = syscall(257);
        e.tid = 101;
        e.args[0] = AT_FDCWD as u64;
        path(&mut e, "rel");
        assert_eq!(o.observe(&e).path_values(), vec!["/q/rel"]);
        o.tasks.insert(
            300,
            Task {
                fs: Rc::new(RefCell::new(FsState {
                    cwd: Some("/".into()),
                    root: None,
                    view: new_view(),
                    untrusted: false,
                })),
                fds: Rc::new(RefCell::new(HashMap::from([(7, FdEntry::new(Fd::File("/d/b".into()), false))]))),
                session: 9,
            },
        );
        assert_eq!(io(&mut o, 0, 3).path_values(), vec!["/d/b"]);
        assert_eq!(io(&mut o, 0, 4).path_values(), vec!["/new/key"]);
        assert_eq!(io(&mut o, 0, 5).path_values(), vec!["/y"]);
        assert_eq!(io(&mut o, 0, 6).path_values(), vec!["/x"]);
        let mut e = syscall(82);
        e.result = -2;
        path(&mut e, "/d/b");
        path2(&mut e, "/d/c");
        o.observe(&e);
        assert_eq!(io(&mut o, 0, 3).path_values(), vec!["/d/b"]);
        open(&mut o, "/dest", 0, 8);
        open(&mut o, "/tmpfile", 0, 9);
        rename(&mut o, 82, "/tmpfile", "/dest", 0);
        assert_eq!(io(&mut o, 0, 9).path_values(), vec!["/dest"]);
        let displaced = io(&mut o, 0, 8);
        assert_eq!(displaced.path_values(), vec!["/dest"]);
        assert_eq!(displaced.deleted, vec!["/dest"]);
        rename(&mut o, 82, "/dest", "/dest", 0);
        assert!(io(&mut o, 0, 9).deleted.is_empty());
        let mut e = syscall(87);
        path(&mut e, "/dest");
        o.observe(&e);
        assert_eq!(io(&mut o, 0, 9).deleted, vec!["/dest"]);
        open(&mut o, "/v/f", 0, 10);
        let mut e = syscall(0);
        e.kind = EVENT_FORK;
        e.result = 102;
        o.observe(&e);
        rename(&mut o, 82, "/v", "/w", 0);
        let mut e = syscall(0);
        e.tid = 102;
        e.args[0] = 10;
        assert_eq!(o.observe(&e).path_values(), vec!["/w/f"]);
        rename(&mut o, 82, "/d/b", "/d/z", 0);
        assert!(matches!(&o.tasks[&300].fds.borrow()[&7].fd, Fd::File(p) if p == Path::new("/d/b")));
        o.tasks[&100].fs.borrow_mut().root = own_root();
        o.tasks.insert(
            301,
            Task {
                fs: Rc::new(RefCell::new(FsState {
                    cwd: None,
                    root: own_root(),
                    view: new_view(),
                    untrusted: false,
                })),
                fds: Rc::new(RefCell::new(HashMap::from([(7, FdEntry::new(Fd::File("/anota-w/g".into()), false))]))),
                session: 0,
            },
        );
        rename(&mut o, 82, "/anota-w", "/anota-u", 0);
        assert!(matches!(&o.tasks[&301].fds.borrow()[&7].fd, Fd::File(p) if p == Path::new("/anota-u/g")));
    }
    #[test]
    fn entry_operations_do_not_follow_a_final_symlink() {
        let dir = std::env::temp_dir().join(format!("anota-entry-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        fs::write(&target, b"x").unwrap();
        let link = dir.join("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut o = observer();
        o.tasks[&100].fs.borrow_mut().root = own_root();
        let l = link.to_string_lossy().into_owned();
        for (nr, flags, expected) in [
            (87u64, 0u64, &link),
            (6, 0, &link),
            (4, 0, &target),
            (2, 0, &target),
            (262, 0x100, &link),
            (262, 0, &target),
            (332, 0x100, &link),
        ] {
            let mut e = syscall(nr);
            e.result = -1;
            e.args = [AT_FDCWD as u64, 0, 0, 0, 0, 0];
            if nr == 332 {
                e.args[2] = flags;
            } else if nr == 262 {
                e.args[3] = flags;
            }
            path(&mut e, &l);
            let canonical = fs::canonicalize(expected.parent().unwrap()).unwrap().join(expected.file_name().unwrap());
            assert_eq!(o.observe(&e).path_values(), vec![canonical.to_string_lossy()], "{nr}");
        }
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let alias = dir.join("alias");
        let _ = fs::remove_file(&alias);
        std::os::unix::fs::symlink(&sub, &alias).unwrap();
        let mut e = syscall(87);
        e.result = -1;
        let sub_canonical = fs::canonicalize(&sub).unwrap();
        for suffix in ["/", "/."] {
            let mut e = syscall(6);
            e.result = -1;
            path(&mut e, &format!("{}{suffix}", alias.to_string_lossy()));
            assert_eq!(o.observe(&e).path_values(), vec![sub_canonical.to_string_lossy()], "{suffix}");
        }
        let raw = format!("{}/../x", alias.to_string_lossy());
        path(&mut e, &raw);
        let expected = fs::canonicalize(&dir).unwrap().join("x");
        assert_eq!(o.observe(&e).path_values(), vec![expected.to_string_lossy()]);
        fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn descriptors_deleted_before_monitoring_stay_deleted() {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("anota-gone-{}", std::process::id()));
        let file = fs::File::create(&path).unwrap();
        fs::remove_file(&path).unwrap();
        match proc_fd(std::process::id(), file.as_raw_fd()) {
            Some(Fd::Deleted(p)) => assert_eq!(p, path),
            other => panic!("{other:?}"),
        }
    }
    #[test]
    fn non_leader_exec_moves_the_process_state_to_the_process_id() {
        let mut o = observer();
        open(&mut o, "/kept", 0, 3);
        let mut e = syscall(59);
        e.pid = 77;
        path(&mut e, "/bin/true");
        o.observe(&e);
        assert!(!o.tasks.contains_key(&100));
        let mut e = syscall(0);
        e.pid = 77;
        e.tid = 77;
        e.args[0] = 3;
        assert_eq!(o.observe(&e).path_values(), vec!["/kept"]);
    }
    #[test]
    fn mq_open_descriptors_are_always_close_on_exec() {
        let mut o = observer();
        call(&mut o, 240, [0; 6], 5);
        exec(&mut o, 100, "/bin/true");
        assert!(!o.tasks[&100].fds.borrow().contains_key(&5));
    }
    #[test]
    fn root_changes_pin_the_root_again() {
        let mut o = observer();
        let resolved = |o: &mut Observer, tid: u32| {
            let mut e = syscall(4);
            e.tid = tid;
            e.pid = if tid == 100 { u32::MAX } else { tid };
            path(&mut e, "/bin/true");
            let obs = o.observe(&e);
            (obs.path_values()[0].to_owned(), obs.incomplete.is_empty())
        };
        let host = fs::canonicalize("/bin/true").ok();
        let me = std::process::id();
        o.tasks.insert(me, o.tasks[&100].clone());
        for (nr, args) in [(161u64, [0u64; 6]), (155, [0; 6]), (308, [0; 6]), (272, [0x20000, 0, 0, 0, 0, 0])] {
            o.tasks[&100].fs.borrow_mut().root = own_root();
            let mut e = syscall(nr);
            e.args = args;
            if nr == 161 {
                path(&mut e, "/jail");
            }
            o.observe(&e);
            assert!(o.tasks[&100].fs.borrow().root.is_none(), "syscall {nr}");
            assert_eq!(resolved(&mut o, 100), ("/bin/true".into(), false));
            e.pid = me;
            e.tid = me;
            o.observe(&e);
            if let Some(host) = &host {
                assert_eq!(resolved(&mut o, me), (host.to_string_lossy().into_owned(), true), "{nr}");
            }
        }
    }
    #[test]
    fn openat_fd_read_dup_close_and_relative_paths() {
        let mut o = observer();
        let mut e = syscall(257);
        e.args[0] = AT_FDCWD as u64;
        e.result = 7;
        path(&mut e, "../secret");
        let obs = o.observe(&e);
        assert_eq!(obs.path_values(), vec!["/secret"]);
        assert!(obs.names().contains(&"READ".into()));
        e = syscall(32);
        e.args[0] = 7;
        e.result = 8;
        o.observe(&e);
        e = syscall(0);
        e.args[0] = 8;
        assert_eq!(o.observe(&e).path_values(), vec!["/secret"]);
        e = syscall(3);
        e.args[0] = 7;
        o.observe(&e);
        e = syscall(0);
        e.args[0] = 7;
        assert!(!o.observe(&e).incomplete.is_empty());
    }
    #[test]
    fn fork_inherits_fds_and_threads_share_them() {
        let mut o = observer();
        let mut e = syscall(2);
        path(&mut e, "/secret");
        e.result = 7;
        o.observe(&e);
        e.kind = EVENT_FORK;
        e.result = 101;
        e.args = [0; 6];
        o.observe(&e);
        e = syscall(0);
        e.tid = 101;
        e.args[0] = 7;
        assert_eq!(o.observe(&e).path_values(), vec!["/secret"]);
        e = syscall(3);
        e.args[0] = 7;
        o.observe(&e);
        e = syscall(0);
        e.tid = 101;
        e.args[0] = 7;
        assert_eq!(o.observe(&e).path_values(), vec!["/secret"]);
        e = syscall(0);
        e.kind = EVENT_FORK;
        e.result = 102;
        e.args[0] = 0x400;
        o.observe(&e);
        e = syscall(2);
        path(&mut e, "/shared");
        e.result = 9;
        o.observe(&e);
        e = syscall(0);
        e.tid = 102;
        e.args[0] = 9;
        assert_eq!(o.observe(&e).path_values(), vec!["/shared"]);
    }
    #[test]
    fn socket_protocol_and_ipv4_connect() {
        let mut o = observer();
        let mut e = syscall(41);
        e.args = [2, 1, 0, 0, 0, 0];
        e.result = 5;
        o.observe(&e);
        e = syscall(42);
        e.args[0] = 5;
        e.address_len = 16;
        e.address[0..2].copy_from_slice(&2u16.to_ne_bytes());
        e.address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let obs = o.observe(&e);
        assert_eq!(obs.ips, vec![Target::new("127.0.0.1", &["NETWORK"])]);
        assert_eq!(obs.protocols, vec![Target::new("6", &["NETWORK"])]);
        e = syscall(1);
        e.args[0] = 5;
        let obs = o.observe(&e);
        assert!(obs.names().contains(&"NETWORK".into()));
        assert_eq!(obs.ips, vec![Target::new("127.0.0.1", &["WRITE", "NETWORK"])]);
    }
    #[test]
    fn descriptor_replay_does_not_use_a_reused_live_fd() {
        use std::os::fd::AsRawFd;
        let live = fs::File::open("/dev/null").unwrap();
        let mut o = observer();
        let mut e = syscall(2);
        e.pid = std::process::id();
        e.result = live.as_raw_fd() as i64;
        path(&mut e, "/captured-path");
        o.observe(&e);
        e = syscall(0);
        e.pid = std::process::id();
        e.args[0] = live.as_raw_fd() as u64;
        assert_eq!(o.observe(&e).path_values(), vec!["/captured-path"]);
    }

    fn path2(e: &mut Event, s: &str) {
        e.paths[1][..s.len()].copy_from_slice(s.as_bytes());
        e.path_len[1] = s.len() as u32;
    }
    fn roles(obs: &Observation, path: &str) -> Vec<String> {
        obs.paths
            .iter()
            .find(|t| t.value == path)
            .unwrap_or_else(|| panic!("{path} not observed in {obs:?}"))
            .roles
            .clone()
    }
    #[test]
    fn metadata_operations_have_write_role_on_the_right_operand() {
        let mut o = observer();
        for (nr, args, expected) in [
            (87u64, [0u64; 6], vec!["FILE", "WRITE"]),
            (84, [0; 6], vec!["FILE", "WRITE"]),
            (83, [0, 0o755, 0, 0, 0, 0], vec!["FILE", "WRITE"]),
            (90, [0, 0o600, 0, 0, 0, 0], vec!["FILE", "WRITE"]),
            (92, [0; 6], vec!["FILE", "WRITE"]),
            (76, [0; 6], vec!["FILE", "WRITE"]),
            (85, [0, 0o644, 0, 0, 0, 0], vec!["FILE", "OPEN", "WRITE"]),
            (4, [0; 6], vec!["FILE"]),
            (21, [0; 6], vec!["FILE"]),
            (89, [0; 6], vec!["FILE", "READ"]),
        ] {
            let mut e = syscall(nr);
            e.args = args;
            path(&mut e, "/data/x");
            assert_eq!(roles(&o.observe(&e), "/data/x"), expected, "syscall {nr}");
        }
        for nr in [263u64, 268, 260, 258] {
            let mut e = syscall(nr);
            e.args[0] = AT_FDCWD as u64;
            path(&mut e, "rel");
            assert_eq!(roles(&o.observe(&e), "/work/rel"), vec!["FILE", "WRITE"], "{nr}");
        }
        let mut e = syscall(86);
        path(&mut e, "/data/old");
        path2(&mut e, "/data/new");
        let obs = o.observe(&e);
        assert_eq!(roles(&obs, "/data/old"), vec!["FILE"]);
        assert_eq!(roles(&obs, "/data/new"), vec!["FILE", "WRITE"]);
        let mut e = syscall(316);
        e.args[0] = AT_FDCWD as u64;
        e.args[2] = AT_FDCWD as u64;
        path(&mut e, "a");
        path2(&mut e, "b");
        let obs = o.observe(&e);
        assert_eq!(roles(&obs, "/work/a"), vec!["FILE", "WRITE"]);
        assert_eq!(roles(&obs, "/work/b"), vec!["FILE", "WRITE"]);
        let mut e = syscall(88);
        path(&mut e, "/data/link");
        let obs = o.observe(&e);
        assert_eq!(obs.path_values(), vec!["/data/link"]);
        assert_eq!(roles(&obs, "/data/link"), vec!["FILE", "WRITE"]);
    }
    #[test]
    fn transfer_syscalls_read_the_input_and_write_the_output() {
        let mut o = observer();
        for (fd, name) in [(5, "/in"), (6, "/out")] {
            let mut e = syscall(2);
            path(&mut e, name);
            e.result = fd;
            o.observe(&e);
        }
        for (nr, args) in [
            (40u64, [6u64, 5, 0, 0, 0, 0]),
            (275, [5, 0, 6, 0, 0, 0]),
            (326, [5, 0, 6, 0, 0, 0]),
            (276, [5, 6, 0, 0, 0, 0]),
        ] {
            let mut e = syscall(nr);
            e.args = args;
            let obs = o.observe(&e);
            assert_eq!(roles(&obs, "/in"), vec!["FILE", "READ"], "{nr}");
            assert_eq!(roles(&obs, "/out"), vec!["FILE", "WRITE"], "{nr}");
        }
        for (flags, expected) in [(2u64, vec!["FILE", "READ"]), (1, vec!["FILE", "READ", "WRITE"])] {
            let mut e = syscall(9);
            e.args = [0, 4096, 3, flags, 5, 0];
            assert_eq!(roles(&o.observe(&e), "/in"), expected);
        }
        let mut e = syscall(9);
        e.args = [0, 4096, 3, 0x22, u64::MAX, 0];
        assert!(o.observe(&e).paths.is_empty());
    }
    fn policy(json: &str) -> crate::policy::Policy {
        let request: crate::policy::Request = serde_json::from_str(json).unwrap();
        crate::policy::Policy::compile(&request, Path::new("/")).unwrap()
    }
    #[test]
    fn group_membership_does_not_depend_on_operand_resolution() {
        let mut o = observer();
        o.tasks[&100].fds.borrow_mut().insert(5, FdEntry::new(Fd::Other, false));
        o.tasks[&100].fds.borrow_mut().insert(
            6,
            FdEntry::new(
                Fd::Socket {
                    protocol: None,
                    ip: None,
                },
                false,
            ),
        );
        let block_write =
            policy(r#"{"version":1,"action":"replace","pid":1,"blocked":["WRITE"]}"#);
        let allow_read =
            policy(r#"{"version":1,"action":"replace","pid":1,"allowed":["READ"]}"#);
        let block_network =
            policy(r#"{"version":1,"action":"replace","pid":1,"blocked":["NETWORK"]}"#);
        for (nr, fd, writes) in [(20u64, 5u64, true), (19, 5, false), (1, 6, true), (0, 6, false)] {
            let mut e = syscall(nr);
            e.args[0] = fd;
            let obs = o.observe(&e);
            assert!(obs.incomplete.is_empty(), "{obs:?}");
            assert_eq!(block_write.evaluate(&e, &obs).len(), writes as usize, "{nr}");
            assert_eq!(allow_read.evaluate(&e, &obs).len(), writes as usize, "{nr}");
            let network = fd == 6;
            assert_eq!(block_network.evaluate(&e, &obs).len(), network as usize, "{nr}");
        }
    }
    #[test]
    fn exec_path_is_an_operand_of_the_exec_scope() {
        let mut o = observer();
        let mut e = syscall(59);
        path(&mut e, "/usr/bin/id");
        let obs = o.observe(&e);
        assert_eq!(obs.path_values(), vec!["/usr/bin/id"]);
        assert!(obs.scopes.contains(&"EXECVE".into()));
    }

    #[test]
    fn rename_checks_both_paths_and_unix_sockets_are_not_tcp() {
        let mut o = observer();
        let mut e = syscall(82);
        e.result = -2;
        path(&mut e, "/safe/source");
        let dest = b"/outside/target";
        e.paths[1][..dest.len()].copy_from_slice(dest);
        e.path_len[1] = dest.len() as u32;
        assert_eq!(o.observe(&e).path_values(), vec!["/outside/target", "/safe/source"]);
        let mut e = syscall(41);
        e.args = [1, 1, 0, 0, 0, 0];
        assert!(o.observe(&e).protocols.is_empty());
    }
}
