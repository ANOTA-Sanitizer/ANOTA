use anyhow::{bail, ensure, Context, Result};
use aya::{
    maps::{HashMap, MapData, PerCpuArray, RingBuf},
    programs::TracePoint,
    Ebpf, EbpfLoader,
};
use std::{collections::HashSet, fs, path::Path};
use syscall_tracepoint_common::Event;

fn field_offset(format: &str, field: &str, size: u32) -> Result<u32> {
    for line in format.lines() {
        let parts: Vec<_> = line.split(';').map(str::trim).collect();
        let Some(declaration) = parts.first().and_then(|s| s.strip_prefix("field:")) else {
            continue;
        };
        let name = declaration.split_whitespace().last().unwrap_or("");
        if name.split('[').next() != Some(field) {
            continue;
        }
        let number = |key: &str| -> Result<u32> {
            parts
                .iter()
                .find_map(|s| s.strip_prefix(key))
                .with_context(|| format!("missing {key} for tracepoint field {field}"))?
                .trim()
                .parse()
                .context("invalid tracepoint field number")
        };
        ensure!(
            number("size:")? == size,
            "unsupported size of tracepoint field {field}"
        );
        let offset = number("offset:")?;
        ensure!(
            offset >= 8 && offset <= 4096 - size,
            "invalid tracepoint field offset: {field}"
        );
        return Ok(offset);
    }
    bail!("missing tracepoint field {field}")
}

fn tracepoint_offset(event: &str, field: &str, size: u32) -> Result<u32> {
    let mut last_error = None;
    for root in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        let path = format!("{root}/events/{event}/format");
        match fs::read_to_string(&path) {
            Ok(format) => return field_offset(&format, field, size).with_context(|| path),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap()).with_context(|| format!("read {event}/format from tracefs"))
}

const MIN_RING: u32 = 16 * 1024;
const MAX_RING: u32 = 1 << 30;

pub fn ring_footprint(len: usize) -> u64 {
    8 + (len as u64).div_ceil(8) * 8
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct Pending(Event);
unsafe impl aya::Pod for Pending {}

pub struct Kernel {
    _bpf: Ebpf,
    watched: HashMap<MapData, u32, [u64; 2]>,
    sessions: HashMap<MapData, u64, u64>,
    pending: HashMap<MapData, u32, Pending>,
    abort: HashMap<MapData, u64, u32>,
    events: RingBuf<MapData>,
    lost: PerCpuArray<MapData, u64>,
    last_lost: u64,
    pub ring_records: u64,
    pub ring_bytes: u64,
    corrupt: u64,
    pub lifetimes_verified: bool,
}

impl Kernel {
    pub fn load(path: &Path, ring_bytes: Option<u32>) -> Result<Self> {
        anyhow::ensure!(
            cfg!(target_arch = "x86_64"),
            "the syscall decoder currently supports native x86_64 Linux only"
        );
        let child_pid = tracepoint_offset("sched/sched_process_fork", "child_pid", 4)?;
        let enter_id = tracepoint_offset("raw_syscalls/sys_enter", "id", 8)?;
        let enter_args = tracepoint_offset("raw_syscalls/sys_enter", "args", 48)?;
        let exit_ret = tracepoint_offset("raw_syscalls/sys_exit", "ret", 8)?;
        let (task_fs, fs_umask) = fs::read("/sys/kernel/btf/vmlinux")
            .map_err(anyhow::Error::from)
            .and_then(|btf| {
                Ok((
                    crate::btf::member_offset(&btf, "task_struct", "fs")?,
                    crate::btf::member_offset(&btf, "fs_struct", "umask")?,
                ))
            })
            .unwrap_or_else(|e| {
                eprintln!(
                    "ANOTA_SYSCALL monitor warning: no umask offsets in kernel BTF ({e:#}); \
                     the umask is read from /proc when events are processed"
                );
                (0, 0)
            });
        let files: [u32; 7] = fs::read("/sys/kernel/btf/vmlinux")
            .map_err(anyhow::Error::from)
            .and_then(|btf| {
                let m = |s, f| crate::btf::member_offset(&btf, s, f);
                Ok([
                    m("task_struct", "files")?,
                    m("files_struct", "fdt")?,
                    m("fdtable", "fd")?,
                    m("fdtable", "max_fds")?,
                    m("file", "f_mode")?,
                    m("file", "f_inode")?,
                    m("inode", "i_mode")?,
                ])
            })
            .unwrap_or_else(|e| {
                eprintln!(
                    "ANOTA_SYSCALL monitor warning: no file offsets in kernel BTF ({e:#}); \
                     O_CREAT opens are not known to create files"
                );
                [0; 7]
            });
        let files_valid: u32 = (files != [0; 7]) as u32;
        let exec_pid = tracepoint_offset("sched/sched_process_exec", "pid", 4)?;
        let exec_old_pid = tracepoint_offset("sched/sched_process_exec", "old_pid", 4)?;
        let start_boottime = fs::read("/sys/kernel/btf/vmlinux")
            .map_err(anyhow::Error::from)
            .and_then(|btf| crate::btf::member_offset(&btf, "task_struct", "start_boottime"))
            .unwrap_or_else(|e| {
                eprintln!(
                    "ANOTA_SYSCALL monitor warning: no task_struct.start_boottime in kernel BTF \
                     ({e:#}); task lifetimes are not verified"
                );
                0
            });
        let mut loader = EbpfLoader::new();
        if let Some(size) = ring_bytes {
            ensure!(
                size.is_power_of_two() && (MIN_RING..=MAX_RING).contains(&size),
                "--ring-bytes must be a power of two from {MIN_RING} to {MAX_RING}"
            );
            loader.map_max_entries("EVENTS", size);
        }
        let mut bpf = loader
            .override_global("FORK_CHILD_PID_OFFSET", &child_pid, true)
            .override_global("ENTER_ID_OFFSET", &enter_id, true)
            .override_global("ENTER_ARGS_OFFSET", &enter_args, true)
            .override_global("EXIT_RET_OFFSET", &exit_ret, true)
            .override_global("TASK_FS_OFFSET", &task_fs, true)
            .override_global("FS_UMASK_OFFSET", &fs_umask, true)
            .override_global("FILE_OFFSETS_VALID", &files_valid, true)
            .override_global("TASK_FILES_OFFSET", &files[0], true)
            .override_global("FILES_FDT_OFFSET", &files[1], true)
            .override_global("FDT_FD_OFFSET", &files[2], true)
            .override_global("FDT_MAX_FDS_OFFSET", &files[3], true)
            .override_global("FILE_MODE_OFFSET", &files[4], true)
            .override_global("FILE_INODE_OFFSET", &files[5], true)
            .override_global("INODE_MODE_OFFSET", &files[6], true)
            .override_global("EXEC_PID_OFFSET", &exec_pid, true)
            .override_global("EXEC_OLD_PID_OFFSET", &exec_old_pid, true)
            .override_global("START_BOOTTIME_OFFSET", &start_boottime, true)
            .load_file(path)
            .context("load eBPF object (requires BPF/perf privileges)")?;
        let watched = HashMap::try_from(bpf.take_map("WATCHED").context("WATCHED map")?)?;
        let sessions = HashMap::try_from(bpf.take_map("SESSIONS").context("SESSIONS map")?)?;
        let pending = HashMap::try_from(bpf.take_map("PENDING").context("PENDING map")?)?;
        let abort = HashMap::try_from(bpf.take_map("ABORT").context("ABORT map")?)?;
        let events = RingBuf::try_from(bpf.take_map("EVENTS").context("EVENTS map")?)?;
        let lost = PerCpuArray::try_from(bpf.take_map("LOST").context("LOST map")?)?;
        for (program, category, point) in [
            ("process_fork", "sched", "sched_process_fork"),
            ("process_exit", "sched", "sched_process_exit"),
            ("sys_exit", "raw_syscalls", "sys_exit"),
            ("process_exec", "sched", "sched_process_exec"),
            ("sys_enter", "raw_syscalls", "sys_enter"),
        ] {
            let p: &mut TracePoint = bpf
                .program_mut(program)
                .context("missing tracepoint program")?
                .try_into()?;
            p.load().with_context(|| format!("verify {program}"))?;
            p.attach(category, point)
                .with_context(|| format!("attach {category}:{point}"))?;
        }
        Ok(Self {
            _bpf: bpf,
            watched,
            sessions,
            pending,
            abort,
            events,
            lost,
            last_lost: 0,
            ring_records: 0,
            ring_bytes: 0,
            corrupt: 0,
            lifetimes_verified: start_boottime != 0,
        })
    }
    pub fn install(&mut self, session: u64, generation: u64, tids: &[(u32, u64)]) -> Result<()> {
        self.sessions.insert(session, generation, 0)?;
        for tid in tids {
            self.watched.insert(tid.0, [session, tid.1], 0)?;
        }
        Ok(())
    }
    pub fn update(&mut self, session: u64, generation: u64) -> Result<()> {
        self.sessions.insert(session, generation, 0)?;
        Ok(())
    }
    pub fn disable(&mut self, session: u64) -> Result<()> {
        match self.sessions.remove(&session) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
    pub fn disarm(&mut self, session: u64) {
        let _ = self.abort.remove(&session);
    }
    pub fn abort(&mut self, session: u64, owner: u32) -> Result<()> {
        self.abort.insert(session, owner, 0)?;
        Ok(())
    }
    pub fn forget(&mut self, session: u64) {
        let _ = self.abort.remove(&session);
        for tid in self.session_tids(session) {
            if self.is_watched(tid, session) {
                let _ = self.watched.remove(&tid);
            }
        }
    }
    pub fn unwatch(&mut self, tid: u32, session: u64) {
        if self.is_watched(tid, session) {
            let _ = self.watched.remove(&tid);
        }
    }
    pub fn next(&mut self) -> Option<Event> {
        while let Some(bytes) = self.events.next() {
            self.ring_records += 1;
            self.ring_bytes += ring_footprint(bytes.len());
            if let Some(event) = Event::decode(&bytes) {
                return Some(event);
            }
            self.corrupt += 1;
            eprintln!(
                "ANOTA_SYSCALL monitor warning: malformed event record of {} bytes (counted as lost)",
                bytes.len()
            );
        }
        None
    }
    pub fn new_losses(&mut self) -> u64 {
        let corrupt = std::mem::take(&mut self.corrupt);
        match self.lost.get(&0, 0) {
            Ok(counts) => {
                let total: u64 = counts.iter().sum();
                let new = total.saturating_sub(self.last_lost);
                self.last_lost = total;
                new + corrupt
            }
            Err(_) => corrupt,
        }
    }
    pub fn in_flight(&self) -> HashSet<(u64, u64)> {
        self.pending
            .iter()
            .filter_map(|entry| entry.ok())
            .map(|(_, Pending(event))| (event.session, event.generation))
            .collect()
    }
    pub fn is_watched(&self, tid: u32, session: u64) -> bool {
        self.watched.get(&tid, 0).is_ok_and(|e| e[0] == session)
    }
    pub fn session_tids(&self, session: u64) -> Vec<u32> {
        self.watched
            .iter()
            .filter_map(|entry| entry.ok())
            .filter_map(|(tid, e)| (e[0] == session).then_some(tid))
            .collect()
    }
    pub fn live_sessions(&self) -> HashSet<u64> {
        self.watched
            .iter()
            .filter_map(|entry| entry.ok().map(|(_, e)| e[0]))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_records_carry_only_the_path_bytes_in_use() {
        use syscall_tracepoint_common::{EVENT_HEADER, PATH_LEN};
        let bytes = |e: &Event, n: usize| unsafe {
            std::slice::from_raw_parts((e as *const Event).cast::<u8>(), n).to_vec()
        };
        assert_eq!(std::mem::size_of::<Event>(), EVENT_HEADER + 2 * PATH_LEN);
        assert_eq!(ring_footprint(std::mem::size_of::<Event>()), 8464);
        let mut e = Event::empty();
        e.syscall = 0;
        e.args[0] = 3;
        e.address_len = 16;
        e.address[..4].copy_from_slice(&[2, 0, 0, 80]);
        assert_eq!(e.record_len(), EVENT_HEADER);
        let d = Event::decode(&bytes(&e, EVENT_HEADER)).unwrap();
        assert_eq!((d.args, d.address_len, d.address), (e.args, 16, e.address));
        let p = b"/etc/passwd";
        e.paths[0][..p.len()].copy_from_slice(p);
        e.path_len[0] = p.len() as u32;
        assert_eq!(e.record_len(), EVENT_HEADER + p.len());
        let d = Event::decode(&bytes(&e, e.record_len())).unwrap();
        assert_eq!(&d.paths[0][..p.len()], p);
        assert!(d.paths[0][p.len()..].iter().all(|b| *b == 0));
        let q = b"/tmp/new-name";
        e.paths[1][..q.len()].copy_from_slice(q);
        e.path_len[1] = q.len() as u32;
        assert_eq!(e.record_len(), EVENT_HEADER + PATH_LEN + q.len());
        let d = Event::decode(&bytes(&e, e.record_len())).unwrap();
        assert_eq!((&d.paths[0][..p.len()], &d.paths[1][..q.len()]), (&p[..], &q[..]));
        e.path_len = [70_000, 0];
        assert_eq!(e.record_len(), EVENT_HEADER + PATH_LEN);
        assert_eq!(Event::decode(&bytes(&e, e.record_len())).unwrap().path_len[0], 70_000);
        e.path_len = [0, 70_000];
        assert_eq!(e.record_len(), std::mem::size_of::<Event>());
        e.path_len = [p.len() as u32, 0];
        assert!(Event::decode(&bytes(&e, e.record_len() - 1)).is_none());
        assert!(Event::decode(&bytes(&e, e.record_len() + 1)).is_none());
        assert!(Event::decode(&bytes(&e, EVENT_HEADER - 1)).is_none());
        assert!(Event::decode(&vec![0; std::mem::size_of::<Event>() + 8]).is_none());
        assert_eq!(ring_footprint(EVENT_HEADER + 40), 8 + 304);
    }

    #[test]
    fn fork_formats_with_fixed_and_dynamic_comm() {
        let old = "field:char parent_comm[16]; offset:8; size:16; signed:1;\n\
                   field:pid_t parent_pid; offset:24; size:4; signed:1;\n\
                   field:char child_comm[16]; offset:28; size:16; signed:1;\n\
                   field:pid_t child_pid; offset:44; size:4; signed:1;";
        let new = "field:__data_loc char[] parent_comm; offset:8; size:4; signed:0;\n\
                   field:pid_t parent_pid; offset:12; size:4; signed:1;\n\
                   field:__data_loc char[] child_comm; offset:16; size:4; signed:0;\n\
                   field:pid_t child_pid; offset:20; size:4; signed:1;";
        assert_eq!(field_offset(old, "child_pid", 4).unwrap(), 44);
        assert_eq!(field_offset(new, "child_pid", 4).unwrap(), 20);
        assert!(field_offset(new, "child_pid", 8).is_err());
        assert!(field_offset(new, "missing", 4).is_err());
    }

    #[test]
    fn syscall_argument_array_offset() {
        let format = "field:long id; offset:8; size:8; signed:1;\n\
                      field:unsigned long args[6]; offset:16; size:48; signed:0;";
        assert_eq!(field_offset(format, "id", 8).unwrap(), 8);
        assert_eq!(field_offset(format, "args", 48).unwrap(), 16);
        assert!(field_offset("field:long ret; size:8;", "ret", 8).is_err());
        assert!(field_offset("field:long ret; offset:4096; size:8;", "ret", 8).is_err());
    }
}
