#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_probe_read_kernel,
        bpf_probe_read_user, bpf_probe_read_user_buf, bpf_probe_read_user_str_bytes,
        generated::{bpf_get_current_task, bpf_send_signal},
    },
    macros::{map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
    Global,
};
use syscall_tracepoint_common::*;

#[no_mangle]
static FORK_CHILD_PID_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static ENTER_ID_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static ENTER_ARGS_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static EXIT_RET_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static TASK_FS_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FS_UMASK_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FILE_OFFSETS_VALID: Global<u32> = Global::new(0);
#[no_mangle]
static TASK_FILES_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FILES_FDT_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FDT_FD_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FDT_MAX_FDS_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FILE_MODE_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static FILE_INODE_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static INODE_MODE_OFFSET: Global<u32> = Global::new(0);
const FMODE_CREATED: u32 = 0x100000;

unsafe fn fd_created(fd: u64) -> Option<(bool, u32)> {
    if FILE_OFFSETS_VALID.load() == 0 {
        return None;
    }
    let read = |address: usize| bpf_probe_read_kernel(address as *const usize).ok();
    let task = bpf_get_current_task() as usize;
    let files = read(task + TASK_FILES_OFFSET.load() as usize).filter(|p| *p != 0)?;
    let fdt = read(files + FILES_FDT_OFFSET.load() as usize).filter(|p| *p != 0)?;
    let max: u32 = bpf_probe_read_kernel((fdt + FDT_MAX_FDS_OFFSET.load() as usize) as *const u32).ok()?;
    if fd >= max as u64 {
        return None;
    }
    let array = read(fdt + FDT_FD_OFFSET.load() as usize).filter(|p| *p != 0)?;
    let file = read(array + 8 * fd as usize).filter(|p| *p != 0)?;
    let mode: u32 = bpf_probe_read_kernel((file + FILE_MODE_OFFSET.load() as usize) as *const u32).ok()?;
    let inode = read(file + FILE_INODE_OFFSET.load() as usize).filter(|p| *p != 0)?;
    let i_mode: u16 = bpf_probe_read_kernel((inode + INODE_MODE_OFFSET.load() as usize) as *const u16).ok()?;
    Some((mode & FMODE_CREATED != 0, i_mode as u32))
}

unsafe fn current_umask() -> Option<u32> {
    let (fs_offset, umask_offset) = (TASK_FS_OFFSET.load(), FS_UMASK_OFFSET.load());
    if fs_offset == 0 {
        return None;
    }
    let task = bpf_get_current_task() as usize;
    let fs: usize = bpf_probe_read_kernel((task + fs_offset as usize) as *const usize).ok()?;
    if fs == 0 {
        return None;
    }
    bpf_probe_read_kernel((fs + umask_offset as usize) as *const u32).ok()
}
#[no_mangle]
static EXEC_PID_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static EXEC_OLD_PID_OFFSET: Global<u32> = Global::new(0);
#[no_mangle]
static START_BOOTTIME_OFFSET: Global<u32> = Global::new(0);

#[map]
static WATCHED: HashMap<u32, [u64; 2]> = HashMap::with_max_entries(32768, 0);
#[map]
static SESSIONS: HashMap<u64, u64> = HashMap::with_max_entries(1024, 0);
#[map]
static PENDING: HashMap<u32, Event> = HashMap::with_max_entries(4096, 0);
#[map]
static ABORT: HashMap<u64, u32> = HashMap::with_max_entries(1024, 0);

const SIGABRT: u32 = 6;
#[map]
static SCRATCH: PerCpuArray<Event> = PerCpuArray::with_max_entries(1, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024 * 1024, 0);
#[map]
static LOST: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

unsafe fn emit(event: &Event) -> Result<(), ()> {
    let n = event.record_len();
    if n > core::mem::size_of::<Event>() {
        return Err(());
    }
    let bytes = core::slice::from_raw_parts((event as *const Event).cast::<u8>(), n);
    EVENTS.output::<[u8]>(bytes, 0).map_err(|_| ())
}

fn lost() {
    if let Some(ptr) = LOST.get_ptr_mut(0) {
        unsafe {
            *ptr = (*ptr).wrapping_add(1);
        }
    }
}

unsafe fn current_start() -> Option<u64> {
    let offset = START_BOOTTIME_OFFSET.load();
    if offset == 0 {
        return None;
    }
    let task = bpf_get_current_task() as usize;
    bpf_probe_read_kernel((task + offset as usize) as *const u64)
        .ok()
        .map(|ns| ns / 10_000_000)
}

unsafe fn watched_session(tid: u32) -> Option<(u64, bool)> {
    let entry = &mut *WATCHED.get_ptr_mut(&tid)?;
    if START_BOOTTIME_OFFSET.load() == 0 {
        return Some((entry[0], true));
    }
    let Some(start) = current_start() else {
        return Some((entry[0], false));
    };
    if entry[1] == 0 {
        entry[1] = start;
    } else if entry[1] != start {
        let _ = WATCHED.remove(&tid);
        return None;
    }
    Some((entry[0], true))
}

unsafe fn prepare(kind: u32) -> Option<&'static mut Event> {
    let id = bpf_get_current_pid_tgid();
    let tid = id as u32;
    let (session, verified) = watched_session(tid)?;
    let generation = *SESSIONS.get(&session)?;
    let event = &mut *SCRATCH.get_ptr_mut(0)?;
    event.session = session;
    event.generation = generation;
    event.pid = (id >> 32) as u32;
    event.tid = tid;
    event.kind = kind;
    event.flags = 0;
    event.syscall = 0;
    event.result = 0;
    event.args = [0; 6];
    event.path_len = [0; 2];
    event.address_len = 0;
    event.reserved = 0;
    event.fds = [-1; 2];
    event.created_mode = 0;
    event.start = current_start().unwrap_or(0);
    if !verified {
        event.flags |= IDENTITY_UNVERIFIED;
    }
    Some(event)
}

unsafe fn capture_address(event: &mut Event, address: u64, length: u64) {
    if address == 0 || length < 2 {
        return;
    }
    let Ok(family) = bpf_probe_read_user::<u16>(address as *const u16) else {
        event.flags |= CAPTURE_ERROR;
        return;
    };
    let n = match family {
        2 if length >= 16 => 16,
        10 if length >= 28 => 28,
        _ => 0,
    };
    if n != 0 {
        if bpf_probe_read_user_buf(address as *const u8, &mut event.address[..n]).is_ok() {
            event.address_len = n as u32;
        } else {
            event.flags |= CAPTURE_ERROR;
        }
    }
}

unsafe fn read_path(event: &mut Event, i: usize, pointer: u64) -> bool {
    match bpf_probe_read_user_str_bytes(pointer as *const u8, &mut event.paths[i]) {
        Ok(bytes) => {
            event.path_len[i] = bytes.len() as u32;
            if bytes.len() >= PATH_LEN - 1 {
                event.flags |= PATH_TRUNCATED;
            }
            true
        }
        Err(_) => false,
    }
}

#[tracepoint]
pub fn sys_enter(ctx: TracePointContext) -> u32 {
    if unsafe { enter(&ctx) }.is_err() {
        lost();
    }
    0
}

unsafe fn enter(ctx: &TracePointContext) -> Result<(), i32> {
    let tid = bpf_get_current_pid_tgid() as u32;
    if let Some((session, true)) = watched_session(tid) {
        if let Some(owner) = ABORT.get(&session) {
            if bpf_get_current_uid_gid() as u32 == *owner {
                bpf_send_signal(SIGABRT);
            }
        }
    }
    let Some(event) = prepare(EVENT_SYSCALL) else {
        return Ok(());
    };
    event.syscall = ctx.read_at::<u64>(ENTER_ID_OFFSET.load() as usize)?;
    event.args = ctx.read_at::<[u64; 6]>(ENTER_ARGS_OFFSET.load() as usize)?;
    let specs = path_arguments(event.syscall);
    for i in 0..2 {
        let (arg, _) = specs[i];
        if arg >= 0 && arg < 6 {
            let pointer = event.args[arg as usize];
            if pointer == 0 {
                event.flags |= PATH_NULL[i];
            } else if !read_path(event, i, pointer) {
                event.flags |= PATH_ERROR[i];
            }
        }
    }
    match event.syscall {
        42 | 49 => capture_address(event, event.args[1], event.args[2]),
        44 => capture_address(event, event.args[4], event.args[5]),
        46 | 307 => {
            let name = bpf_probe_read_user::<u64>(event.args[1] as *const u64);
            let len = bpf_probe_read_user::<u32>((event.args[1] + 8) as *const u32);
            if let (Ok(name), Ok(len)) = (name, len) {
                capture_address(event, name, len as u64);
            } else {
                event.flags |= CAPTURE_ERROR;
            }
        }
        437 => {
            match bpf_probe_read_user::<[u64; 2]>(event.args[2] as *const [u64; 2]) {
                Ok(how) => {
                    event.args[2] = how[0];
                    event.args[3] = how[1];
                }
                Err(_) => event.flags |= CAPTURE_ERROR,
            }
        }
        435 => {
            match bpf_probe_read_user::<u64>(event.args[0] as *const u64) {
                Ok(flags) => event.args[0] = flags,
                Err(_) => event.flags |= CAPTURE_ERROR,
            }
        }
        _ => {}
    }
    if creating(event.syscall) {
        if let Some(umask) = current_umask() {
            event.reserved = UMASK_VALID | (umask & 0o777);
        }
    }
    PENDING.insert(event.tid, &*event, 0)?;
    Ok(())
}

#[tracepoint]
pub fn sys_exit(ctx: TracePointContext) -> u32 {
    unsafe {
        let tid = bpf_get_current_pid_tgid() as u32;
        if let Some(ptr) = PENDING.get_ptr_mut(&tid) {
            let event = &mut *ptr;
            if let Ok(result) = ctx.read_at::<i64>(EXIT_RET_OFFSET.load() as usize) {
                event.result = result;
                let specs = path_arguments(event.syscall);
                for i in 0..2 {
                    let (arg, _) = specs[i];
                    if event.flags & PATH_ERROR[i] != 0 && arg >= 0 && arg < 6 {
                        let pointer = event.args[arg as usize];
                        if read_path(event, i, pointer) {
                            event.flags = (event.flags & !PATH_ERROR[i]) | PATH_AT_EXIT;
                        }
                    }
                }
                let creat = match event.syscall {
                    85 => true,
                    2 => event.args[1] & 0x40 != 0,
                    257 | 437 => event.args[2] & 0x40 != 0,
                    _ => false,
                };
                if creat && result >= 0 {
                    match fd_created(result as u64) {
                        Some((true, i_mode)) => {
                            event.flags |= CREATED;
                            event.created_mode = i_mode & 0o7777;
                        }
                        Some((false, _)) => {}
                        None => event.flags |= CREATE_UNKNOWN,
                    }
                }
                if result == 0 && matches!(event.syscall, 22 | 293 | 53) {
                    let array = if event.syscall == 53 { event.args[3] } else { event.args[0] };
                    match bpf_probe_read_user::<[i32; 2]>(array as *const [i32; 2]) {
                        Ok(fds) => event.fds = fds,
                        Err(_) => event.flags |= CAPTURE_ERROR,
                    }
                }
                if emit(event).is_err() {
                    lost();
                }
            } else {
                lost();
            }
            let _ = PENDING.remove(&tid);
        }
    }
    0
}

#[tracepoint]
pub fn process_fork(ctx: TracePointContext) -> u32 {
    unsafe {
        let Some(event) = prepare(EVENT_FORK) else {
            return 0;
        };
        let Ok(child) = ctx.read_at::<u32>(FORK_CHILD_PID_OFFSET.load() as usize) else {
            lost();
            return 0;
        };
        if let Some(parent) = PENDING.get(&event.tid) {
            if matches!(parent.syscall, 56 | 435) {
                event.args[0] = parent.args[0];
            }
        }
        event.result = child as i64;
        if event.flags & IDENTITY_UNVERIFIED == 0
            && WATCHED.insert(&child, &[event.session, 0], 0).is_err()
        {
            lost();
        }
        if emit(event).is_err() {
            lost();
        }
    }
    0
}

#[tracepoint]
pub fn process_exit(_ctx: TracePointContext) -> u32 {
    unsafe {
        let tid = bpf_get_current_pid_tgid() as u32;
        if let Some(ptr) = PENDING.get_ptr_mut(&tid) {
            let pending = &mut *ptr;
            pending.flags |= NO_RETURN;
            if emit(pending).is_err() {
                lost();
            }
        }
        let _ = PENDING.remove(&tid);
        if let Some(event) = prepare(EVENT_EXIT) {
            if emit(event).is_err() {
                lost();
            }
        }
        let _ = WATCHED.remove(&tid);
    }
    0
}

#[tracepoint]
pub fn process_exec(ctx: TracePointContext) -> u32 {
    unsafe {
        let (Ok(pid), Ok(old)) = (
            ctx.read_at::<u32>(EXEC_PID_OFFSET.load() as usize),
            ctx.read_at::<u32>(EXEC_OLD_PID_OFFSET.load() as usize),
        ) else {
            lost();
            return 0;
        };
        if pid == old {
            return 0;
        }
        if let Some(pending) = PENDING.get_ptr(&old) {
            let token = &*pending;
            if matches!(token.syscall, 59 | 322)
                && token.pid == pid
                && token.flags & IDENTITY_UNVERIFIED == 0
            {
                if let Some(entry) = WATCHED.get(&old) {
                    if START_BOOTTIME_OFFSET.load() == 0
                        || (token.start != 0 && entry[1] == token.start)
                    {
                        let _ = WATCHED.remove(&old);
                    }
                }
                let start = current_start().unwrap_or(0);
                if WATCHED.insert(&pid, &[token.session, start], 0).is_err() {
                    lost();
                }
                if PENDING.insert(&pid, token, 0).is_err() {
                    lost();
                }
                let _ = PENDING.remove(&old);
            }
        }
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
