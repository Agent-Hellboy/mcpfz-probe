//! eBPF kernel program: capture security-relevant syscalls.
//!
//! Attaches to `syscalls:sys_enter_*` tracepoints and pushes a tagged event onto
//! a ring buffer for the userspace loader to attribute and emit. Reading syscall
//! arguments (and, for network events, the user-supplied `sockaddr`) avoids
//! kernel-struct CO-RE entirely. The kernel side only captures — scope
//! filtering, call attribution, and policy live in userspace.
//!
//! Probes: execve/execveat, fork/clone, connect, sendto, bind/listen,
//! open/openat/openat2/creat, mkdir, unlink/rmdir, chmod, rename, symlink/link,
//! privilege changes, signals, kernel-tamper syscalls, and ptrace.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_user, bpf_probe_read_user_str_bytes},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use mcpfz_probe_ebpf_common::{
    ExecEvent, ListenEvent, NetEvent, PathEvent, ProcessEvent, PtraceEvent, SyscallEvent,
    KIND_BIND, KIND_CHMOD, KIND_CONNECT, KIND_FILE_OPEN, KIND_KERNEL_TAMPER, KIND_LINK,
    KIND_LISTEN, KIND_MKDIR, KIND_PRIVILEGE_CHANGE, KIND_PROCESS_SPAWN, KIND_PTRACE,
    KIND_RENAME, KIND_RMDIR, KIND_SENDTO, KIND_SIGNAL, KIND_SYMLINK, KIND_UNLINK,
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

// In syscall-enter tracepoints the payload is: 8 bytes of common fields, a
// (padded) __syscall_nr, then each argument in an 8-byte slot from offset 16.
const ARG0: usize = 16;
const ARG1: usize = 24;
const ARG2: usize = 32;
const ARG3: usize = 40;
const ARG4: usize = 48;

#[inline(always)]
fn pid_tid() -> (u32, u32) {
    let v = bpf_get_current_pid_tgid();
    ((v >> 32) as u32, v as u32)
}

#[inline(always)]
fn comm() -> [u8; 16] {
    bpf_get_current_comm().unwrap_or([0u8; 16])
}

// ---- exec ----------------------------------------------------------------

#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    let _ = try_exec(&ctx);
    0
}

#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    // execveat(dfd, filename@ARG1, argv, envp, flags)
    let _ = try_exec_path(&ctx, ARG1);
    0
}

fn try_exec(ctx: &TracePointContext) -> Result<(), i64> {
    try_exec_path(ctx, ARG0)
}

fn try_exec_path(ctx: &TracePointContext, path_off: usize) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<ExecEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = mcpfz_probe_ebpf_common::KIND_EXEC;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).comm = comm();
        (*e).filename[0] = 0;
        if let Ok(p) = ctx.read_at::<*const u8>(path_off) {
            let _ = bpf_probe_read_user_str_bytes(p, &mut (*e).filename);
        }
    }
    entry.submit(0);
    Ok(())
}

// ---- process creation -----------------------------------------------------

#[tracepoint]
pub fn sys_enter_fork(ctx: TracePointContext) -> u32 {
    let _ = try_process(&ctx, 0);
    0
}

#[tracepoint]
pub fn sys_enter_vfork(ctx: TracePointContext) -> u32 {
    let _ = try_process(&ctx, 0);
    0
}

#[tracepoint]
pub fn sys_enter_clone(ctx: TracePointContext) -> u32 {
    let flags = unsafe { ctx.read_at::<u64>(ARG0) }.unwrap_or(0);
    let _ = try_process(&ctx, flags);
    0
}

fn try_process(_ctx: &TracePointContext, flags: u64) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<ProcessEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = KIND_PROCESS_SPAWN;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).flags = flags;
        (*e).comm = comm();
    }
    entry.submit(0);
    Ok(())
}

// ---- network (connect / sendto) ------------------------------------------

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let _ = try_net(&ctx, KIND_CONNECT, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_sendto(ctx: TracePointContext) -> u32 {
    let _ = try_net(&ctx, KIND_SENDTO, ARG4);
    0
}

#[tracepoint]
pub fn sys_enter_bind(ctx: TracePointContext) -> u32 {
    let _ = try_net(&ctx, KIND_BIND, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_listen(ctx: TracePointContext) -> u32 {
    let _ = try_listen(&ctx);
    0
}

fn try_net(ctx: &TracePointContext, kind: u32, addr_off: usize) -> Result<(), i64> {
    let uaddr = unsafe { ctx.read_at::<u64>(addr_off) }.unwrap_or(0) as *const u8;
    if uaddr.is_null() {
        return Ok(());
    }
    let mut entry = EVENTS.reserve::<NetEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = kind;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).comm = comm();
        (*e).addr = [0u8; 16];
        let af = bpf_probe_read_user(uaddr as *const u16).unwrap_or(0);
        (*e).af = af;
        (*e).port_be = bpf_probe_read_user((uaddr as usize + 2) as *const u16).unwrap_or(0);
        if af == AF_INET {
            let a = bpf_probe_read_user((uaddr as usize + 4) as *const [u8; 4]).unwrap_or([0u8; 4]);
            (*e).addr[0] = a[0];
            (*e).addr[1] = a[1];
            (*e).addr[2] = a[2];
            (*e).addr[3] = a[3];
        } else if af == AF_INET6 {
            (*e).addr =
                bpf_probe_read_user((uaddr as usize + 8) as *const [u8; 16]).unwrap_or([0u8; 16]);
        }
    }
    entry.submit(0);
    Ok(())
}

fn try_listen(ctx: &TracePointContext) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<ListenEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = KIND_LISTEN;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).fd = ctx.read_at::<i64>(ARG0).unwrap_or(0);
        (*e).backlog = ctx.read_at::<i64>(ARG1).unwrap_or(0);
        (*e).comm = comm();
    }
    entry.submit(0);
    Ok(())
}

// ---- path syscalls --------------------------------------------------------

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    // openat(dfd, filename@ARG1, flags@ARG2, mode)
    let _ = try_path(&ctx, KIND_FILE_OPEN, ARG1, ARG2);
    0
}

#[tracepoint]
pub fn sys_enter_open(ctx: TracePointContext) -> u32 {
    // open(filename@ARG0, flags@ARG1, mode)
    let _ = try_path(&ctx, KIND_FILE_OPEN, ARG0, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_openat2(ctx: TracePointContext) -> u32 {
    // openat2(dfd, filename@ARG1, how*, size). Path visibility still matters
    // even when we cannot safely parse open_how flags in BPF.
    let _ = try_path(&ctx, KIND_FILE_OPEN, ARG1, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_creat(ctx: TracePointContext) -> u32 {
    // creat(pathname@ARG0, mode@ARG1) is always a write/create path.
    let _ = try_path_with_arg(&ctx, KIND_FILE_OPEN, ARG0, 0o101);
    0
}

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    // unlinkat(dfd, pathname@ARG1, flag)
    let _ = try_path(&ctx, KIND_UNLINK, ARG1, ARG2);
    0
}

#[tracepoint]
pub fn sys_enter_fchmodat(ctx: TracePointContext) -> u32 {
    // fchmodat(dfd, filename@ARG1, mode@ARG2)
    let _ = try_path(&ctx, KIND_CHMOD, ARG1, ARG2);
    0
}

#[tracepoint]
pub fn sys_enter_mkdir(ctx: TracePointContext) -> u32 {
    // mkdir(pathname@ARG0, mode@ARG1)
    let _ = try_path(&ctx, KIND_MKDIR, ARG0, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_mkdirat(ctx: TracePointContext) -> u32 {
    // mkdirat(dfd, pathname@ARG1, mode@ARG2)
    let _ = try_path(&ctx, KIND_MKDIR, ARG1, ARG2);
    0
}

#[tracepoint]
pub fn sys_enter_rmdir(ctx: TracePointContext) -> u32 {
    // rmdir(pathname@ARG0)
    let _ = try_path(&ctx, KIND_RMDIR, ARG0, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_unlink(ctx: TracePointContext) -> u32 {
    // unlink(pathname@ARG0)
    let _ = try_path(&ctx, KIND_UNLINK, ARG0, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_chmod(ctx: TracePointContext) -> u32 {
    // chmod(filename@ARG0, mode@ARG1)
    let _ = try_path(&ctx, KIND_CHMOD, ARG0, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_rename(ctx: TracePointContext) -> u32 {
    // rename(oldpath, newpath@ARG1)
    let _ = try_path(&ctx, KIND_RENAME, ARG1, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_renameat(ctx: TracePointContext) -> u32 {
    // renameat(olddfd, oldpath, newdfd, newpath@ARG3)
    let _ = try_path(&ctx, KIND_RENAME, ARG3, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    // renameat2(olddfd, oldpath, newdfd, newpath@ARG3, flags)
    let _ = try_path(&ctx, KIND_RENAME, ARG3, ARG4);
    0
}

#[tracepoint]
pub fn sys_enter_symlink(ctx: TracePointContext) -> u32 {
    // symlink(target, linkpath@ARG1)
    let _ = try_path(&ctx, KIND_SYMLINK, ARG1, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_symlinkat(ctx: TracePointContext) -> u32 {
    // symlinkat(target, newdirfd, linkpath@ARG2)
    let _ = try_path(&ctx, KIND_SYMLINK, ARG2, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_link(ctx: TracePointContext) -> u32 {
    // link(oldpath, newpath@ARG1)
    let _ = try_path(&ctx, KIND_LINK, ARG1, ARG0);
    0
}

#[tracepoint]
pub fn sys_enter_linkat(ctx: TracePointContext) -> u32 {
    // linkat(olddfd, oldpath, newdfd, newpath@ARG3, flags)
    let _ = try_path(&ctx, KIND_LINK, ARG3, ARG4);
    0
}

fn try_path(ctx: &TracePointContext, kind: u32, path_off: usize, arg_off: usize) -> Result<(), i64> {
    let arg = unsafe { ctx.read_at::<i64>(arg_off) }.unwrap_or(0);
    try_path_with_arg(ctx, kind, path_off, arg)
}

fn try_path_with_arg(
    ctx: &TracePointContext,
    kind: u32,
    path_off: usize,
    arg: i64,
) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<PathEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = kind;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).comm = comm();
        (*e).arg = arg;
        (*e).filename[0] = 0;
        if let Ok(p) = ctx.read_at::<*const u8>(path_off) {
            let _ = bpf_probe_read_user_str_bytes(p, &mut (*e).filename);
        }
    }
    entry.submit(0);
    Ok(())
}

// ---- privilege / signaling / kernel tamper -------------------------------

macro_rules! privilege_probe {
    ($name:ident) => {
        #[tracepoint]
        pub fn $name(ctx: TracePointContext) -> u32 {
            let _ = try_syscall(&ctx, KIND_PRIVILEGE_CHANGE, ARG0, ARG1);
            0
        }
    };
}

privilege_probe!(sys_enter_setuid);
privilege_probe!(sys_enter_setgid);
privilege_probe!(sys_enter_setreuid);
privilege_probe!(sys_enter_setregid);
privilege_probe!(sys_enter_setresuid);
privilege_probe!(sys_enter_setresgid);
privilege_probe!(sys_enter_capset);

#[tracepoint]
pub fn sys_enter_kill(ctx: TracePointContext) -> u32 {
    let _ = try_syscall(&ctx, KIND_SIGNAL, ARG0, ARG1);
    0
}

#[tracepoint]
pub fn sys_enter_tgkill(ctx: TracePointContext) -> u32 {
    let _ = try_syscall(&ctx, KIND_SIGNAL, ARG1, ARG2);
    0
}

macro_rules! kernel_tamper_probe {
    ($name:ident) => {
        #[tracepoint]
        pub fn $name(ctx: TracePointContext) -> u32 {
            let _ = try_syscall(&ctx, KIND_KERNEL_TAMPER, ARG0, ARG1);
            0
        }
    };
}

kernel_tamper_probe!(sys_enter_bpf);
kernel_tamper_probe!(sys_enter_mount);
kernel_tamper_probe!(sys_enter_umount2);
kernel_tamper_probe!(sys_enter_init_module);
kernel_tamper_probe!(sys_enter_finit_module);

fn try_syscall(
    ctx: &TracePointContext,
    kind: u32,
    arg0_off: usize,
    arg1_off: usize,
) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<SyscallEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = kind;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).arg0 = ctx.read_at::<i64>(arg0_off).unwrap_or(0);
        (*e).arg1 = ctx.read_at::<i64>(arg1_off).unwrap_or(0);
        (*e).comm = comm();
    }
    entry.submit(0);
    Ok(())
}

// ---- ptrace --------------------------------------------------------------

#[tracepoint]
pub fn sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let _ = try_ptrace(&ctx);
    0
}

fn try_ptrace(ctx: &TracePointContext) -> Result<(), i64> {
    let mut entry = EVENTS.reserve::<PtraceEvent>(0).ok_or(0i64)?;
    let e = entry.as_mut_ptr();
    unsafe {
        let (pid, tid) = pid_tid();
        (*e).kind = KIND_PTRACE;
        (*e).pid = pid;
        (*e).tid = tid;
        (*e).comm = comm();
        (*e).request = ctx.read_at::<i64>(ARG0).unwrap_or(0);
        (*e).target_pid = ctx.read_at::<i64>(ARG1).unwrap_or(0);
    }
    entry.submit(0);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
