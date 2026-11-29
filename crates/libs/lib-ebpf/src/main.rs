#![no_std]
#![no_main]

use aya_ebpf::{
	bindings::xdp_action,
	macros::{kprobe, lsm, map, tracepoint, xdp},
	maps::{HashMap, RingBuf},
	programs::{LsmContext, ProbeContext, TracePointContext, XdpContext},
};
use lib_ebpf_common::FILE_PATH_LEN;

#[macro_use]
mod utils;

mod hooks;
mod kernel;
mod vmlinux;

#[map]
static EVT_MAP: RingBuf = RingBuf::with_byte_size(32 * 1024, 0);

#[map]
static LSM_EXEC_DENY: HashMap<[u8; FILE_PATH_LEN], u8> = HashMap::with_max_entries(1024, 0);
#[map]
static BLOCKLIST: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

macro_rules! sensor_lsm {
	($name:ident, $hook:literal, $try:ident) => {
		#[lsm(hook = $hook)]
		pub fn $name(ctx: LsmContext) -> i32 {
			let _ = hooks::$try(ctx);
			0
		}
	};
}

macro_rules! sensor_tracepoint {
	($name:ident, $try:ident) => {
		#[tracepoint]
		pub fn $name(ctx: TracePointContext) -> u32 {
			let _ = hooks::$try(ctx);
			0
		}
	};
}

#[xdp]
pub fn xdp_hook(ctx: XdpContext) -> u32 {
	match hooks::try_xdp(ctx) {
		Ok(ret) => ret,
		Err(_) => xdp_action::XDP_ABORTED,
	}
}

sensor_lsm!(bpf_prog_load, "bpf_prog_load", try_bpf_prog_load);
sensor_lsm!(bpf_map, "bpf_map", try_bpf_map);
sensor_lsm!(socket_connect, "socket_connect", try_socket_connect);
sensor_lsm!(inode_rmdir, "inode_rmdir", try_inode_rmdir);
sensor_lsm!(inode_symlink, "inode_symlink", try_inode_symlink);
sensor_lsm!(inode_link, "inode_link", try_inode_link);
sensor_lsm!(inode_rename, "inode_rename", try_inode_rename);
sensor_lsm!(inode_mkdir, "inode_mkdir", try_inode_mkdir);
sensor_lsm!(inode_unlink, "inode_unlink", try_inode_unlink);
sensor_lsm!(socket_bind, "socket_bind", try_socket_bind);
sensor_lsm!(sys_enter_kill, "task_kill", try_sys_enter_kill);
sensor_lsm!(bprm_check_security, "bprm_check_security", try_bprm_check_security);
sensor_lsm!(ptrace_access_check, "ptrace_access_check", try_ptrace_access_check);
sensor_tracepoint!(inet_sock_set_state, try_inet_sock_set_state);
sensor_tracepoint!(sys_enter_ptrace, try_sys_enter_ptrace);

#[kprobe]
pub fn do_init_module(ctx: ProbeContext) -> u32 {
	let _ = hooks::try_do_init_module(ctx);
	0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
	loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
