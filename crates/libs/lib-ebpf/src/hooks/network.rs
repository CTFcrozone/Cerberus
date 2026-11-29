use core::ffi::c_void;

use aya_ebpf::{
	bindings::xdp_action,
	helpers::{
		bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
		generated::{bpf_get_current_cgroup_id, bpf_ktime_get_ns, bpf_probe_read_kernel},
	},
	programs::{LsmContext, TracePointContext, XdpContext},
};
use lib_ebpf_common::{
	EventHeader, InetSockSetStateEvent, SocketEvent, AF_INET, AF_INET6, EVT_INET_SOCK_SET_STATE, EVT_SOCKET,
	SOCKET_OP_BIND, SOCKET_OP_CONNECT,
};
use network_types::{
	eth::{EthHdr, EtherType},
	ip::Ipv4Hdr,
};

use crate::{
	utils::{get_mnt_ns, get_parent_comm, get_ppid, ptr_at},
	vmlinux::{sockaddr, sockaddr_in},
	BLOCKLIST, EVT_MAP,
};
const SOCKADDR_IN_LEN: i32 = 16;
/// SIN6_LEN_RFC2133: the shortest sockaddr_in6 the kernel takes (no scope id).
const SOCKADDR_IN6_MIN_LEN: i32 = 24;

fn block_ip(addr: u32) -> bool {
	unsafe { BLOCKLIST.get(&addr).is_some() }
}

#[inline(always)]
fn report_socket(ctx: &LsmContext, op: u8) {
	let addr: *const u8 = ctx.arg(1);
	let addrlen: i32 = ctx.arg(2);
	if addr.is_null() || addrlen < SOCKADDR_IN_LEN {
		return;
	}

	// sockaddr_in and sockaddr_in6 share family (0..2) and port (2..4);
	// then the IPv4 address (4..8), or flowinfo (4..8) and the IPv6 address
	// (8..24). Read into initialized storage (see kernel::read_into).
	let mut raw = [0u8; 24];
	let ret = unsafe { bpf_probe_read_kernel(raw.as_mut_ptr() as *mut c_void, 24, addr as *const c_void) };
	if ret != 0 {
		return;
	}
	let family = u16::from_ne_bytes([raw[0], raw[1]]);
	let mut addr4 = 0u32;
	let mut addr6 = [0u8; 16];
	if family == AF_INET {
		addr4 = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
	} else if family == AF_INET6 && addrlen >= SOCKADDR_IN6_MIN_LEN {
		addr6.copy_from_slice(&raw[8..24]);
	} else {
		return;
	}

	let event = SocketEvent {
		header: EventHeader {
			ts: unsafe { bpf_ktime_get_ns() },
			event_type: EVT_SOCKET,
			cgroup_id: unsafe { bpf_get_current_cgroup_id() },
			mnt_ns: unsafe { get_mnt_ns() },
			pid: bpf_get_current_pid_tgid() as u32,
			ppid: unsafe { get_ppid() } as u32,
			uid: bpf_get_current_uid_gid() as u32,
			tgid: (bpf_get_current_pid_tgid() >> 32) as u32,
			comm: bpf_get_current_comm().unwrap_or([0u8; 16]),
			parent_comm: unsafe { get_parent_comm() },
			_pad0: [0u8; 3],
		},
		addr: addr4,
		port: u16::from_ne_bytes([raw[2], raw[3]]),
		family,
		addr6,
		op,
		_pad0: [0u8; 7],
	};

	let _ = EVT_MAP.output::<SocketEvent>(&event, 0);
}

pub fn try_socket_connect(ctx: LsmContext) -> Result<i32, i32> {
	report_socket(&ctx, SOCKET_OP_CONNECT);
	Ok(0)
}

// LSM_HOOK(int, 0, socket_bind, struct socket *sock, struct sockaddr *address, int addrlen)
pub fn try_socket_bind(ctx: LsmContext) -> Result<i32, i32> {
	report_socket(&ctx, SOCKET_OP_BIND);
	Ok(0)
}

pub fn try_inet_sock_set_state(ctx: TracePointContext) -> Result<u32, u32> {
	let oldstate: i32 = unsafe { tp_try_read!(ctx, 16) };
	let newstate: i32 = unsafe { tp_try_read!(ctx, 20) };
	let sport: u16 = unsafe { tp_try_read!(ctx, 24) };
	let dport: u16 = unsafe { tp_try_read!(ctx, 26) };
	let protocol: u16 = unsafe { tp_try_read!(ctx, 30) };
	let saddr: u32 = unsafe { tp_try_read!(ctx, 32) };
	let daddr: u32 = unsafe { tp_try_read!(ctx, 36) };
	let ts = unsafe { bpf_ktime_get_ns() };
	let uid = bpf_get_current_uid_gid() as u32;
	let pid = bpf_get_current_pid_tgid() as u32;
	let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
	let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
	let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
	let mnt_ns = unsafe { get_mnt_ns() };
	let ppid = unsafe { get_ppid() };
	let parent_comm = unsafe { get_parent_comm() };

	if protocol != 6 {
		return Ok(0);
	}

	let event = InetSockSetStateEvent {
		header: EventHeader {
			ts,
			event_type: EVT_INET_SOCK_SET_STATE,
			cgroup_id,
			mnt_ns,
			pid,
			ppid: ppid as u32,
			uid,
			tgid,
			comm,
			parent_comm,
			_pad0: [0u8; 3],
		},
		oldstate,
		newstate,
		sport,
		dport,
		protocol,
		_pad0: [0u8; 2],
		saddr,
		daddr,
	};

	let _ = EVT_MAP.output::<InetSockSetStateEvent>(&event, 0);

	Ok(0)
}

pub fn try_xdp(ctx: XdpContext) -> Result<u32, ()> {
	let ethhdr: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };
	match unsafe { (*ethhdr).ether_type() } {
		Ok(EtherType::Ipv4) => {}
		_ => return Ok(xdp_action::XDP_PASS),
	}
	let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(&ctx, EthHdr::LEN)? };
	let src = u32::from_be_bytes(unsafe { (*ipv4hdr).src_addr });
	let action = if block_ip(src) {
		xdp_action::XDP_DROP
	} else {
		xdp_action::XDP_PASS
	};
	Ok(action)
}
