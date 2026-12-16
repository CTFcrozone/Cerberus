use lib_common::event::{InetSockEvent, SocketEvent};

use crate::log_line::utils::{family_to_string, ip_to_string, socket_op_to_string};

pub fn render_socket(s: &SocketEvent) -> String {
	format!(
		"[SOCKET_{}] {} | FAMILY:{}",
		socket_op_to_string(s.op),
		socket_addr_to_string(s),
		family_to_string(s.family)
	)
}

pub fn render_inet_sock(n: &InetSockEvent) -> String {
	format!(
		"[INET_SOCK] {}:{} -> {}:{} | PROTO:{} | {} -> {}",
		ip_to_string(n.saddr),
		n.sport,
		ip_to_string(n.daddr),
		n.dport,
		n.protocol,
		n.old_state,
		n.new_state
	)
}

// region:    --- Support

/// `a.b.c.d:port` for IPv4 and v4-mapped sockets, `[v6]:port` for real IPv6.
fn socket_addr_to_string(s: &SocketEvent) -> String {
	match s.addr6 {
		Some(addr6) if addr6.to_ipv4_mapped().is_none() => format!("[{addr6}]:{}", s.port),
		_ => format!("{}:{}", ip_to_string(s.addr), s.port),
	}
}

// endregion: --- Support
