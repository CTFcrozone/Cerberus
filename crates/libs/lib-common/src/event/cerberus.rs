use lib_container::container::ContainerInfo;
use lib_event_schema::{Field, FieldValue};
use std::sync::Arc;
use strum::EnumCount;

use derive_more::From;

#[derive(From, Clone, Debug)]
pub enum CerberusEvent {
	#[from]
	Generic(RingBufEvent),
	#[from]
	InetSock(InetSockEvent),
	#[from]
	Inode(InodeEvent),
	#[from]
	Socket(SocketEvent),
	#[from]
	Module(ModuleEvent),
	#[from]
	Bprm(BprmSecurityEvent),
	#[from]
	BpfProgLoad(BpfProgLoadEvent),
	#[from]
	BpfMap(BpfMapEvent),
	#[from]
	InodeMutation(InodeMutationEvent),
	#[from]
	PtraceAccessCheck(PtraceAccessCheckEvent),
	#[from]
	Tamper(TamperEvent),
}

pub trait Event {
	fn header(&self) -> &EventHeader;
	fn header_mut(&mut self) -> &mut EventHeader;
	fn to_fields(&self) -> [Option<FieldValue>; Field::COUNT];
}

#[derive(Debug, Clone)]
pub struct EventHeader {
	pub container: Option<ContainerInfo>,
	pub comm: Arc<str>,
	pub parent_comm: Arc<str>,
	pub ts: u64,
	pub cgroup_id: u64,
	pub mnt_ns: u32,
	pub pid: u32,
	pub ppid: u32,
	pub uid: u32,
	pub tgid: u32,
}

#[derive(Debug, Clone)]
pub struct TamperEvent {
	pub header: EventHeader,
	pub severity: u8,
	pub kind: u8,
	pub reason: Arc<str>,
	pub age_ms: u64,
	pub source: &'static str,
}

#[derive(Debug, Clone)]
pub struct PtraceAccessCheckEvent {
	pub header: EventHeader,
	pub target_pid: u32,
	pub target_tgid: u32,
	pub target_uid: u32,
	pub mode: u32,
	pub stage: u8,
	pub target_comm: Arc<str>,
}

#[derive(Debug, Clone)]
pub struct InodeMutationEvent {
	pub header: EventHeader,
	pub new_filename: Arc<str>,
	pub old_filename: Arc<str>,
	pub new_filename_len: u32,
	pub old_filename_len: u32,
	pub mutation: u8,
}

#[derive(Debug, Clone)]
pub struct InetSockEvent {
	pub header: EventHeader,
	pub old_state: Arc<str>,
	pub new_state: Arc<str>,
	pub protocol: Arc<str>,
	pub saddr: u32,
	pub daddr: u32,
	pub sport: u16,
	pub dport: u16,
}

#[derive(Debug, Clone)]
pub struct SocketEvent {
	pub header: EventHeader,
	/// IPv4 address: an IPv4 socket's, or the IPv4 host an IPv6 socket
	/// reaches through a v4-mapped address (`::ffff:a.b.c.d`). 0 otherwise.
	pub addr: u32,
	pub port: u16,
	/// 2 (IPv4) or 10 (IPv6).
	pub family: u16,
	/// An IPv6 socket's address; `None` for IPv4.
	pub addr6: Option<std::net::Ipv6Addr>,
	pub op: u8,
}

impl SocketEvent {
	/// The IPv4 address rules see (`socket.addr`): an IPv4 socket's, or a
	/// v4-mapped one. `None` for a plain IPv6 address.
	pub fn ipv4(&self) -> Option<u32> {
		match self.addr6 {
			None => Some(self.addr),
			Some(a) => a.to_ipv4_mapped().map(u32::from),
		}
	}
}

#[derive(Debug, Clone)]
pub struct BpfMapEvent {
	pub header: EventHeader,
	pub map_name: Arc<str>,
	pub map_type: Arc<str>,
	pub map_id: u32,
}

#[derive(Debug, Clone)]
pub struct BpfProgLoadEvent {
	pub header: EventHeader,
	pub tag: Arc<str>,
	pub prog_type: u32,
	pub attach_type: u32,
	pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct ModuleEvent {
	pub header: EventHeader,
	pub module_name: Arc<str>,
	pub op: u8,
	/// The module file being loaded (op 3); empty when not known.
	pub module_path: Arc<str>,
}

#[derive(Debug, Clone)]
pub struct BprmSecurityEvent {
	pub header: EventHeader,
	pub filepath: Arc<str>,
	pub path_len: u32,
}

#[derive(Debug, Clone)]
pub struct InodeEvent {
	pub header: EventHeader,
	pub filename: Arc<str>,
	pub filename_len: u32,
	pub op: u8,
}

#[derive(Debug, Clone)]
pub struct RingBufEvent {
	pub header: EventHeader,
	pub name: &'static str,
	pub meta: u32,
	pub meta_type: u16,
}
