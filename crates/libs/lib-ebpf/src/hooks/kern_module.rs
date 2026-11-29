use aya_ebpf::{
	helpers::{
		bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
		generated::{bpf_get_current_cgroup_id, bpf_ktime_get_ns},
	},
	macros::map,
	maps::PerCpuArray,
	programs::{LsmContext, ProbeContext},
};
use lib_ebpf_common::{EventHeader, ModuleEvent, EVT_MODULE, FILE_PATH_LEN, MODULE_OP_INIT};

use crate::{
	kernel,
	utils::{get_mnt_ns, get_parent_comm, get_ppid, resolve_file_path},
	EVT_MAP,
};

/// The event is built here, not on the stack: with the file path it is
/// over half of the 512-byte BPF stack.
#[map(name = "MOD_EVT")]
static MOD_EVT: PerCpuArray<ModuleEvent> = PerCpuArray::with_max_entries(1, 0);

// kprobe do_init_module(struct module *mod): the module is about to run its
// init; its name is known, its file is not.
pub fn try_do_init_module(ctx: ProbeContext) -> Result<u32, i64> {
	let module: *const u8 = ctx.arg(0).ok_or(1)?;

	if module.is_null() {
		return Err(1);
	}

	let evt = new_event(MODULE_OP_INIT).ok_or(1)?;
	if !kernel::read_into(module, &kernel::OFF_MODULE_NAME, &mut evt.module_name) {
		return Err(1);
	}

	EVT_MAP.output::<ModuleEvent>(evt, 0)?;

	Ok(0)
}

// region:    --- Support

/// This CPU's event slot, header filled and every other field cleared.
#[inline(always)]
fn new_event(op: u8) -> Option<&'static mut ModuleEvent> {
	let evt = unsafe { &mut *MOD_EVT.get_ptr_mut(0)? };

	evt.header = EventHeader {
		ts: unsafe { bpf_ktime_get_ns() },
		event_type: EVT_MODULE,
		cgroup_id: unsafe { bpf_get_current_cgroup_id() },
		mnt_ns: unsafe { get_mnt_ns() },
		pid: bpf_get_current_pid_tgid() as u32,
		ppid: unsafe { get_ppid() } as u32,
		uid: bpf_get_current_uid_gid() as u32,
		tgid: (bpf_get_current_pid_tgid() >> 32) as u32,
		comm: bpf_get_current_comm().unwrap_or([0u8; 16]),
		parent_comm: unsafe { get_parent_comm() },
		_pad0: [0u8; 3],
	};
	evt.module_name = [0u8; 56];
	evt.op = op;
	evt._pad0 = [0u8; 7];
	evt.module_path = [0u8; FILE_PATH_LEN];

	Some(evt)
}

// endregion: --- Support
