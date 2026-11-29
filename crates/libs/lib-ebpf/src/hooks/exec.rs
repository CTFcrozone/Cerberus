use aya_ebpf::{
	helpers::{
		bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
		generated::{bpf_get_current_cgroup_id, bpf_ktime_get_ns},
	},
	macros::map,
	maps::PerCpuArray,
	programs::LsmContext,
};
// use aya_log_ebpf::error;
use lib_ebpf_common::{BprmSecurityCheckEvent, EventHeader, EVT_BPRM_CHECK_SEC, FILE_PATH_LEN};

use crate::{
	kernel::{self, field_ptr},
	utils::{get_mnt_ns, get_parent_comm, get_ppid, resolve_file_path},
	EVT_MAP,
};

#[map(name = "FPATH")]
static FPATH: PerCpuArray<[u8; FILE_PATH_LEN]> = PerCpuArray::with_max_entries(1, 0);

pub fn try_bprm_check_security(ctx: LsmContext) -> Result<i32, i32> {
	let uid = bpf_get_current_uid_gid() as u32;
	let pid = bpf_get_current_pid_tgid() as u32;
	let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
	let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
	let parent_comm = unsafe { get_parent_comm() };

	let ts = unsafe { bpf_ktime_get_ns() };
	let ppid = unsafe { get_ppid() };
	let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
	let mnt_ns = unsafe { get_mnt_ns() };
	let bprm: *const u8 = ctx.arg(0);

	// A plain load, not bpf_probe_read: the verifier must see bprm->file as
	// a struct file pointer for bpf_d_path to accept its f_path.
	let Some(file_field) = field_ptr(bprm, &kernel::OFF_BINPRM_FILE) else {
		return Ok(0);
	};
	let file: *const u8 = unsafe { *(file_field as *const *const u8) };
	if file.is_null() {
		return Ok(0);
	}

	let buf = FPATH.get_ptr_mut(0).ok_or(0)?;
	let ret = unsafe { resolve_file_path(file, buf) };
	if ret == 0 {
		return Ok(0);
	}

	let event = BprmSecurityCheckEvent {
		header: EventHeader {
			ts,
			event_type: EVT_BPRM_CHECK_SEC,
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
		filepath: unsafe { *buf },
		path_len: ret,
		_pad0: [0u8; 4],
	};

	// if let Err(e) = EVT_MAP.output::<BprmSecurityCheckEvent>(&event, 0) {
	// 	error!(&ctx, "ringbuf write failed: {}", e);
	// }
	let _ = EVT_MAP.output::<BprmSecurityCheckEvent>(&event, 0);

	Ok(0)
}
