use core::mem;

use aya_ebpf::{
	bindings::path,
	cty::c_char,
	helpers::{
		bpf_probe_read_kernel_str_bytes,
		generated::{bpf_d_path, bpf_get_current_task},
	},
	programs::XdpContext,
};
use lib_ebpf_common::{FILE_NAME_LEN, FILE_PATH_LEN};

use crate::kernel::{self, field_ptr};

/// The current task's parent, or null.
#[inline(always)]
fn current_parent() -> *const u8 {
	let task = unsafe { bpf_get_current_task() } as *const u8;
	kernel::read_or(task, &kernel::OFF_TASK_REAL_PARENT, core::ptr::null())
}

pub unsafe fn get_ppid() -> i32 {
	kernel::read_or(current_parent(), &kernel::OFF_TASK_PID, -1i32)
}

macro_rules! tp_try_read {
	($ctx:expr, $offset:expr) => {
		match $ctx.read_at($offset) {
			Ok(val) => val,
			Err(_) => return Err(1),
		}
	};
}

pub unsafe fn get_parent_comm() -> [u8; 16] {
	kernel::read_or(current_parent(), &kernel::OFF_TASK_COMM, [0u8; 16])
}

#[inline(always)]
pub unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
	let start = ctx.data();
	let end = ctx.data_end();
	let len = mem::size_of::<T>();

	if start + offset + len > end {
		return Err(());
	}

	let ptr = (start + offset) as *const T;
	Ok(unsafe { &*ptr })
}

pub unsafe fn get_mnt_ns() -> u32 {
	let task = unsafe { bpf_get_current_task() } as *const u8;
	let nsproxy: *const u8 = kernel::read_or(task, &kernel::OFF_TASK_NSPROXY, core::ptr::null());
	let mnt_ns: *const u8 = kernel::read_or(nsproxy, &kernel::OFF_NSPROXY_MNT_NS, core::ptr::null());
	kernel::read_or(mnt_ns, &kernel::OFF_MNT_NS_INUM, 0u32)
}

/// A dentry's name, read straight into `buf` (up to the NUL); its length.
/// No copy on the stack: the link and rename hooks hold two names and an
/// event, close to the 512-byte BPF stack limit.
pub fn read_dentry_name(dentry: *const u8, buf: &mut [u8; FILE_NAME_LEN]) -> Option<u32> {
	let name_ptr: *const u8 = kernel::read_or(dentry, &kernel::OFF_DENTRY_NAME_PTR, core::ptr::null());
	if name_ptr.is_null() {
		return None;
	}
	match unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, buf) } {
		Ok(name) => Some(name.len() as u32),
		Err(_) => None,
	}
}

/// The path of `file` (a kernel `struct file *` the verifier knows as one),
/// written into `buf`; its length, or 0.
#[inline(always)]
pub unsafe fn resolve_file_path(file: *const u8, buf: *mut [u8; FILE_PATH_LEN]) -> u32 {
	if buf.is_null() {
		return 0;
	}
	let Some(f_path) = field_ptr(file, &kernel::OFF_FILE_F_PATH) else {
		return 0;
	};

	let ret = unsafe {
		bpf_d_path(
			f_path as *mut path,
			(*buf).as_mut_ptr() as *mut c_char,
			FILE_PATH_LEN as u32,
		)
	};
	let ret_usize = ret as usize;

	if ret <= 0 || ret_usize as usize > FILE_PATH_LEN {
		return 0;
	}

	for i in ret_usize..FILE_PATH_LEN {
		if i >= ret_usize {
			unsafe { (*buf)[i] = 0 };
		}
	}

	ret as u32
}
