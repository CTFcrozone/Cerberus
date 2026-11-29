//! Kernel struct offsets, set by the collector from the running kernel's BTF
//! before the programs load (lib-ebpf-common `KERNEL_FIELDS` lists them).
//!
//! Each is a read-only global: the verifier reads it as a constant, so
//! `base + offset` on a kernel pointer is checked against the kernel's own
//! layout. Nothing here depends on how vmlinux.rs was generated.

use core::{ffi::c_void, mem::size_of};

use aya_ebpf::{helpers::generated::bpf_probe_read_kernel as probe_read, Global};
use lib_ebpf_common::OFFSET_MISSING;

// region:    --- Offsets

#[no_mangle]
pub static OFF_TASK_REAL_PARENT: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_TASK_PID: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_TASK_TGID: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_TASK_COMM: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_TASK_CRED: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_TASK_NSPROXY: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_CRED_UID: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_NSPROXY_MNT_NS: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_MNT_NS_INUM: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BINPRM_FILE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_FILE_F_PATH: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_DENTRY_NAME_PTR: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_PROG_TYPE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_PROG_ATTACH_TYPE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_PROG_TAG: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static BIT_BPF_PROG_JITED: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static BIT_BPF_PROG_GPL: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static BIT_BPF_PROG_KPROBE_OVR: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static BIT_BPF_PROG_SLEEPABLE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_MAP_ID: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_MAP_TYPE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_BPF_MAP_NAME: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static OFF_MODULE_NAME: Global<u32> = Global::new(OFFSET_MISSING);

// Enum values (lib-ebpf-common KERNEL_ENUM_VALUES).
#[no_mangle]
pub static ENUM_READING_MODULE: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static ENUM_READING_MODULE_COMPRESSED: Global<u32> = Global::new(OFFSET_MISSING);
#[no_mangle]
pub static ENUM_LOADING_MODULE: Global<u32> = Global::new(OFFSET_MISSING);

// endregion: --- Offsets

// region:    --- Reads

/// `base + offset` of a kernel pointer, or `None` for a field this kernel
/// doesn't have. The pointer keeps its kernel type for the verifier, so it
/// can go to helpers that need one (`bpf_d_path`).
#[inline(always)]
pub fn field_ptr(base: *const u8, offset: &Global<u32>) -> Option<*const u8> {
	let off = offset.load();
	if base.is_null() || off == OFFSET_MISSING {
		return None;
	}
	Some(base.wrapping_add(off as usize))
}

/// Reads a `T` at `base + offset` into `dst`; `false` when the kernel lacks
/// the field or the read fails.
///
/// The value goes into storage the caller already initialized, never into
/// an `Option` or `Result`: their unset payload lets LLVM store undefined
/// bytes from any register, and the verifier rejects reading a register
/// that was never written (`R1 !read_ok`).
#[inline(always)]
pub fn read_into<T>(base: *const u8, offset: &Global<u32>, dst: &mut T) -> bool {
	let Some(src) = field_ptr(base, offset) else {
		return false;
	};
	let ret = unsafe {
		probe_read(
			dst as *mut T as *mut c_void,
			size_of::<T>() as u32,
			src as *const c_void,
		)
	};
	ret == 0
}

/// `T` at `base + offset`, or `fallback`.
#[inline(always)]
pub fn read_or<T: Copy>(base: *const u8, offset: &Global<u32>, fallback: T) -> T {
	let mut value = fallback;
	if read_into(base, offset, &mut value) {
		value
	} else {
		fallback
	}
}

/// A 1-bit bitfield at bit `offset` of `base` (little-endian layout: bit
/// `n` is bit `n % 8` of byte `n / 8`). `false` when the kernel lacks it.
#[inline(always)]
pub fn read_flag(base: *const u8, offset: &Global<u32>) -> bool {
	let bit = offset.load();
	if base.is_null() || bit == OFFSET_MISSING {
		return false;
	}
	let mut byte = 0u8;
	let src = base.wrapping_add((bit / 8) as usize);
	let ret = unsafe { probe_read(&mut byte as *mut u8 as *mut c_void, 1, src as *const c_void) };
	ret == 0 && byte & (1 << (bit % 8)) != 0
}

// endregion: --- Reads
