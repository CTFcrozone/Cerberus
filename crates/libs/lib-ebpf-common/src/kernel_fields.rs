//! Kernel struct fields the BPF programs read, and where each offset goes.
//!
//! Kernel structs change layout between versions and builds, so the programs
//! carry no compiled-in offsets: the collector reads them from the running
//! kernel's BTF (`/sys/kernel/btf/vmlinux`) and sets one read-only global per
//! field before loading. The verifier sees each one as a constant.

/// Offset of a field this kernel doesn't have (optional fields only): the
/// program skips the read.
pub const OFFSET_MISSING: u32 = u32::MAX;

/// One field: `global` in the BPF object receives the offset of `path` in
/// `strukt`.
pub struct KernelField {
	/// The global in the BPF object (a `Global<u32>`).
	pub global: &'static str,
	/// The struct, as BTF names it.
	pub strukt: &'static str,
	/// Member path, dot-separated. Anonymous structs and unions on the way
	/// are searched, so `d_name.len` finds `len` inside qstr's union.
	pub path: &'static str,
	/// Bytes the program reads there; the member must be at least this big.
	/// 0 for bitfields.
	pub size: u32,
	/// A 1-bit bitfield: the global gets its offset in bits, not bytes.
	pub bit: bool,
	/// Absent on some kernels: [`OFFSET_MISSING`] instead of refusing to load.
	pub optional: bool,
}

const fn field(global: &'static str, strukt: &'static str, path: &'static str, size: u32) -> KernelField {
	KernelField {
		global,
		strukt,
		path,
		size,
		bit: false,
		optional: false,
	}
}

const fn flag(global: &'static str, strukt: &'static str, path: &'static str) -> KernelField {
	KernelField {
		global,
		strukt,
		path,
		size: 0,
		bit: true,
		optional: true,
	}
}

/// Every field the programs read, by the global that carries its offset.
pub const KERNEL_FIELDS: &[KernelField] = &[
	// -- task_struct and what hangs off it (parent, credentials, mount ns)
	field("OFF_TASK_REAL_PARENT", "task_struct", "real_parent", 8),
	field("OFF_TASK_PID", "task_struct", "pid", 4),
	field("OFF_TASK_TGID", "task_struct", "tgid", 4),
	field("OFF_TASK_COMM", "task_struct", "comm", 16),
	field("OFF_TASK_CRED", "task_struct", "cred", 8),
	field("OFF_TASK_NSPROXY", "task_struct", "nsproxy", 8),
	field("OFF_CRED_UID", "cred", "uid", 4),
	field("OFF_NSPROXY_MNT_NS", "nsproxy", "mnt_ns", 8),
	field("OFF_MNT_NS_INUM", "mnt_namespace", "ns.inum", 4),
	// -- exec: the file being executed, and its path
	field("OFF_BINPRM_FILE", "linux_binprm", "file", 8),
	field("OFF_FILE_F_PATH", "file", "f_path", 16),
	// -- file events: a dentry's name
	field("OFF_DENTRY_NAME_PTR", "dentry", "d_name.name", 8),
	// -- eBPF program and map events
	field("OFF_BPF_PROG_TYPE", "bpf_prog", "type", 4),
	field("OFF_BPF_PROG_ATTACH_TYPE", "bpf_prog", "expected_attach_type", 4),
	field("OFF_BPF_PROG_TAG", "bpf_prog", "tag", 8),
	flag("BIT_BPF_PROG_JITED", "bpf_prog", "jited"),
	flag("BIT_BPF_PROG_GPL", "bpf_prog", "gpl_compatible"),
	flag("BIT_BPF_PROG_KPROBE_OVR", "bpf_prog", "kprobe_override"),
	// In bpf_prog since 6.10, in bpf_prog_aux before.
	flag("BIT_BPF_PROG_SLEEPABLE", "bpf_prog", "sleepable"),
	field("OFF_BPF_MAP_ID", "bpf_map", "id", 4),
	field("OFF_BPF_MAP_TYPE", "bpf_map", "map_type", 4),
	field("OFF_BPF_MAP_NAME", "bpf_map", "name", 16),
	// -- kernel modules
	field("OFF_MODULE_NAME", "module", "name", 56),
];

/// One kernel enum value the programs compare against, by name: `global`
/// gets the value `name` has in `enum_name` on the running kernel.
/// Kernels renumber some (7.x put READING_MODULE_COMPRESSED where
/// READING_MAX_ID was), so none are compiled in.
pub struct KernelEnumValue {
	/// The global in the BPF object (a `Global<u32>`).
	pub global: &'static str,
	/// The enum, as BTF names it.
	pub enum_name: &'static str,
	/// The value's name.
	pub name: &'static str,
	/// Absent on some kernels: [`OFFSET_MISSING`], which no value equals.
	pub optional: bool,
}

/// Every enum value the programs compare against.
pub const KERNEL_ENUM_VALUES: &[KernelEnumValue] = &[
	// kernel_read_file: a module file read for finit_module.
	KernelEnumValue {
		global: "ENUM_READING_MODULE",
		enum_name: "kernel_read_file_id",
		name: "READING_MODULE",
		optional: false,
	},
	// The same for a compressed module (MODULE_INIT_COMPRESSED_FILE); 7.x on.
	KernelEnumValue {
		global: "ENUM_READING_MODULE_COMPRESSED",
		enum_name: "kernel_read_file_id",
		name: "READING_MODULE_COMPRESSED",
		optional: true,
	},
	// kernel_load_data: a module image from memory (init_module).
	KernelEnumValue {
		global: "ENUM_LOADING_MODULE",
		enum_name: "kernel_load_data_id",
		name: "LOADING_MODULE",
		optional: false,
	},
];
