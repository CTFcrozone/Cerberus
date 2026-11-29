//! Offsets of the kernel struct fields the BPF programs read, taken from the
//! running kernel's BTF so one collector binary works on any kernel.
//!
//! The programs used to carry offsets compiled in from vmlinux.rs. On a
//! kernel with another layout they read the wrong fields: exec events
//! vanished without an error. Now the collector resolves every field in
//! `KERNEL_FIELDS` here and hands each offset to the programs as a
//! read-only global before they load.
//!
//! BTF layout: <https://docs.kernel.org/bpf/btf.html>.

use std::collections::HashMap;

use lib_ebpf_common::{KernelEnumValue, KernelField, OFFSET_MISSING};

use crate::{Error, Result};

/// The running kernel's BTF.
pub const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

const BTF_MAGIC: u16 = 0xEB9F;

// BTF type kinds.
const KIND_INT: u8 = 1;
const KIND_PTR: u8 = 2;
const KIND_ARRAY: u8 = 3;
const KIND_STRUCT: u8 = 4;
const KIND_UNION: u8 = 5;
const KIND_ENUM: u8 = 6;
const KIND_FWD: u8 = 7;
const KIND_TYPEDEF: u8 = 8;
const KIND_VOLATILE: u8 = 9;
const KIND_CONST: u8 = 10;
const KIND_RESTRICT: u8 = 11;
const KIND_FUNC: u8 = 12;
const KIND_FUNC_PROTO: u8 = 13;
const KIND_VAR: u8 = 14;
const KIND_DATASEC: u8 = 15;
const KIND_FLOAT: u8 = 16;
const KIND_DECL_TAG: u8 = 17;
const KIND_TYPE_TAG: u8 = 18;
const KIND_ENUM64: u8 = 19;

/// Resolves every field and enum value on the running kernel: `(global,
/// value)` pairs for the loader.
pub fn resolve_running_kernel(fields: &[KernelField], enums: &[KernelEnumValue]) -> Result<Vec<(&'static str, u32)>> {
	let raw = std::fs::read(VMLINUX_BTF).map_err(|e| Error::KernelBtf(format!("can't read {VMLINUX_BTF}: {e}")))?;
	let btf = Btf::parse(&raw)?;
	let mut out = resolve(&btf, fields)?;
	out.extend(resolve_enums(&btf, enums)?);
	Ok(out)
}

/// `(global, value)` for each enum value. An optional one the kernel lacks
/// gets [`OFFSET_MISSING`]; a required one is an error naming it.
pub fn resolve_enums(btf: &Btf, values: &[KernelEnumValue]) -> Result<Vec<(&'static str, u32)>> {
	values
		.iter()
		.map(|v| match btf.enum_value(v.enum_name, v.name) {
			Some(val) => Ok((v.global, val)),
			None if v.optional => Ok((v.global, OFFSET_MISSING)),
			None => Err(Error::KernelField {
				strukt: v.enum_name,
				path: v.name,
				reason: "enum value not in the kernel's BTF",
			}),
		})
		.collect()
}

/// `(global, offset)` for each field: bytes, or bits for a bitfield. An
/// optional field the kernel lacks gets [`OFFSET_MISSING`]; a required one
/// is an error naming it.
pub fn resolve(btf: &Btf, fields: &[KernelField]) -> Result<Vec<(&'static str, u32)>> {
	fields
		.iter()
		.map(|f| match btf.field(f) {
			Ok(off) => Ok((f.global, off)),
			Err(_) if f.optional => Ok((f.global, OFFSET_MISSING)),
			Err(reason) => Err(Error::KernelField {
				strukt: f.strukt,
				path: f.path,
				reason,
			}),
		})
		.collect()
}

// region:    --- Btf

/// The parts of a BTF blob needed to find struct members.
pub struct Btf {
	/// Indexed by type id; id 0 is void.
	types: Vec<BtfType>,
	strings: Vec<u8>,
	structs: HashMap<String, Vec<u32>>,
	enums: HashMap<String, Vec<u32>>,
}

struct BtfType {
	name_off: u32,
	kind: u8,
	kind_flag: bool,
	/// Size (int, struct, union, enum, float) or referenced type (ptr,
	/// typedef, modifiers).
	size_or_type: u32,
	members: Vec<Member>,
	/// Arrays: (element type, element count).
	array: Option<(u32, u32)>,
	/// Enums: (name offset, value; the low 32 bits for enum64).
	values: Vec<(u32, u32)>,
}

struct Member {
	name_off: u32,
	type_id: u32,
	/// Bit offset; with the parent's kind_flag, bitfield size in the top 8 bits.
	offset: u32,
}

/// A member found by name: where it starts and what it is.
struct Found {
	bit_offset: u32,
	bitfield_size: u32,
	type_id: u32,
}

impl Btf {
	/// Parses a raw BTF blob (`/sys/kernel/btf/vmlinux`), native byte order.
	pub fn parse(raw: &[u8]) -> Result<Self> {
		let bad = |what: &str| Error::KernelBtf(format!("malformed BTF: {what}"));
		if u16_at(raw, 0) != Some(BTF_MAGIC) {
			return Err(bad("wrong magic"));
		}
		let hdr_len = u32_at(raw, 4).ok_or_else(|| bad("short header"))? as usize;
		let field = |at| u32_at(raw, at).map(|v| v as usize).ok_or_else(|| bad("short header"));
		let (type_off, type_len, str_off, str_len) = (field(8)?, field(12)?, field(16)?, field(20)?);

		let types_raw = raw
			.get(hdr_len + type_off..hdr_len + type_off + type_len)
			.ok_or_else(|| bad("type section out of bounds"))?;
		let strings = raw
			.get(hdr_len + str_off..hdr_len + str_off + str_len)
			.ok_or_else(|| bad("string section out of bounds"))?
			.to_vec();

		let mut types = vec![BtfType {
			name_off: 0,
			kind: 0,
			kind_flag: false,
			size_or_type: 0,
			members: Vec::new(),
			array: None,
			values: Vec::new(),
		}];
		let mut at = 0;
		while at < types_raw.len() {
			let (ty, len) = parse_type(types_raw, at).ok_or_else(|| bad("truncated or unknown type"))?;
			types.push(ty);
			at += len;
		}

		let mut btf = Self {
			types,
			strings,
			structs: HashMap::new(),
			enums: HashMap::new(),
		};
		for (id, ty) in btf.types.iter().enumerate() {
			if ty.name_off == 0 {
				continue;
			}
			let index = match ty.kind {
				KIND_STRUCT => &mut btf.structs,
				KIND_ENUM | KIND_ENUM64 => &mut btf.enums,
				_ => continue,
			};
			let name = String::from_utf8_lossy(name_bytes(&btf.strings, ty.name_off)).into_owned();
			index.entry(name).or_default().push(id as u32);
		}
		Ok(btf)
	}

	/// The value `name` has in enum `enum_name`.
	fn enum_value(&self, enum_name: &str, name: &str) -> Option<u32> {
		let ids = self.enums.get(enum_name)?;
		ids.iter().find_map(|&id| {
			let ty = self.types.get(id as usize)?;
			ty.values.iter().find(|(n, _)| self.name(*n) == name).map(|(_, v)| *v)
		})
	}

	/// Offset of `f` in bytes (bits for a bitfield), or why it can't be used.
	fn field(&self, f: &KernelField) -> core::result::Result<u32, &'static str> {
		let found = self.find(f.strukt, f.path)?;
		if f.bit {
			if found.bitfield_size > 1 {
				return Err("is a multi-bit field, expected a flag");
			}
			return Ok(found.bit_offset);
		}
		if found.bitfield_size != 0 || found.bit_offset % 8 != 0 {
			return Err("is a bitfield, expected a byte-aligned field");
		}
		let size = self.size_of(found.type_id).ok_or("has a type of unknown size")?;
		if size < u64::from(f.size) {
			return Err("is smaller than what the program reads");
		}
		Ok(found.bit_offset / 8)
	}

	/// The member at a dot-separated `path` in struct `strukt`. A struct
	/// declared more than once (a forward copy, a module's) is tried in turn.
	fn find(&self, strukt: &str, path: &str) -> core::result::Result<Found, &'static str> {
		let ids = self.structs.get(strukt).ok_or("struct not in the kernel's BTF")?;
		ids.iter().find_map(|&id| self.walk(id, path)).ok_or("member not found")
	}

	fn walk(&self, struct_id: u32, path: &str) -> Option<Found> {
		let mut base = 0u32;
		let mut current = struct_id;
		let mut parts = path.split('.').peekable();
		while let Some(part) = parts.next() {
			let found = self.member(current, part)?;
			base += found.bit_offset;
			if parts.peek().is_none() {
				return Some(Found {
					bit_offset: base,
					..found
				});
			}
			current = self.strip(found.type_id);
			if !matches!(self.types.get(current as usize)?.kind, KIND_STRUCT | KIND_UNION) {
				return None;
			}
		}
		None
	}

	/// A direct member named `name`, or one inside an anonymous struct or
	/// union member (searched depth-first, offsets added up).
	fn member(&self, type_id: u32, name: &str) -> Option<Found> {
		let ty = self.types.get(type_id as usize)?;
		for m in &ty.members {
			let (bit_offset, bitfield_size) = if ty.kind_flag {
				(m.offset & 0x00ff_ffff, m.offset >> 24)
			} else {
				(m.offset, 0)
			};
			if m.name_off != 0 && self.name(m.name_off) == name {
				return Some(Found {
					bit_offset,
					bitfield_size,
					type_id: m.type_id,
				});
			}
			if m.name_off == 0 {
				let inner = self.strip(m.type_id);
				if matches!(
					self.types.get(inner as usize).map(|t| t.kind),
					Some(KIND_STRUCT | KIND_UNION)
				) && let Some(found) = self.member(inner, name)
				{
					return Some(Found {
						bit_offset: bit_offset + found.bit_offset,
						..found
					});
				}
			}
		}
		None
	}

	/// Follows typedefs and qualifiers to the type underneath.
	fn strip(&self, mut type_id: u32) -> u32 {
		for _ in 0..32 {
			match self.types.get(type_id as usize) {
				Some(t)
					if matches!(
						t.kind,
						KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG
					) =>
				{
					type_id = t.size_or_type;
				}
				_ => break,
			}
		}
		type_id
	}

	fn size_of(&self, type_id: u32) -> Option<u64> {
		let ty = self.types.get(self.strip(type_id) as usize)?;
		match ty.kind {
			KIND_INT | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_ENUM64 | KIND_FLOAT => {
				Some(u64::from(ty.size_or_type))
			}
			KIND_PTR => Some(size_of::<usize>() as u64),
			KIND_ARRAY => {
				let (elem, count) = ty.array?;
				Some(self.size_of(elem)? * u64::from(count))
			}
			_ => None,
		}
	}

	fn name(&self, off: u32) -> &str {
		std::str::from_utf8(name_bytes(&self.strings, off)).unwrap_or_default()
	}
}

// endregion: --- Btf

// region:    --- Support

/// One type record at `at`: the type and its length in bytes.
fn parse_type(raw: &[u8], at: usize) -> Option<(BtfType, usize)> {
	let name_off = u32_at(raw, at)?;
	let info = u32_at(raw, at + 4)?;
	let size_or_type = u32_at(raw, at + 8)?;
	let vlen = (info & 0xffff) as usize;
	let kind = ((info >> 24) & 0x1f) as u8;
	let kind_flag = info >> 31 == 1;
	let body = at + 12;

	let mut ty = BtfType {
		name_off,
		kind,
		kind_flag,
		size_or_type,
		members: Vec::new(),
		array: None,
		values: Vec::new(),
	};
	let extra = match kind {
		KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
		KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_FUNC | KIND_FLOAT
		| KIND_TYPE_TAG => 0,
		KIND_ARRAY => {
			ty.array = Some((u32_at(raw, body)?, u32_at(raw, body + 8)?));
			12
		}
		KIND_STRUCT | KIND_UNION => {
			for i in 0..vlen {
				let m = body + i * 12;
				ty.members.push(Member {
					name_off: u32_at(raw, m)?,
					type_id: u32_at(raw, m + 4)?,
					offset: u32_at(raw, m + 8)?,
				});
			}
			vlen * 12
		}
		KIND_ENUM => {
			for i in 0..vlen {
				let v = body + i * 8;
				ty.values.push((u32_at(raw, v)?, u32_at(raw, v + 4)?));
			}
			vlen * 8
		}
		KIND_ENUM64 => {
			for i in 0..vlen {
				let v = body + i * 12;
				ty.values.push((u32_at(raw, v)?, u32_at(raw, v + 4)?));
			}
			vlen * 12
		}
		KIND_FUNC_PROTO => vlen * 8,
		KIND_DATASEC => vlen * 12,
		_ => return None,
	};
	raw.get(at..body + extra)?;
	Some((ty, 12 + extra))
}

/// The NUL-terminated string at `off` in the string section.
fn name_bytes(strings: &[u8], off: u32) -> &[u8] {
	let rest = strings.get(off as usize..).unwrap_or_default();
	let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
	&rest[..end]
}

fn u32_at(raw: &[u8], at: usize) -> Option<u32> {
	raw.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_ne_bytes)
}

fn u16_at(raw: &[u8], at: usize) -> Option<u16> {
	raw.get(at..at + 2).and_then(|b| b.try_into().ok()).map(u16::from_ne_bytes)
}

// endregion: --- Support

// region:    --- Tests

#[cfg(test)]
mod tests {
	type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>; // For tests.

	use lib_ebpf_common::{KERNEL_ENUM_VALUES, KERNEL_FIELDS};

	use super::*;

	#[test]
	fn test_kernel_offsets_resolve_anonymous_members() -> Result<()> {
		// -- Setup & Fixtures
		let btf = Btf::parse(&fixture())?;
		let fields = [
			kf("NAME_PTR", "dentry", "d_name.name", 8),
			kf("NAME_LEN", "dentry", "d_name.len", 4),
			kf("F_PATH", "file", "f_path", 16),
		];

		// -- Exec
		let offsets = resolve(&btf, &fields)?;

		// -- Check
		// dentry { u32 d_flags; u32 pad; qstr d_name @8 }, qstr { union { struct { u32 hash; u32 len }; u64 }; ptr name @8 }
		// file { u64 f_mode; union { struct path f_path @8 } }
		assert_eq!(offsets, vec![("NAME_PTR", 16), ("NAME_LEN", 12), ("F_PATH", 8)]);
		Ok(())
	}

	#[test]
	fn test_kernel_offsets_resolve_flags_and_optional() -> Result<()> {
		// -- Setup & Fixtures
		let btf = Btf::parse(&fixture())?;
		let mut sleepable = kf("SLEEPABLE", "bpf_prog", "sleepable", 0);
		sleepable.bit = true;
		sleepable.optional = true;
		let mut gpl = kf("GPL", "bpf_prog", "gpl_compatible", 0);
		gpl.bit = true;

		// -- Exec
		let offsets = resolve(&btf, &[gpl, sleepable])?;

		// -- Check
		// bpf_prog { u16 pages; u16 jited:1, gpl_compatible:1 } -> bit 16 + 1
		assert_eq!(offsets, vec![("GPL", 17), ("SLEEPABLE", OFFSET_MISSING)]);
		Ok(())
	}

	#[test]
	fn test_kernel_offsets_resolve_refuses_missing_or_small() -> Result<()> {
		// -- Setup & Fixtures
		let btf = Btf::parse(&fixture())?;

		// -- Exec
		let missing = resolve(&btf, &[kf("X", "dentry", "d_inode", 8)]);
		let small = resolve(&btf, &[kf("X", "dentry", "d_flags", 8)]);
		let no_struct = resolve(&btf, &[kf("X", "task_struct", "pid", 4)]);

		// -- Check
		let msg = |r: core::result::Result<Vec<(&str, u32)>, Error>| r.err().map(|e| e.to_string()).unwrap_or_default();
		assert_eq!(msg(missing), "kernel field dentry.d_inode: member not found");
		assert_eq!(
			msg(small),
			"kernel field dentry.d_flags: is smaller than what the program reads"
		);
		assert_eq!(
			msg(no_struct),
			"kernel field task_struct.pid: struct not in the kernel's BTF"
		);
		Ok(())
	}

	#[test]
	fn test_kernel_offsets_resolve_enums_by_name() -> Result<()> {
		// -- Setup & Fixtures
		let btf = Btf::parse(&fixture())?;
		let value = |global, name, optional| KernelEnumValue {
			global,
			enum_name: "kernel_read_file_id",
			name,
			optional,
		};

		// -- Exec
		let found = resolve_enums(
			&btf,
			&[
				value("MODULE", "READING_MODULE", false),
				value("COMPRESSED", "READING_MODULE_COMPRESSED", true),
			],
		)?;
		let missing = resolve_enums(&btf, &[value("X", "READING_NOPE", false)]);

		// -- Check
		// The fixture numbers them as 7.x does: COMPRESSED is 7, not 3.
		assert_eq!(found, vec![("MODULE", 2), ("COMPRESSED", 7)]);
		assert_eq!(
			missing.err().map(|e| e.to_string()).unwrap_or_default(),
			"kernel field kernel_read_file_id.READING_NOPE: enum value not in the kernel's BTF"
		);
		Ok(())
	}

	#[test]
	fn test_kernel_offsets_parse_rejects_garbage() -> Result<()> {
		// -- Exec & Check
		assert!(Btf::parse(b"not btf at all, definitely not").is_err());
		let mut truncated = fixture();
		truncated.truncate(40);
		assert!(Btf::parse(&truncated).is_err());
		Ok(())
	}

	/// Every field the programs read, on the kernel this test runs on.
	/// Skipped where the kernel has no BTF.
	#[test]
	fn test_kernel_offsets_resolve_running_kernel_every_field() -> Result<()> {
		// -- Setup & Fixtures
		if !std::path::Path::new(VMLINUX_BTF).exists() {
			return Ok(());
		}

		// -- Exec
		let offsets = resolve_running_kernel(KERNEL_FIELDS, KERNEL_ENUM_VALUES)?;

		// -- Check
		assert_eq!(offsets.len(), KERNEL_FIELDS.len() + KERNEL_ENUM_VALUES.len());
		for (f, (global, off)) in KERNEL_FIELDS.iter().zip(&offsets) {
			assert_eq!(f.global, *global);
			assert!(f.optional || *off != OFFSET_MISSING, "{}.{} missing", f.strukt, f.path);
		}
		let reading_module = offsets.iter().find(|(g, _)| *g == "ENUM_READING_MODULE").map(|(_, v)| *v);
		assert_eq!(
			reading_module,
			Some(2),
			"READING_MODULE has been 2 on every kernel so far"
		);
		Ok(())
	}

	// -- Test Support

	fn kf(global: &'static str, strukt: &'static str, path: &'static str, size: u32) -> KernelField {
		KernelField {
			global,
			strukt,
			path,
			size,
			bit: false,
			optional: false,
		}
	}

	/// A small BTF blob: dentry with qstr (anonymous union and struct),
	/// file with f_path in an anonymous union, bpf_prog with bitfields.
	fn fixture() -> Vec<u8> {
		let mut b = BtfBuilder::default();
		let u32_t = b.int("u32", 4); // 1
		let u64_t = b.int("u64", 8); // 2
		let char_t = b.int("char", 1); // 3
		let ptr_char = b.ptr(char_t); // 4
		let hash_len = b.strukt("", 8, &[("hash", u32_t, 0), ("len", u32_t, 32)], false); // 5
		let hl_union = b.union("", 8, &[("", hash_len, 0), ("hash_len", u64_t, 0)]); // 6
		let qstr = b.strukt("qstr", 16, &[("", hl_union, 0), ("name", ptr_char, 64)], false); // 7
		b.strukt("dentry", 24, &[("d_flags", u32_t, 0), ("d_name", qstr, 64)], false); // 8
		let path = b.strukt("path", 16, &[("mnt", ptr_char, 0), ("dentry", ptr_char, 64)], false); // 9
		let path_union = b.union("", 16, &[("f_path", path, 0), ("__f_path", path, 0)]); // 10
		b.strukt("file", 24, &[("f_mode", u64_t, 0), ("", path_union, 64)], false); // 11
		let u16_t = b.int("u16", 2); // 12
		b.enumeration(
			"kernel_read_file_id",
			&[
				("READING_UNKNOWN", 0),
				("READING_MODULE", 2),
				("READING_KEXEC_IMAGE", 3),
				("READING_MODULE_COMPRESSED", 7),
			],
		);
		b.strukt(
			"bpf_prog",
			4,
			&[
				("pages", u16_t, 0),
				("jited", u16_t, (1 << 24) | 16),
				("gpl_compatible", u16_t, (1 << 24) | 17),
			],
			true,
		);
		b.finish()
	}

	#[derive(Default)]
	struct BtfBuilder {
		types: Vec<u8>,
		strings: Vec<u8>,
		next_id: u32,
	}

	impl BtfBuilder {
		fn str(&mut self, s: &str) -> u32 {
			if self.strings.is_empty() {
				self.strings.push(0);
			}
			if s.is_empty() {
				return 0;
			}
			let off = self.strings.len() as u32;
			self.strings.extend_from_slice(s.as_bytes());
			self.strings.push(0);
			off
		}

		fn head(&mut self, name: &str, kind: u8, vlen: u32, kind_flag: bool, size_or_type: u32) -> u32 {
			let name_off = self.str(name);
			let info = (u32::from(kind) << 24) | vlen | (u32::from(kind_flag) << 31);
			for v in [name_off, info, size_or_type] {
				self.types.extend_from_slice(&v.to_ne_bytes());
			}
			self.next_id += 1;
			self.next_id
		}

		fn int(&mut self, name: &str, size: u32) -> u32 {
			let id = self.head(name, KIND_INT, 0, false, size);
			self.types.extend_from_slice(&(size * 8).to_ne_bytes());
			id
		}

		fn enumeration(&mut self, name: &str, values: &[(&str, u32)]) -> u32 {
			let id = self.head(name, KIND_ENUM, values.len() as u32, false, 4);
			for (n, v) in values {
				let n = self.str(n);
				for x in [n, *v] {
					self.types.extend_from_slice(&x.to_ne_bytes());
				}
			}
			id
		}

		fn ptr(&mut self, to: u32) -> u32 {
			self.head("", KIND_PTR, 0, false, to)
		}

		fn strukt(&mut self, name: &str, size: u32, members: &[(&str, u32, u32)], kind_flag: bool) -> u32 {
			self.aggregate(KIND_STRUCT, name, size, members, kind_flag)
		}

		fn union(&mut self, name: &str, size: u32, members: &[(&str, u32, u32)]) -> u32 {
			self.aggregate(KIND_UNION, name, size, members, false)
		}

		fn aggregate(&mut self, kind: u8, name: &str, size: u32, members: &[(&str, u32, u32)], kind_flag: bool) -> u32 {
			let id = self.head(name, kind, members.len() as u32, kind_flag, size);
			for (m, ty, off) in members {
				let n = self.str(m);
				for v in [n, *ty, *off] {
					self.types.extend_from_slice(&v.to_ne_bytes());
				}
			}
			id
		}

		fn finish(mut self) -> Vec<u8> {
			self.str("");
			let mut out = Vec::new();
			out.extend_from_slice(&BTF_MAGIC.to_ne_bytes());
			out.extend_from_slice(&[1, 0]);
			let hdr_len = 24u32;
			let type_len = self.types.len() as u32;
			for v in [hdr_len, 0, type_len, type_len, self.strings.len() as u32] {
				out.extend_from_slice(&v.to_ne_bytes());
			}
			out.extend_from_slice(&self.types);
			out.extend_from_slice(&self.strings);
			out
		}
	}
}

// endregion: --- Tests
