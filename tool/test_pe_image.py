#!/usr/bin/env python3
"""Tests for `pe_image`, on an image laid out by hand.

**The image is written with `struct` and the PE specification's offsets**,
not through `pe.situ`, so a field the schema puts in the wrong place is
read from the wrong place here and fails. Each refusal is asked for by
its own words: a reader that refused everything would pass otherwise.
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pe_image				# noqa: E402 -- the path is set just above

PE_AT, BASE = 0x80, 0x140000000
OPTIONAL_AT = PE_AT + 24
TABLE_AT = OPTIONAL_AT + 112 + 16 * 8


def image():
	"""Three sections; the function table is in `.rdata`, by directory only,
	and `.data` is half in the file and half zero fill."""
	out = bytearray(0x1000)
	out[0:2] = b"MZ"
	struct.pack_into("<I", out, 0x3C, PE_AT)
	out[PE_AT:PE_AT + 4] = b"PE\0\0"
	struct.pack_into("<HHIIIHH", out, PE_AT + 4, 0x8664, 3, 0, 0x55, 7,
	                 240, 0x22)
	opt = OPTIONAL_AT
	struct.pack_into("<H", out, opt, 0x20B)
	struct.pack_into("<I", out, opt + 16, 0x1010)
	struct.pack_into("<QII", out, opt + 24, BASE, 0x1000, 0x200)
	struct.pack_into("<II", out, opt + 56, 0x4000, 0x600)
	struct.pack_into("<I", out, opt + 108, 16)
	struct.pack_into("<II", out, opt + 112 + 3 * 8, 0x2000, 36)
	struct.pack_into("<II", out, opt + 112 + 5 * 8, 0x2080, 24)
	rows = ((b".text", 0x180, 0x1000, 0x200, 0x600, 0x60000020),
	        (b".rdata", 0x1F0, 0x2000, 0x200, 0x800, 0x40000040),
	        (b".data", 0x800, 0x3000, 0x200, 0xA00, 0xC0000040))
	for i, (name, vsize, vaddr, rsize, raddr, flags) in enumerate(rows):
		struct.pack_into("<8sIIIIIIHHI", out, opt + 240 + 40 * i, name,
		                 vsize, vaddr, rsize, raddr, 0, 0, 0, 0, flags)
	# Out of order, with one empty row between.
	struct.pack_into("<9I", out, 0x800, 0x1040, 0x1060, 0x2040,
	                 0, 0, 0, 0x1000, 0x1030, 0x2050)
	# Version 1, a handler, one code and so one of padding.
	struct.pack_into("<BBBBHHI", out, 0x840, 1 | 1 << 3, 4, 1, 0x05,
	                 0x1234, 0, 0x1100)
	# One block of two entries, then the zeroes that pad a directory.
	struct.pack_into("<IIHH", out, 0x880, 0x3000, 12, 10 << 12 | 8, 0)
	return out


class pe_image_test(unittest.TestCase):
	def refused(self, data, words):
		with self.assertRaises(SystemExit) as raised:
			pe_image.headers(bytes(data))
		self.assertIn(words, str(raised.exception))

	def test_every_field(self):
		read = pe_image.headers(image())
		self.assertEqual(
			(read.machine, read.image_base, read.entry, read.section_alignment,
			 read.file_alignment, read.image_size, read.headers_size,
			 read.symbol_count, read.table_at, read.table_end),
			(0x8664, BASE, 0x1010, 0x1000, 0x200, 0x4000, 0x600, 7, TABLE_AT,
			 TABLE_AT + 120))
		self.assertEqual(read.section(b".data\0"), (
			b".data", 0x3000, 0x800, 0xA00, 0x200, 0xC0000040))
		self.assertIsNone(read.section(b".pdata"))
		self.assertEqual(read.directory(3), (0x2000, 36))
		self.assertEqual(read.directory(16), (0, 0))

	def test_an_rva_in_the_zero_fill_is_nowhere_in_the_file(self):
		data = image()
		self.assertEqual(pe_image.offset(data, 0x31FF), 0xBFF)
		self.assertIsNone(pe_image.offset(data, 0x3200))
		self.assertIsNone(pe_image.offset(data, 0x500))

	def test_the_function_table_needs_no_section_of_its_own(self):
		data = image()
		self.assertEqual(pe_image.functions(data), [
			(0x1000, 0x1030, 0x2050), (0x1040, 0x1060, 0x2040)])
		self.assertEqual(len(pe_image.function_table(data)), 3)

	def test_unwind_info_past_an_odd_code(self):
		at, info = pe_image.unwind_info(image(), 0x2040)
		self.assertEqual((at, info.flags, info.prologue_size,
		                  info.code_count, info.frame_register,
		                  info.tail_offset),
		                 (0x840, 1, 4, 1, 5, 8))
		self.assertEqual(info.tail_exception.address, 0x1100)

	def test_relocations_end_at_the_padding(self):
		self.assertEqual(list(pe_image.relocation_blocks(image())),
		                 [(0x3000, (10 << 12 | 8, 0))])

	def test_an_edit_is_read_back(self):
		# The cache is keyed on the bytes, not on the object holding them.
		data = image()
		pe_image.headers(data)
		pe_image.set_directory(data, 9, 0x2100, 40)
		pe_image.edit(data).optional_view.image_size = 0x9000
		self.assertEqual(pe_image.headers(data).directory(9), (0x2100, 40))
		self.assertEqual(struct.unpack_from("<II", data,
		                                    OPTIONAL_AT + 112 + 72),
		                 (0x2100, 40))
		self.assertEqual(struct.unpack_from("<I", data, OPTIONAL_AT + 56)[0],
		                 0x9000)

	def test_a_header_past_the_first_read(self):
		data = bytearray(0x4000)
		data[0:2] = b"MZ"
		far = image()[PE_AT:TABLE_AT + 120]
		data[0x2F00:0x2F00 + len(far)] = far
		struct.pack_into("<I", data, 0x3C, 0x2F00)
		self.assertEqual(pe_image.headers(data).table_at,
		                 0x2F00 + TABLE_AT - PE_AT)

	def test_refusals(self):
		self.refused(b"", "inside its own headers")
		self.refused(b"\x7fELF" + bytes(0x200), "not a 64-bit PE image")
		self.refused(image()[:TABLE_AT + 100], "inside its own headers")
		narrow = image()
		struct.pack_into("<H", narrow, OPTIONAL_AT, 0x10B)
		self.refused(narrow, "it is a 32-bit one")
		beyond = image()
		struct.pack_into("<I", beyond, 0x3C, 0x7FFFFFFF)
		self.refused(beyond, "they run to 0x80000017")


if __name__ == "__main__":
	unittest.main()
