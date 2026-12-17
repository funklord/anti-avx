#!/usr/bin/env python3
"""A PE image's headers, read in one place.

Eight tools found the PE header from 0x3C at 45 places and re-derived the
data directories, the section table and `.pdata` after it by counted
offsets, none of it checked against the file's length. One of them had the
section entry's fields one slot out and nothing said so. They all read
through here now, and the offsets are situ's: `pe.situ` describes the
layout and `generated/pe.py` is what `situc` makes of it.

Anything that is not a whole 64-bit PE header is refused by name, with a
`SystemExit`, rather than read as whatever the bytes past it hold.

	headers(data)            everything the headers say, as plain values
	headers_of(path)         the same, reading no more of the file than that
	offset(data, rva)        where an RVA's bytes are in the file
	function_table(data)     `.pdata`, as the loader finds it
	unwind_info(data, rva)   one function's unwind record
	relocation_blocks(data)  the base relocations, a page at a time
	edit(image)              the same header, writable in place
"""

import functools
import struct
from typing import NamedTuple

import generated.pe as pe

EXPORT_DIRECTORY = 0
IMPORT_DIRECTORY = 1
EXCEPTION_DIRECTORY = 3
SECURITY_DIRECTORY = 4
BASERELOC_DIRECTORY = 5
DEBUG_DIRECTORY = 6
TLS_DIRECTORY = 9

# How much of an image is tried as its header first. It is a guess, not a
# limit: a header that says it is longer is read again at the length it says.
HEADER_SPAN = 0x1000

# One section table entry, which is what adding a section needs room for.
SECTION_ENTRY = pe.section_header.SIZE_BYTES

# The longest `UNWIND_INFO` there can be: four bytes, 255 codes padded to an
# even count, and a chained `RUNTIME_FUNCTION`.
UNWIND_SPAN = 4 + 256 * 2 + 12


class Section(NamedTuple):
	"""One section table entry. `name` is bytes with its padding removed."""
	name: bytes
	vaddr: int
	vsize: int
	raddr: int
	rsize: int
	flags: int


class Headers(NamedTuple):
	machine: int
	image_base: int
	entry: int
	section_alignment: int
	file_alignment: int
	image_size: int
	headers_size: int
	symbol_count: int
	directories: tuple		# (rva, size), as many as the image has
	sections: tuple			# of Section, in table order
	table_at: int			# the section table, as a file offset
	table_end: int

	def directory(self, index):
		"""(rva, size) of a data directory, (0, 0) if the image has none."""
		if index < len(self.directories):
			return self.directories[index]
		return 0, 0

	def section(self, name):
		"""The first section of that name, or None."""
		name = name.rstrip(b"\0")
		for section in self.sections:
			if section.name == name:
				return section
		return None


def view(data):
	"""`(file offset, situ's view)` of the PE header, not yet validated."""
	message = pe.Message(data)
	dos = pe.dos_header.at(message)
	dos.validate()
	if dos.pe_at > len(data):
		raise pe.BoundsError(f"its PE header is at {dos.pe_at:#x}, past its end")
	return dos.pe_at, pe.pe_header.at(message, dos.pe_at,
	                                  len(data) - dos.pe_at)


# **Cached on the bytes themselves**, so an image edited between two calls
# is read again: the key is the header, not the object that holds it.
@functools.lru_cache(maxsize=64)
def read(chunk):
	at, header = view(chunk)
	if header.optional_size >= 2 and header.optional_view.magic == 0x10B:
		raise pe.ConstraintError("it is a 32-bit one")
	header.validate()
	optional = header.optional_view
	table_at = at + header.sections_offset
	sections = []
	for i in range(header.section_count):
		entry = header.sections(i)
		sections.append(Section(bytes(entry.name).rstrip(b"\0"),
		                        entry.virtual_address, entry.virtual_size,
		                        entry.raw_at, entry.raw_size,
		                        entry.characteristics))
	directories = []
	for i in range(optional.directory_count):
		directory = optional.directories(i)
		directories.append((directory.rva, directory.size))
	return Headers(header.machine, optional.image_base, optional.entry,
	               optional.section_alignment, optional.file_alignment,
	               optional.image_size, optional.headers_size,
	               header.symbol_count, tuple(directories), tuple(sections),
	               table_at,
	               table_at + len(sections) * pe.section_header.SIZE_BYTES)


def whole(chunk):
	"""How many bytes of the file hold its headers, as far as `chunk` says."""
	if len(chunk) < pe.dos_header.SIZE_BYTES:
		return pe.dos_header.SIZE_BYTES
	dos = pe.dos_header.at(pe.Message(chunk))
	dos.validate()
	try:
		return dos.pe_at + pe.pe_header.required(chunk[dos.pe_at:])
	except pe.TruncatedError as short:
		return dos.pe_at + short.needed


def headers_from(take, what):
	"""`Headers` from `take(n)`, which returns up to n leading bytes."""
	span = HEADER_SPAN
	try:
		while True:
			chunk = take(span)
			# `whole` grows with what it has seen, so every turn either
			# asks for more than it had or has it all.
			need = whole(chunk)
			if need <= len(chunk):
				return read(chunk)
			if len(chunk) < span:
				raise SystemExit(f"{what} ends at {len(chunk):#x}, inside its "
				                 f"own headers: they run to {need:#x}")
			span = need
	except pe.SituError as why:
		raise SystemExit(f"{what} is not a 64-bit PE image: {why}") from None


def headers(data):
	"""Everything the headers of an image say. See `Headers`."""
	chunk = bytes(data[:HEADER_SPAN])
	try:
		return read(chunk)
	except pe.SituError:
		return headers_from(lambda span: bytes(data[:span]), "the image")


def headers_of(path):
	"""`headers` of a file, reading only as much of it as they fill."""
	with open(path, "rb") as image:
		def take(span):
			image.seek(0)
			return image.read(span)
		return headers_from(take, str(path))


def offset(data, rva):
	"""Where an RVA's bytes live in the file, or None if nowhere.

	Nowhere includes the tail of a section the loader fills with zeroes:
	past its raw size the file holds the next section's bytes, not its own.
	"""
	for section in headers(data).sections:
		if section.raddr and section.vaddr <= rva \
				< section.vaddr + section.rsize:
			at = section.raddr + (rva - section.vaddr)
			return at if at < len(data) else None
	return None


def function_table(data):
	"""Every row of the exception directory, (begin, end, unwind) as RVAs.

	Found through the directory rather than by the name `.pdata`, because
	that is what the loader reads. In table order and with the empty rows
	left in, for `verify` to judge; `functions` is the usual reading.

	**Unpacked in bulk**: 236,427 rows take 4.4 s through a view each and
	0.2 s this way. `runtime_function` still says what a row is -- its
	size, and its fields by the first row read both ways.
	"""
	rva, size = headers(data).directory(EXCEPTION_DIRECTORY)
	at = offset(data, rva) if rva and size else None
	if at is None:
		return []
	width = pe.runtime_function.SIZE_BYTES
	blob = bytes(data[at:at + size // width * width])
	rows = list(struct.iter_unpack("<III", blob[:len(blob) // width * width]))
	if rows:
		row = pe.runtime_function.at(pe.Message(blob))
		assert (row.begin, row.end, row.unwind) == rows[0], \
			"a RUNTIME_FUNCTION is not three dwords"
	return rows


def functions(data):
	"""Sorted (begin, end, unwind) for every function the table describes."""
	return sorted(row for row in function_table(data) if row[1] > row[0])


def unwind_info(data, rva):
	"""`(file offset, situ's unwind_info)` at an RVA, or `(None, None)`."""
	at = offset(data, rva)
	if at is None or at + pe.unwind_info.SIZE_MIN > len(data):
		return None, None
	return at, pe.unwind_info.at(pe.Message(data), at,
	                             min(UNWIND_SPAN, len(data) - at))


def relocation_blocks(data):
	"""(page RVA, entries) per block; an entry is `kind << 12 | offset`.

	Stops at the first block that does not fit the directory, which is how
	a directory padded with zeroes ends.
	"""
	rva, size = headers(data).directory(BASERELOC_DIRECTORY)
	at = offset(data, rva) if rva and size else None
	if at is None:
		return
	end = min(at + size, len(data))
	message = pe.Message(data)
	while at + pe.relocation_block.SIZE_MIN <= end:
		block = pe.relocation_block.at(message, at, end - at)
		try:
			block.validate()
		except pe.SituError:
			return
		entries = block.entries
		yield block.page, struct.unpack(f"<{len(entries) // 2}H", entries)
		at += block.size


def edit(image):
	"""situ's view of the header of a `bytearray`, for writing in place.

	**Let go of it before the image grows**: a bytearray with a view over
	it refuses to be resized.
	"""
	_at, header = view(image)
	header.validate()
	return header


def set_directory(image, index, rva, size):
	"""Point a data directory of `image`, a `bytearray`, somewhere else."""
	entry = edit(image).optional_view.directories(index)
	entry.rva, entry.size = rva, size
