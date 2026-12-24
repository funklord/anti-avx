#!/usr/bin/env python3
"""Whether an exception finds in a stub what it would have found in place.

`detour` writes tables for the handlers of the functions it cuts stubs out
of. This reads the finished image as those handlers do: the record that
holds an address, along its chain to the block that names a handler, and in
that handler's data what it does with the address. The original is read the
same way for the call or the site the stub stands for, and the two have to
agree. None of `detour`'s own reading is used. Finding 423.

`__CxxFrameHandler4`, which Finding 380 covers, is not read here.
"""
import bisect
import struct
import sys
from collections import Counter

import pe_image
import targets as target_set

WHOLE = (1 << 64) - 1


class Unwinder:
	"""The function table of an image, read as Windows reads it."""

	def __init__(self, data):
		self.data = data
		self.base = pe_image.headers(data).image_base
		self.table = sorted(pe_image.functions(data))
		self.begins = [begin for begin, _end, _unwind in self.table]

	def record(self, rva):
		k = bisect.bisect_right(self.begins, rva) - 1
		return self.table[k] if k >= 0 and rva < self.table[k][1] else None

	def handler(self, record):
		"""(handler's rva, file offset of its data), or None."""
		for _step in range(32):
			at, info = pe_image.unwind_info(self.data, record[2])
			after = at + info.tail_offset
			if not info.flags & 0x4:
				return (struct.unpack_from("<I", self.data, after)[0],
				        after + 4) if info.flags & 0x3 else None
			record = struct.unpack_from("<III", self.data, after)
		return None

	def rva(self, offset):
		for section in pe_image.headers(self.data).sections:
			if section.raddr <= offset < section.raddr + section.rsize:
				return offset - section.raddr + section.vaddr
		return None


def landing(image, at, region, back):
	"""What gcc's personality does with a frame that returns to `back`:
	(pad, [filters], where its types are counted from), or None where it
	calls `terminate`. `region` is the begin of the record."""
	data = image.data
	start, here = region, at + 1
	if data[at] == target_set.LSDA_ABSOLUTE:
		start = struct.unpack_from("<Q", data, here)[0] - image.base
		here += 8
	elif data[at] == target_set.LSDA_FROM_HERE:
		start = image.rva(here) + struct.unpack_from("<i", data, here)[0]
		here += 4
	encoding, here, types = data[here], here + 1, None
	if encoding != target_set.LSDA_OMIT:
		offset, here = target_set.read_leb(data, here)
		types = (image.rva(here - 1) + 1 + offset) & WHOLE, encoding
	length, here = target_set.read_leb(data, here + 1)
	actions = here + length
	while here < actions:
		low, here = target_set.read_leb(data, here)
		size, here = target_set.read_leb(data, here)
		pad, here = target_set.read_leb(data, here)
		action, here = target_set.read_leb(data, here)
		if (region + low) & WHOLE <= back - 1 \
				< (region + low + size) & WHOLE:
			filters, step = [], actions + action - 1 if action else None
			while step is not None and len(filters) < 256:
				one, after = target_set.read_leb(data, step, True)
				ahead, _next = target_set.read_leb(data, after, True)
				filters.append(one)
				step = after + ahead if ahead else None
			return start + pad if pad else 0, filters, types
	return None


def state(image, at, back):
	"""The state `__CxxFrameHandler3` finds, and the maps it reads it in."""
	data = image.data
	info = pe_image.offset(data, struct.unpack_from("<I", data, at)[0])
	fields = struct.unpack_from("<5I", data, info)
	count, rva = struct.unpack_from("<II", data, info + 20)
	entries, found = pe_image.offset(data, rva), -1
	for i in range(count):
		low, one = struct.unpack_from("<Ii", data, entries + 8 * i)
		if low > back:
			break
		found = one
	return found, fields, data[info + 28:info + 40]


def borrows(image, record):
	"""How far down the record has the stack by itself, and byte 3 of its
	block: the register it says the frame is in."""
	at = pe_image.offset(image.data, record[2])
	size, k = 0, 0
	while k < image.data[at + 2]:
		_offset, operation, more = struct.unpack_from(
			"<BBH", image.data, at + 4 + 2 * k)
		if operation & 15 == 2:
			size += (operation >> 4) * 8 + 8
		elif operation == 1:
			size += more * 8
		k += 2 if operation & 15 in (1, 4, 8) else 1
	return size, image.data[at + 3]


def scopes(image, at, address):
	"""The `__try` blocks `__C_specific_handler` finds around `address`."""
	count = struct.unpack_from("<I", image.data, at)[0]
	held = [struct.unpack_from("<IIII", image.data, at + 4 + 16 * i)
	        for i in range(count)]
	return [one for one in held if one[0] <= address < one[1]]


def handler_problems(original, patched, placed, stub_calls, calls,
                     named=lambda row, *_how: row[2:]):
	"""`([(site, stub, what)], Counter)` over the placed windows.

	`stub_calls` are the return addresses of the calls in the stub section
	and `calls` those of the program's, both sorted. A call in a stub has to
	be treated as one of the window's is, or, where the window has none, as
	one of the function's: a stub may take calls along from elsewhere.
	`named(scope, borrowed, in a register)` is what a scope has to name where
	the stack is `borrowed` further down: `detour` has shims for that, which
	it compares byte for byte.
	"""
	was, now = Unwinder(original), Unwinder(patched)
	base = was.base
	pads = target_set.gcc_tables(original, base)
	tried = target_set.scope_tables(original)
	problems, told = [], Counter()
	for site, window, stub_at, length, _prologue in placed:
		record = was.record(site - base)
		held = was.handler(record) if record else None
		if held is None:
			continue
		if borrows(now, now.record(stub_at - base))[1] \
				!= borrows(was, record)[1]:
			problems.append((site, stub_at, "another frame register"))
		at = held[1]
		info = pe_image.offset(original, struct.unpack_from(
			"<I", original, at)[0])
		if record[0] in tried:
			wanted, rva = scopes(was, at, site - base), stub_at - base
			while rva < stub_at - base + length:
				piece = now.record(rva)
				found = [one[2:] for one in scopes(
					now, now.handler(piece)[1], rva)]
				size, register = borrows(now, piece)
				if found != [tuple(named(one, size, register & 15))
				             for one in wanted]:
					problems.append((site, stub_at, "another __try"))
				told["in a function with a __try"] += 1
				rva = piece[1]
			continue
		if record[0] in pads:
			def look(image, back):
				piece = image.record(back)
				return landing(image, image.handler(piece)[1], piece[0],
				               back)
			told_as = "call(s) with a landing pad table"
		elif info is not None and info + 40 <= len(original) \
				and struct.unpack_from("<I", original, info)[0] & ~3 \
				== target_set.FUNCINFO3:
			def look(image, back):
				return state(image, image.handler(image.record(back))[1],
				             back)
			told_as = "call(s) with a FuncInfo3"
		else:
			continue
		# A return address is behind its call, so a window's own are past
		# its begin and may be its end.
		low = bisect.bisect_right(stub_calls, stub_at)
		high = bisect.bisect_right(stub_calls, stub_at + length)
		if low == high:
			continue
		mine = calls[bisect.bisect_right(calls, site):
		             bisect.bisect_right(calls, site + window)] or \
			calls[bisect.bisect_right(calls, base + record[0]):
			      bisect.bisect_right(calls, base + record[1])]
		wanted = [look(was, back - base) for back in mine]
		if told_as.endswith("FuncInfo3"):
			# Its map is longer, and somewhere else; the rest is the same.
			wanted = [(one[0], one[1], one[2]) for one in wanted]
		for back in stub_calls[low:high]:
			told[told_as] += 1
			if look(now, back - base) not in wanted:
				problems.append((site, stub_at, "a call another handler "
				                 "state holds"))
	return problems, told


def selftest():
	"""`landing` on a table by hand: one call, whose return address is the
	record's first byte, so that the byte before it is at -1."""
	class Flat:
		base = 0
		data = bytes([0xFF, 0xFF, 0x01, 13]) \
			+ b"\xff" * 9 + b"\x01" + b"\x01\x20\x00" + bytes(8)

		@staticmethod
		def rva(offset):
			return offset
	failures = 0
	for back, want in ((0x100, (0x120, [], None)), (0x101, None)):
		got = landing(Flat, 0, 0x100, back)
		if got != want:
			print(f"selftest: a call returning to 0x{back:x} lands at {got}, "
			      f"want {want}", file=sys.stderr)
			failures += 1
	if not failures:
		print("selftest: a call that returns at a record's first byte finds "
		      "its landing pad, and no other does")
	return failures


if __name__ == "__main__":
	raise SystemExit(selftest())
