#!/usr/bin/env python3
"""Does this image need rewriting? A non-exhaustive answer, found early.

    reach.py IMAGE

A game built with an AVX baseline uses VEX in ordinary code, with no SSE
path to fall back on; one that only dispatches to AVX keeps every VEX
instruction behind a CPU test. The VEX share `--survey` ranks by cannot
tell them apart -- EVERSPACE 2 is 3.5% VEX and runs on a CPU without AVX --
so this asks where the VEX is reached from instead.

From the image's roots -- its entry point and its exports -- it walks the
direct-call graph through every function's whole body, and counts the
functions it reaches that hold VEX. **In a baseline build that is a large
share of everything reachable; in a dispatching one it is the few
dispatch helpers and kernels a direct call happens to reach.** Measured on
2026-12-13, as a share of reached functions:

    Starfield                                   47.6%   needs it
    mingw -mavx2 fixture, clang -mavx2 fixture   5.3%, 6.1%
    nacl64 (EXCALIBURIAN!!)                      0.84%  runs without AVX
    Medieval Dynasty                             0.54%
    Satisfactory's engine DLL                    0.44%
    coreclr (CryoFall)                           0.38%
    EOSSDK (CryoFall)                            0.28%

so `THRESHOLD` is 2%, about six times from either side. It also reports
VEX met on a straight-line path -- a function's code up to its first
conditional branch, reached through calls in such code only -- which runs
whatever the CPU: Starfield has four, in exported functions.

**A verdict either way is evidence, not proof.** The walk does not follow
an indirect call or a C++ static initializer table, and a build could
dispatch most of its code and still run some VEX unconditionally. Finding
389.

Termination: one `objdump` read to its end, then two walks of at most
`MAX_FUNCTIONS` functions each, a function's body bounded by its `.pdata`
extent or `LEAF_SPAN` bytes.
"""

import bisect
import collections
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import detour				# noqa: E402 -- the path is set just above

MAX_FUNCTIONS = 200_000
MAX_STEPS = 4_000
# A function with no `.pdata` entry is a leaf; its body is read this far.
LEAF_SPAN = 0x400
# The share of reached functions holding VEX above which an image is taken
# to need rewriting. See the table above.
THRESHOLD = 0.02
# A prefix ends at any of these: past them, whether the next instruction
# runs depends on something the walk does not know.
STOPS = ("ret", "ud2", "int3", "cpuid", "xgetbv", "hlt")
CONDITIONAL = re.compile(r"^j(?!mp)|^loop")


def roots(data):
	"""[(name, address)]: the entry point and every exported function."""
	pe = struct.unpack_from("<I", data, 0x3C)[0]
	opt = pe + 24
	base = struct.unpack_from("<Q", data, opt + 24)[0]
	out = []
	entry = struct.unpack_from("<I", data, opt + 16)[0]
	if entry:
		out.append(("entry", base + entry))
	rva, size = struct.unpack_from("<II", data, opt + 112)
	at = detour.rva_to_offset(data, rva) if rva else None
	if at is None:
		return out
	count = struct.unpack_from("<I", data, at + 20)[0]
	table = detour.rva_to_offset(data, struct.unpack_from("<I", data,
	                                                      at + 28)[0])
	if table is None:
		return out
	for i in range(count):
		target = struct.unpack_from("<I", data, table + 4 * i)[0]
		# An address inside the export directory is a forwarder string.
		if target and not rva <= target < rva + size:
			out.append(("export", base + target))
	return out


def listing(path):
	"""{address: (mnemonic, operands, is VEX)} and the sorted addresses."""
	rows = {}
	sweep = subprocess.Popen(["objdump", "-d", "-w", "-j", ".text",
	                          str(path)], stdout=subprocess.PIPE,
	                         stderr=subprocess.DEVNULL, text=True,
	                         errors="replace")
	for line in sweep.stdout:
		parts = line.split("\t")
		if len(parts) < 3:
			continue
		try:
			address = int(parts[0].strip().rstrip(":"), 16)
		except ValueError:
			continue
		code = parts[1].split()
		mnemonic, _space, operands = parts[2].strip().partition(" ")
		rows[address] = (mnemonic, operands.split("#")[0].strip(),
		                 code[:1] in (["c4"], ["c5"]))
	sweep.wait()
	return rows, sorted(rows)


def reached(path, rows, order):
	"""[(address, mnemonic, chain)] of VEX met on a straight-line path."""
	data = open(path, "rb").read()
	queue = collections.deque((address, (name,))
	                          for name, address in roots(data))
	seen, found = set(), []
	while queue and len(seen) < MAX_FUNCTIONS:
		function, chain = queue.popleft()
		if function in seen:
			continue
		seen.add(function)
		at = bisect.bisect_left(order, function)
		for at in range(at, min(at + MAX_STEPS, len(order))):
			mnemonic, operands, vex = rows[order[at]]
			if vex and mnemonic.startswith("v") and mnemonic != "vzeroupper":
				found.append((order[at], mnemonic, chain))
				break
			if CONDITIONAL.match(mnemonic) or mnemonic.startswith(STOPS):
				break
			target = operands.split()[0] if operands else ""
			if mnemonic.startswith(("call", "jmp")) \
					and target.startswith("0x"):
				queue.append((int(target, 16), chain + (target,)))
			if mnemonic.startswith("jmp"):
				break
	return found, len(seen)


def share(path, rows, order):
	"""(functions reached through direct calls, how many hold VEX)."""
	data = open(path, "rb").read()
	pe = struct.unpack_from("<I", data, 0x3C)[0]
	base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
	ends = {base + begin: base + end
	        for begin, end, _unwind in detour.existing_pdata(data)}
	queue = collections.deque(address for _name, address in roots(data))
	seen, holding = set(), 0
	while queue and len(seen) < MAX_FUNCTIONS:
		function = queue.popleft()
		if function in seen:
			continue
		seen.add(function)
		end = ends.get(function, function + LEAF_SPAN)
		at, vex_here = bisect.bisect_left(order, function), False
		while at < len(order) and order[at] < end:
			mnemonic, operands, vex = rows[order[at]]
			if vex and mnemonic.startswith("v") \
					and mnemonic != "vzeroupper":
				vex_here = True
			target = operands.split()[0] if operands else ""
			if mnemonic.startswith(("call", "jmp")) \
					and target.startswith("0x"):
				queue.append(int(target, 16))
			at += 1
		holding += vex_here
	return len(seen), holding


def main(argv):
	if len(argv) != 1:
		print(__doc__.strip())
		return 2
	rows, order = listing(argv[0])
	walked, holding = share(argv[0], rows, order)
	found, _straight = reached(argv[0], rows, order)
	part = holding / walked if walked else 0.0
	needs = part >= THRESHOLD
	print(f"reach: {holding:,} of the {walked:,} functions reached by direct "
	      f"calls from the entry point and exports hold VEX, "
	      f"{100 * part:.2f}% -- "
	      + ("an AVX baseline build: it needs rewriting."
	         if needs else
	         f"under {100 * THRESHOLD:.0f}%, what an image that keeps its "
	         f"AVX behind a CPU test looks like."))
	if found:
		print(f"reach: {len(found):,} VEX instruction(s) run whenever their "
		      f"function does:")
		for address, mnemonic, chain in found[:5]:
			print(f"  0x{address:x} {mnemonic}, via "
			      f"{' > '.join(chain[-4:])}")
	print("reach: this is evidence, not proof; see tool/reach.py.")
	return 1 if needs or found else 0


if __name__ == "__main__":
	raise SystemExit(main(sys.argv[1:]))
