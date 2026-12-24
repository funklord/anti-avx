# anti-avx

Ahead-of-time AVX to SSE binary translation for x86-64 PE executables.

## "It's not gonna happen"

When this project started, developers in the Starfield thread on Steam
about the startup crash on CPUs without AVX said it could not be done:

> static binary translation of AVX to SSE without engine source code isn't
> viable; replacing YMM registers with XMM instructions changes code size
> and destroys memory jump offsets, which means the program crashes sooner
> or later anyway. The engine was compiled with AVX; no converter is going
> to fix that. [...] It's not gonna happen.
> ([8 August 2026](https://steamcommunity.com/app/1716740/discussions/0/585056462065333351/?ctp=2#c585056732983623069))

> without source code or PDBs, you have zero clue where compiler-generated
> jump tables, relative offsets, and internal memory validations are hiding.
> You're flying completely blind, and the binary will crash on launch.
> ([8 August 2026](https://steamcommunity.com/app/1716740/discussions/0/585056462065333351/?ctp=2#c585056732983640990))

> circumventing avx2 by other means is no option for starfield.
> ([5 November 2026](https://steamcommunity.com/app/1716740/discussions/0/585056462065333351/?ctp=3#c564798618066777636))

Each objection is specific, and each has an answer in this tree:

- **Code size.** 70.5% of the VEX instructions have an SSE form of the
  same length and are rewritten in place. The rest move to stubs, and
  only the stub's entry is patched into the original code.
- **Jump offsets and jump tables.** Every branch target is recovered from
  the image itself -- relocations, `.pdata`, unwind data, SEH scope tables
  and 1,879 switch tables -- and nothing a branch can land on is
  overwritten.
- **"Crashes on launch."** The rewritten game is played through Steam
  under Proton on a Xeon X5675, where the unmodified one dies in four
  seconds.
- **"A 1 FPS slideshow."** Profiles of play put the rewritten code at 4
  to 6 per cent of the game's CPU samples.

A program compiled with a whole-program `/arch:AVX2` baseline will not start
on a processor without AVX. The compiler is told it may assume the newer
instructions everywhere. So it uses their encoding (VEX) for nearly every
floating-point operation, scalar maths included, and not only in the
code that benefits from wide vectors. There is no second copy of that
code for older processors to fall back on. The first instruction an older
CPU cannot decode raises an illegal-instruction fault, and the process dies
in the first seconds of loading. Such processors, Westmere and earlier, are
still fast enough to run much of that software.

`anti-avx` rewrites the executable once, offline, so that it runs on such a
machine natively. It disassembles the whole image and finds every VEX
instruction. It replaces each with an equivalent sequence of the SSE
instructions the older CPU does have, and writes a new executable that
runs at full speed with no emulator underneath it. Most instructions have a
direct older form. The rest need real work: the 256-bit registers have no
older equivalent, so their upper halves are kept in per-thread memory.
Instructions that grow too long to fit in place are moved out to stubs
that jump back afterwards. The function tables Windows uses to unwind the
stack and dispatch exceptions are extended, so that a fault or a C++ throw
inside a moved instruction is handled exactly as it would have been in place.

The driving case is Starfield on a Xeon X5675 (Westmere, SSE4.2, no AVX).
The unmodified game dies four seconds in, and the rewritten one is played
through Steam under Proton. Nothing in the tool is specific to it, though:
the aim is any `/arch:AVX` or `/arch:AVX2` PE, with every VEX instruction
the older CPU can reach rewritten.

## What it does that the alternatives do not

What people do today without it is emulate, or give up.

- **Intel SDE** runs an unmodified AVX program on any x86 CPU by
  instrumenting it as it runs. It is the usual answer, and for games it has
  been reported at around a frame a minute. anti-avx pays the cost of the
  translation once, offline. Profiles of play put the time spent in the
  rewritten code at a few per cent.
- **Trap-and-emulate shims** catch each illegal-instruction fault and
  interpret the one instruction. That costs a kernel round trip per
  instruction executed, and Starfield has about 805,000 VEX sites.
  anti-avx leaves no faults to catch. The only VEX code it leaves in place
  sits behind the program's own CPU checks, which take that path only on a
  processor that can run it.
- **QEMU, FEX-Emu and Box64** translate dynamically, and FEX and Box64 solve
  the same 256-to-2x128 problem for ARM hosts. None targets the x86-to-x86
  case. All of them translate again on every run, and none produces an
  executable that runs without them.
- **Static rewriters such as Egalito, Multiverse and RetroWrite** work on
  ELF and do not lower instruction sets. anti-avx works on Windows PE. It
  rebuilds `.pdata` and the unwind information as it moves code, which is
  what lets Wine's unwinder produce the same eleven-frame call stack
  through a rewritten image as through the original.
- **Recompiling** needs the source, and a game ships without it.

**What it proves rather than assumes.** Each lowering is checked
bit-for-bit, all sixteen registers, against the original instruction
executed under qemu, since this machine cannot run the original itself.
`make check-forms` does that for the whole tool: every AVX and AVX2 form, in
every arrangement of its operands, is rewritten and run, and none may be
left or differ.
Small PEs built by the project itself, one per hazard found, must crash
unmodified and run correctly once rewritten. Programs compiled by gcc and
clang with `-mavx2`, a relocated DLL among them, are rewritten and must
print exactly what their SSE builds print, so the tool is also held to real
compiler output it did not see written. Those programs, and SQLite and
Eigen built for Haswell, have been run on Windows 11 as well as wine;
`make windows-kit` makes a folder that repeats it, exceptions raised
inside rewritten code included, on any Windows machine. Release builds
nobody here compiled -- llama.cpp's MSVC and clang DLLs, Stockfish 17,
rav1e and Leela Chess Zero -- are rewritten and pass the verifier,
which they first did not; they have not been run yet. And random C and C++
programs, over two thousand so far, that pass 256-bit values through calls,
pointers, loops and switches, and throw exceptions between them, are
compiled by clang and gcc, rewritten, and must print what the same source
prints with AVX2 under qemu. A structural verifier re-derives every detour
from the finished image.

**What it does not do.** FMA becomes a multiply and an add, which rounds
twice where the hardware rounds once (421 sites in Starfield). `--fma=exact`
rounds each once, single and double precision, bit for bit as the hardware
does, at the price of a call per element. A Steam executable has to be unpacked with Steamless
first, because its DRM section disassembles as code that is not there.
Only `.text` is rewritten; AVX code in another executable section, which
no game measured has, is named in a warning.
The tool takes the binary as an argument and reads the PE headers, `.pdata`
and relocations, so a game update means a fresh unpack and a rebuild. A new
build can contain shapes of code no earlier one had, and each of those is
new work for the rewriter. A memory fault inside a stub reaches a `__try`
as it would have, but not always a C++ `catch (...)` built with `/EHa` to
take faults, which none of some 100,000 functions measured is; a C++ throw
is not affected. The filter of a `__try` may repair a fault and go on where
it was; a handler given to `AddVectoredExceptionHandler` that does so must
not use 256-bit code, or the program goes on with the handler's upper
halves. A function that hands a 256-bit value to another module in a
register, which none of some 100,000 calls between modules measured does,
hands over its lower half. Legacy SSE faults on a 16-byte memory operand
that is not 16-byte aligned, where VEX did not care, so the rewrite loads
the program's data first wherever it would otherwise name it that way, and
the verifier refuses an image where it does not. The operands left are the
rewrite's own per-thread slots, aligned because the rewrite declares the
alignment in the image's TLS directory, which wine and Windows 11 both
honour. The result is for a CPU without AVX and is not meant to be run on a
newer one: code for AVX-512 and the like is left as it is, the AVX2 code
beside it is not, and a CPU that passes the program's own test for it would
run the mixture. And where the default FMA lowering has one spare register,
its product of two NaNs can carry the other NaN's payload than the
hardware's.

Read [`project.md`](project.md). It is the authoritative record of intent
and wins over the code, and its "Picking this up again" section is written
for someone starting cold.

## What exists

```
anti-avx               binary in, rewritten binary out
project.md             the design, the measurements, and every open question
code-style.md          the style rules

tool/vex_scan.py       the inventory: every VEX site by mnemonic
tool/lower.py          the lowering RULES; `verify` proves they assemble
tool/patch.py          in-place patching, and the encoding primitives
                       everything else uses
tool/detour.py         the rewriter: plan, apply, verify, census, frontier,
                       selftest
tool/pe_image.py       the PE headers, read and written in one place, from
                       pe.situ by way of situ's generated/pe.py
tool/targets.py        branch targets from .reloc, .pdata, .xdata, switch
                       tables and SEH scope tables
tool/whole.py          what SSE has no form for -- gathers, masked moves,
                       per-element shifts -- done on values in memory
tool/stub_check.py     verify's own reading of which vector registers a stub
                       may use for scratch; shares nothing with scratch.py
tool/scalar.py         BMI1, BMI2, LZCNT and MOVBE, which an AVX2 baseline
                       also licenses
tool/outside.py        the code .pdata does not describe
tool/scratch.py        liveness: find_scratch, and `check` proves its claims
tool/lowering_cases.py generates the executable cases from the real rules
tool/pe_build.py       builds AVX PEs so the rewriter has a target it owns
tool/placement.py      where detours land; icache_bench.c what they cost

src/f16c.c             software half-precision conversion, since Westmere
                       has no F16C
src/fmaddsub.c         alternating-lane FMA, src/permil.c, src/permd.c
test/                  the C tests for those, and lowering_test.c, which
                       executes the rewriter's own lowerings
fixture/mingw/         the C++ program, DLL and host `check-mingw` builds
```

## Playing Starfield on a CPU without AVX

1. **Unpack the executable.** Steam's copy is wrapped in SteamStub DRM,
   and the wrapper disassembles as code that is not there. Run
   [Steamless](https://github.com/atom0s/Steamless) on `Starfield.exe`; it
   writes `Starfield.exe.unpacked.exe` beside it. On Windows that is the
   Steamless window. On Linux, Steamless is a .NET program, and Proton's own
   wine with its bundled Mono runs it where a distribution's 64-bit-only
   wine does not:

   ```sh
   PW="$HOME/.steam/steam/steamapps/common/Proton 10.0/files"
   export WINEPREFIX=$HOME/.wine-steamless WINEDEBUG=-all
   export LD_LIBRARY_PATH="$PW/lib64:$PW/lib:$LD_LIBRARY_PATH"
   "$PW/bin/wine" wineboot -i
   mkdir -p "$WINEPREFIX/drive_c/windows/mono"
   cp -r "$PW/share/wine/mono/wine-mono-"* "$WINEPREFIX/drive_c/windows/mono/"
   # Steamless.CLI.exe needs Plugins/Steamless.API.dll copied next to it
   "$PW/bin/wine" Steamless.CLI.exe Starfield.exe
   ```

2. **Rewrite it.** `./anti-avx Starfield.exe.unpacked.exe Starfield-antiavx.exe`
   needs Python 3 and binutils, about a gigabyte free beside the output
   for the listing while it works, and about half an hour, most of it the
   verifier.

3. **Put it beside the game** as `Starfield-antiavx.exe`, next to
   `Starfield.exe`, which stays: the game still has to be started through
   Steam, which checks for itself.

4. **Have Steam start it.** Under Proton, set the launch options to

   ```
   bash -c 'exec "${@/Starfield.exe/Starfield-antiavx.exe}"' -- %command%
   ```

   which is how it is played on the Xeon X5675 this was built on. On
   Windows the equivalent is to keep the original aside and put the
   rewritten one in its place as `Starfield.exe`; that route has not been
   tried.

A game update replaces the executable, so after one, unpack and rewrite
again.

## Rewriting a binary

```sh
./anti-avx Game.exe Game-sse.exe
```

That is the whole of it for a user. It needs Python 3 and binutils, refuses
an image still wrapped in Steam's DRM with a pointer to Steamless, strips a
copy of one that carries a symbol table, makes the listing, rewrites, and
runs the verifier, keeping the output only if it passes. `--keep-work`
keeps the listing and the logs. `--fma=exact` makes an FMA
round once, as the hardware does, where the default multiply and add rounds
twice; it matters where results must be reproducible to the last bit, such
as deterministic physics or a lockstep replay.

```sh
./anti-avx --claim=avx2 Game.exe Game-sse.exe
```

is for a program, or a launcher, that looks at the processor first and
says it needs AVX or AVX2. Rewriting alone leaves that test as it is, so
the program still refuses. With the option every `cpuid` and `xgetbv` in
the file answers for AVX2, and whatever was kept behind the test runs,
rewritten like the rest. It is not the default because a program that
chooses between SSE and AVX2 code by itself is better left to choose SSE.
A program that asks Windows instead (`IsProcessorFeaturePresent`) is not
answered.

```sh
./anti-avx GAME_DIRECTORY OUTPUT_DIRECTORY
```

does that for a whole program: every 64-bit executable and DLL under the
first directory is put to the check described below, and each that needs
rewriting is written to the same place under the second. The first is left
as it was.

```sh
./anti-avx --survey GAME_DIRECTORY
```

lists every 64-bit executable and DLL under a directory by how much VEX
code it carries, most first, which is where to start when it is not
obvious which file crashes. A count is not proof the code runs: a library
may keep its AVX behind its own CPU check.

```sh
./anti-avx --check FILE
```

asks whether one of them needs rewriting at all: it walks the direct calls
from the entry point and the exports and reports what share of the
functions it reaches use VEX. An AVX baseline build such as Starfield is
far above 2%; a game that only dispatches to AVX, and runs on a CPU without
it already, is far below. Exit status 1 means it needs rewriting. It is
evidence rather than proof.

The Makefile drives the same steps one at a time, for working on the tool:

```sh
make detour          # rewrite $(TARGET) into $(BUILD_DIR)
make detour-verify   # the structural invariants, on the result
make census          # reconcile every surviving VEX site to a named cause
make detour-plan     # what would be rewritten, and what is refused, and why
```

`make scan` and everything above need the Steamless-unpacked game binary,
which is **not** in this repository -- it is a copyrighted 102 MB artifact
obtained through Steam, and an input to the project rather than a part of it.
See `project.md`, "The hard parts", for how the unpack is reproduced on Linux.

```sh
make scan                      # objdump + vex_scan into $(BUILD_DIR)
make scan TARGET=other.exe     # any /arch:AVX2 PE, not just the driving case
```

An image that still carries a COFF symbol table -- mingw's output does
unless linked with `-s` -- is refused by these targets with the command that
strips a copy, because objdump then names branch targets by symbol and the
tools would not see them. `anti-avx` strips the copy itself.

The listing is about 0.9 GB and `apply` takes roughly ten minutes on the real
binary. `make clean` removes what it wrote, by name.

## Development

```sh
make check        the gate: style, the lowering proof, and the C tests
make check-pe     the PEs built here, rewritten, under wine
make check-spill  the four ways a stub can get a scratch register
make check-tls    whether the loader gives us per-thread bytes if asked
make check-unwind whether an exception can be dispatched from inside a stub
make check-mingw  gcc and clang -mavx2 builds, a DLL among them, rewritten,
                  against their SSE builds under wine, and single FMA
                  rewritten both ways against fmaf and a multiply and add
make check-claim  a program that refuses to start without AVX2
make check-newer  VEX newer than AVX2, which is left where it is
make check-upper  upper halves cleared before a loop or a call
make check-random random programs passing 256-bit values, against qemu
make check-thrown exceptions through stubs, under each handler there is
make check-blocks every straight run of the game against its rewrite
make check-fma    --fma=exact against the original FMA, run under qemu
make hooks        install the commit-msg hook into .git/hooks
make help         every target
```

The C tests also build and run with
[fmake](https://github.com/funklord/fmake), which needs no build file:

```sh
fmake test        the five C tests
```

The rewriter itself is Python, so that is all fmake has to build here.

`make check` needs no game binary; the others under `check-` need only `wine`.
`make coverage`, `make scratch-check` and the `detour` targets need the binary.
`make coverage` exits non-zero while any VEX site lacks a lowering rule -- it
is a gate rather than a report.

**The machine is part of the method.** This is a Westmere: it cannot execute
the input and can execute the output, so "the original must crash and the
rewritten one must work" is a real experiment rather than a wish. Every
`check-pe` program asserts both halves.

## Copyright

    Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>

Covers this rewriter and its tooling, not the binary it rewrites.
`python3 tool/detour.py --version` prints the same line.
