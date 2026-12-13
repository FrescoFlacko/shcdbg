# shcdbg — Headless Compiler Decision Tracer for Hitachi SHC (via `wibo-dbg`)

`shcdbg` is a headless Linux debugger and compiler-decision tracer built on a patched [`wibo`](https://github.com/decompals/wibo) (`wibo-dbg`) for **Hitachi's SuperH C compiler (SHC 5.1 Release 08)** — the compiler used to build Sega Dreamcast (Katana SDK) and NAOMI games.

Instead of guessing why a 1999 closed-source compiler chose `r2` instead of `r3`, spilled an `FR` register, refused a delay slot, hoisted a subexpression, or flushed a literal pool, **`shcdbg` watches the compiler make the decision live** and prints the exact internal state behind it — deterministically, on Linux x86-64, with no Windows VM, Wine, or `gdb` required.

---

## Why this matters (and what value it brings)

In byte-matching decompilation of Dreamcast, Saturn, and other legacy console titles, 80% of the late-stage wall time goes into fighting opaque compiler heuristics:
- **Register allocation ties:** Why did `SHCGEN` assign `r3` instead of `r2`, or pick `FR1` over `FR3`?
- **Instruction scheduling & delay slots:** Why did `SHCASM` issue instruction B before A, or why did `SHCPEP` reject a delay-slot fill?
- **Expression hoisting & CSE (`SHCMDL`):** Did the middle-end hoist an expression into a temporary (`glbx_cnt`), or mark a call as a tail call?
- **Literal pools & placement:** What triggered a mid-function literal pool emission, and where did `SHCGEN` place callee/constant initialisers?

`shcdbg` turns those black-box guesses into **verifiable, repeatable compiler traces**:
1. **Byte-identical replay verification:** Every traced phase replay verifies that its outputs and final `.src` assembly are **byte-identical** to an untraced run — the instrumentation never alters compiler behaviour.
2. **Ready-made SHC 5.1r08 recipes & decision tracers:** One command dumps register allocator rank tables, FP register cache contents, instruction-selection templates, colouring ordinals, `SHCMDL` hoisting/tail-call decisions, delay-slot acceptances, scheduler priority queues, and literal-pool events.
3. **Reusable `wibo-dbg` engine for *any* Win32 compiler:** The underlying `wibo.patch` is generic — any 32-bit Windows compiler that runs under `wibo` (other SHC releases, MWCC, MSVC, etc.) can be traced with software breakpoints, register/memory dumps, single-step tracing, and phase-input capture via environment variables.
4. **Built for both humans and automated matching pipelines:** Emits both human-readable reports and structured JSON/JSONL so matching scripts, permuters, or AI agents can inspect compiler decisions directly instead of burning compiles on blind edits.

*(Built and battle-tested while matching 10,145 functions to 100% byte-identical C in the [Power Stone 2](https://github.com/FrescoFlacko/power-stone-2) Dreamcast decompilation.)*

---

## Prerequisites

- **Linux x86-64**
- **Python 3.10+** (standard library only — zero pip dependencies)
- **Docker** (only once, to build the static `wibo-dbg` binary with upstream `wibo`'s Clang/musl toolchain)
- **Hitachi SHC 5.1 Release 08** (`SHC.EXE`, `SHCGEN.EXE`, `SHCPEP.EXE`, `SHCASM.EXE`, `SHCMDL.EXE`, etc.) — **not included in this repository**. Supply your own Katana SDK R9 or fetch the compiler release from [`decompme/compilers`](https://github.com/decompme/compilers/releases/tag/compilers):

```sh
mkdir -p ~/sdk/shc-v5.1r08-dl
curl -fsSL https://github.com/decompme/compilers/releases/download/compilers/shc-v5.1r08.tar.gz \
  | tar -xz -C ~/sdk/shc-v5.1r08-dl
export SDK_PATH="$HOME/sdk/shc-v5.1r08-dl"
```

---

## Build `wibo-dbg`

`build_wibo.sh` clones upstream `decompals/wibo` at its pinned revision (`74517de90dc92855571c8fb76941b1051bc41d8e`), applies `wibo.patch`, and builds a standalone static binary at `$SHCDBG_ROOT/bin/wibo-dbg` (default `~/.shcdbg/bin/wibo-dbg`):

```sh
./build_wibo.sh
```

Your existing system `wibo` on `PATH` and your SDK directory are never modified. Set `SHCDBG_ROOT=/your/path` if you want to store `wibo-dbg` and run artifacts elsewhere.

---

## Quick start

### 1. Trace SHC register allocation (`shcdbg.py run`)

Capture a compile of any C file and replay `SHCGEN.EXE` with the built-in `registers` recipe:

```sh
python3 shcdbg.py run examples/demo.c --recipe registers
```

Example output on `examples/demo.c`:

```text
SHC debugger: SHCGEN.EXE

Source SHA-256: 159c7a509694d72a6fcfd6289dbcc4aae7d1511e3e9daa6e945e84af133157e5
Full assembly SHA-256: 64001ca88a82ed77926c4302bf0cda21e1ddae0655164e46d91053e0a579b458
Replay: byte-identical phase outputs
Final assembly identical: True
Captured 207 breakpoint/instruction events.

Release08 allocator calls (class 2 beats class 3; first candidate wins ties):
call  1 caller=004120e4 exclude=0011 prefer=0000 previous=r255 -> r3
    r5:6, r6:6, r7:6, r8:6, r9:6, r10:6, r11:6, r12:6, r13:6, r14:6, r3:2, r2:2, r1:2
call  2 caller=004118b1 exclude=fff0 prefer=0001 previous=r255 -> r0
    r0:0
```

### 2. Replay another compiler phase on the same capture (`shcdbg.py replay`)

Once captured into a run directory (e.g. `--out /tmp/demo_run`), replay any SHC phase (`SHCPRM`, `SHCFRT`, `SHCMDL`, `SHCGEN`, `SHCPEP`, `SHCASM`, `SHCTIL`) with another recipe or custom breakpoints:

```sh
python3 shcdbg.py run examples/demo.c --out /tmp/demo_run --recipe registers
python3 shcdbg.py replay /tmp/demo_run --phase SHCASM --recipe schedule
python3 shcdbg.py replay /tmp/demo_run --phase SHCPEP --recipe delay-slot
python3 shcdbg.py replay /tmp/demo_run --phase SHCASM --recipe pools
```

Custom breakpoints, memory dumps, and bounded single-step traces also work on any phase:

```sh
python3 shcdbg.py replay /tmp/demo_run --phase SHCGEN \
  --break +0x3b26a \
  --trace +0x3b26a:+0x3b28a \
  --dump esp:32 --dump eip:16 \
  --limit 20
```

### 3. Trace high-level compiler decisions (`decision_trace.py`)

`decision_trace.py` answers the six most common SHC 5.1r08 matching questions directly on any C file:

| Subcommand | What it traces |
|---|---|
| `cache` | Per-line `FR`/`R` register cache state, exclusion/preference masks, and winning register (`SHCGEN`) |
| `template` | Code-generation instruction template matches (`SHCGEN`) |
| `ordinal` | Global register-colouring priority & quicksort tie-break ordinals (`SHCMDL`) |
| `hoist` | Middle-end hoisted `glbx_cnt` temporaries and tail-call markings (`SHCMDL`) |
| `order` | Subexpression evaluation order and assignment-hint propagation (`SHCGEN`) |
| `place` | Initialiser placement and cross-jump merge movement (`SHCMDL`/`SHCGEN`) |

Example:

```sh
python3 decision_trace.py cache examples/demo.c
```

```text
L18   FR select  excl=00f0 pref=0001  cache: (FR empty) | (R empty)
       -> FR0
L18   FR select  excl=00f1 pref=000e  cache: (FR empty) | (R empty)
       -> FR3
L18   cache constant 3f000000 in reg id 16
L19   FR select  excl=00f8 pref=000f  cache: (FR empty) | (R empty)
       -> FR2
L19   cache constant 411cf5c3 in reg id 18
L19   FR select  excl=00f8 pref=000f  cache: FR2=#411cf5c3@6 | (R empty)
       -> FR1
```

```sh
python3 decision_trace.py hoist examples/demo.c
```

```text
glbx_cnt temporaries (function, temp, expression, first source line, uses):
  integrate_body           tmp-1  qualify(aster(b))                                line 18   uses 2
calls marked tail by SHCMDL (function, line): none
```

### 4. Deterministic explanations (`explain.py`)

`explain.py` combines multi-phase `wibo-dbg` traces (`SHCGEN`, `SHCASM`, `SHCPEP`, `SHCMDL`) with an aligned diff report (`--diagnosis diagnosis.json`) to emit structured JSONL or text explanations for the first byte divergence (register selection rank tables, FP colouring misses, pool flush anchors, delay-slot rejections, and schedule ordering). See [`docs/explain-map.md`](docs/explain-map.md) for the exact schemas and internal address map.

---

## Using `wibo-dbg` with other Win32 compilers

The `wibo.patch` debugger engine is **not tied to SHC**. Any 32-bit Windows CLI compiler that runs under `wibo` can be instrumented directly through environment variables:

| Environment variable | Effect |
|---|---|
| `WIBODBG_MODULE` | Basename of the target PE module to instrument (e.g. `SHCGEN.EXE`, `mwcceppc.exe`) |
| `WIBODBG_BREAK` | Comma-separated virtual addresses or module-relative `+0xRVA` breakpoints |
| `WIBODBG_TRACE` | Bounded single-step range `start:end` |
| `WIBODBG_DUMP` | Memory dumps on each event (e.g. `esp:32`, `eip:16`, `0x00450000:64`) |
| `WIBODBG_CAPTURE` | Directory to snapshot child-process phase inputs before execution |
| `WIBODBG_LOG` | Output path for structured JSONL events |
| `WIBODBG_LIMIT` | Maximum event budget before cleanly detaching |

When none of the `WIBODBG_*` variables are set, `wibo-dbg` behaves identically to upstream `wibo`.

---

## Running tests

Unit tests cover the wrapper, event/dump decoders, quicksort colouring model, and live SHC 5.1r08 compiler checks (live compiler tests automatically skip if `SDK_PATH` or `wibo-dbg` is not present):

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

---

## Repository layout

| Path | What |
|---|---|
| [`wibo.patch`](wibo.patch), [`build_wibo.sh`](build_wibo.sh) | In-process x86 debugger patch on pinned upstream `wibo` + static Linux builder |
| [`shcdbg.py`](shcdbg.py) | CLI for phase capture, deterministic replay, recipes, and custom breakpoints/traces |
| [`decode.py`](decode.py) | Decoders for SHC 5.1r08 allocator, FPR, scheduler, delay-slot, and literal-pool events |
| [`decision_trace.py`](decision_trace.py) | High-level SHC 5.1r08 decision tracers (`cache`, `template`, `ordinal`, `hoist`, `order`, `place`) |
| [`explain.py`](explain.py) | Multi-phase deterministic divergence explanation engine |
| [`internals.json`](internals.json), [`decisions.json`](decisions.json) | Hash-pinned SHC 5.1r08 module metadata and decision-point tables (no binaries) |
| [`docs/internals-and-recipes.md`](docs/internals-and-recipes.md) | Full reference for event formats, recipes, validation, and internal notes |
| [`docs/explain-map.md`](docs/explain-map.md) | Internal SHC 5.1r08 probe map used by `explain.py` |
| [`examples/demo.c`](examples/demo.c) | Self-contained synthetic C example for trying `shcdbg` and `decision_trace.py` |
| [`tests/`](tests/) | Unit and live-compiler test suites |

---

## Credits

- **[decompals/wibo](https://github.com/decompals/wibo)** — the lightweight Win32 runner that `wibo-dbg` patches (MIT notice preserved in [`LICENSE.wibo`](LICENSE.wibo)).
- **[decomp.me](https://decomp.me)** — maintains the [`decompme/compilers`](https://github.com/decompme/compilers) archive hosting the Hitachi SHC releases.
- **[reshaped](https://github.com/reshaped)** — [`sonic-adventure`](https://github.com/reshaped/sonic-adventure) and [`sonic-adventure-2`](https://github.com/reshaped/sonic-adventure-2), which helped shape our Dreamcast SHC decompilation workflow.

## License

Released under the [MIT License](LICENSE). Contains no Hitachi SHC binaries, Sega SDK files, or copyrighted game assets.
