# shcdbg — Headless Compiler Decision Tracer for Hitachi SHC (via `wibo-dbg`)

`shcdbg` is a headless Linux debugger and compiler-decision tracer built on a patched [`wibo`](https://github.com/decompals/wibo) (`wibo-dbg`) for **Hitachi's SuperH C compiler (SHC)**: the compiler family used to build Sega Dreamcast (Katana SDK), NAOMI and other SuperH games. It ships **SHA-256-keyed profiles for ten SHC releases, from 5.0 Release 26 to 5.1 Release 13**, and a porting kit for adding more.

Instead of guessing why a 1999 closed-source compiler chose `r2` instead of `r3`, spilled an `FR` register, refused a delay slot, hoisted a subexpression, or flushed a literal pool, **`shcdbg` watches the compiler make the decision live** and prints the exact internal state behind it. It runs deterministically on Linux x86-64, with no Windows VM, Wine, or `gdb` required.

---

## Supported SHC versions

`shcdbg.py run --sdk <any SHC dir> --recipe <name>` hashes the phase executable, selects the matching [`profiles/<release>.json`](profiles/), checks the SHA-256, runs the recipe and decodes the events with that release's addresses, guest registers and record offsets.

Every ✅ below was **live-verified** with [`port_profile.py verify`](docs/porting-versions.md#5-verify-live) on [`examples/demo.c`](examples/demo.c) and [`examples/coverage.c`](examples/coverage.c). Verification requires byte-identical final assembly, structurally valid decoded output, and a hit on every breakpoint of the recipe. It also requires agreement with a comparison release on every decoded record and dumped global when both releases compile the source to identical assembly. The evidence is stored in each profile under `recipes.<name>.verification`.

| SHC release | Host build (PE linker) | `registers` | `fp-registers` | `delay-slot` | `pools` | `schedule` | `colouring` | `decision_trace.py` / `explain.py` |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| **5.0r26** | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| **5.0r28** | 4.20 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| 5.0r31 | 4.20 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| 5.0r32 | 4.20 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| **5.1r01** | 4.20 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| 5.1r03 | 4.20 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| 5.1r04 | 6.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| **5.1r08** (Katana R9) | 6.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **5.1r11** | 6.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| **5.1r13** | 6.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| any other release (5.0r10, Saturn SHC, 5.1r32, …) | – | raw | raw | raw | raw | raw | raw | – |

Bold rows are the six releases hosted by [`decompme/compilers`](https://github.com/decompme/compilers/releases/tag/compilers).

* **raw**: `shcdbg.py run`/`replay` with `--break`/`--trace`/`--dump`, phase capture and byte-identical replay work on **every** SHC release, and on any 32-bit Windows compiler that runs under `wibo`. No profile is needed. Only `--recipe` decoding needs one. Very old drivers that reject a baseline option can drop it, e.g. `--drop-flag fpu --drop-flag round` for 5.0r10.
* **`decision_trace.py` and `explain.py`** decode about 120 further SHC 5.1r08 internals (register caches, template matcher, SHCMDL tree dumps, pool planning). They check the SHA-256 and refuse any other release with a pointer to the recipes above.
* The SHCASM scheduler of 5.0r26/5.0r28 is an older design (it schedules `demo.c` differently from 5.0r31+). Its window records are `0xe0` bytes without the 5.0r31+ accumulator field, and the profile's `decoder.schedule` parameters describe that layout. The record layouts of the other recipes also differ between host build families: each profile names its own guest registers, stack slots, strides and field offsets.

```sh
python3 shcdbg.py --list-profiles
```

```text
SHC 5.0r26  Hitachi SHC 5.0 Release 26 (decompme shc-v5.0r26); ported from 5.0r28, PE linker 3.0 build
    SHCGEN  ae13c43552ed79ca  registers, fp-registers
    SHCPEP  b0e84ed65a4b493c  delay-slot
    SHCASM  fd9db55f4f3839be  pools, schedule
    SHCMDL  f4753766fe048f98  colouring
...
SHC 5.1r13  Hitachi SHC 5.1 Release 13 (decompme shc-v5.1r13); ported from 5.1r08 by port_profile.py match
    SHCGEN  98882d4f2019dab1  registers, fp-registers
...
Raw run/replay with --break/--trace/--dump works on every SHC release without a profile.
Add a release: port_profile.py + docs/porting-versions.md.
```

Running a recipe on a release without a profile prints the observed SHA-256, the supported releases, the raw alternatives and the porting commands. The exit status is 2 and no compile is spent.

---

## Why this matters

In byte-matching decompilation of Dreamcast, Saturn, and other legacy console titles, most late-stage time goes into fighting opaque compiler heuristics:
- **Register allocation ties:** why did `SHCGEN` assign `r3` instead of `r2`, or pick `FR1` over `FR3`?
- **Instruction scheduling & delay slots:** why did `SHCASM` issue instruction B before A, or why did `SHCPEP` reject a delay-slot fill?
- **Global colouring, hoisting & CSE (`SHCMDL`):** which priority order did the colourer sort, and was an expression hoisted into a temporary?
- **Literal pools:** what triggered a mid-function pool flush, and at which offset did each constant land?

`shcdbg` turns those black-box guesses into **verifiable, repeatable compiler traces**:
1. **Byte-identical replay verification:** every traced phase replay verifies that its outputs and the final assembly are byte-identical to an untraced run. The instrumentation never alters compiler behaviour.
2. **Ready-made recipes on ten SHC releases:** one command dumps allocator rank tables, FP temporary selections, delay-slot acceptances, scheduler issue choices, literal-pool events and global-colouring commits, decoded with the right offsets for the release you have.
3. **A porting kit for the next release:** `port_profile.py` proposes addresses by matching code against a verified release and then verifies them live ([docs/porting-versions.md](docs/porting-versions.md)).
4. **Reusable `wibo-dbg` engine for *any* Win32 compiler:** software breakpoints, register/memory dumps, single-step tracing and phase-input capture via environment variables.
5. **Built for humans and automated pipelines:** human-readable reports plus structured JSON (`allocator.json`, `fpr.json`, `delays.json`, `pools.json`, `schedule.json`, `colouring.json`) for matching scripts, permuters or AI agents.

*(Built and battle-tested while matching 10,145 functions to 100% byte-identical C in the [Power Stone 2](https://github.com/FrescoFlacko/power-stone-2) Dreamcast decompilation.)*

---

## Prerequisites

- **Linux x86-64**
- **Python 3.10+** (standard library only, zero pip dependencies)
- **Docker** (only once, to build the static `wibo-dbg` binary with upstream `wibo`'s Clang/musl toolchain)
- **One or more Hitachi SHC releases.** These are **not included in this repository**. Supply your own (e.g. Katana SDK R9 = 5.1r08) or fetch them from [`decompme/compilers`](https://github.com/decompme/compilers/releases/tag/compilers):

```sh
for r in 5.0r26 5.0r28 5.1r01 5.1r08 5.1r11 5.1r13; do
  mkdir -p ~/sdk/shc-v$r-dl
  curl -fsSL https://github.com/decompme/compilers/releases/download/compilers/shc-v$r.tar.gz \
    | tar -xz -C ~/sdk/shc-v$r-dl
done
export SDK_PATH="$HOME/sdk/shc-v5.1r08-dl"     # default for --sdk
```

`--sdk` (or `SDK_PATH`) accepts an SHC directory of any layout (`bin/`, `utils/compiler/Shc/bin`, flat) and any file-name case.

---

## Build `wibo-dbg`

`build_wibo.sh` clones upstream `decompals/wibo` at its pinned revision (`74517de90dc92855571c8fb76941b1051bc41d8e`), applies `wibo.patch`, and builds a standalone static binary at `$SHCDBG_ROOT/bin/wibo-dbg` (default `~/.shcdbg/bin/wibo-dbg`):

```sh
./build_wibo.sh
```

Your existing system `wibo` on `PATH` and your SDK directories are never modified. Set `SHCDBG_ROOT=/your/path` to store `wibo-dbg` and run artifacts elsewhere.

---

## Quick start

### 1. Trace register allocation on any supported release (`shcdbg.py run`)

```sh
python3 shcdbg.py run examples/demo.c --sdk ~/sdk/shc-v5.0r26-dl --recipe registers
```

```text
SHC debugger: shcgen.exe

Profile: SHC 5.0r26 (5.0r26.json)

Source SHA-256: 159c7a509694d72a6fcfd6289dbcc4aae7d1511e3e9daa6e945e84af133157e5
Full assembly SHA-256: 79e93fbd4316dcdb60b4c99205b2abec5304ee5acc3e4bcce67d8cc6c7ab01b9
Replay: byte-identical phase outputs
Final assembly identical: True
Captured 207 breakpoint/instruction events.
...
SHC 5.0r26 allocator calls (class 2 beats class 3; first candidate wins ties):
call  1 caller=00428f0c exclude=0011 prefer=0000 previous=r255 -> r3
    r5:6, r6:6, r7:6, r8:6, r9:6, r10:6, r11:6, r12:6, r13:6, r14:6, r3:2, r2:2, r1:2
```

The same command with `--sdk ~/sdk/shc-v5.1r13-dl` (or no `--sdk`, using `SDK_PATH`) selects that release's profile automatically. A recipe implies its phase (`schedule` → `SHCASM`, `colouring` → `SHCMDL`, ...); `--phase` is only needed for raw breakpoints.

### 2. Replay other phases on the same capture (`shcdbg.py replay`)

```sh
python3 shcdbg.py run examples/demo.c --sdk ~/sdk/shc-v5.1r11-dl --out /tmp/demo_run --recipe registers
python3 shcdbg.py replay /tmp/demo_run --recipe fp-registers   # SHCGEN FR temporaries  -> fpr.json
python3 shcdbg.py replay /tmp/demo_run --recipe delay-slot     # SHCPEP acceptances     -> delays.json
python3 shcdbg.py replay /tmp/demo_run --recipe pools          # SHCASM literal pools   -> pools.json
python3 shcdbg.py replay /tmp/demo_run --recipe schedule       # SHCASM issue choices   -> schedule.json
python3 shcdbg.py replay /tmp/demo_run --recipe colouring      # SHCMDL global colouring -> colouring.json
```

Custom breakpoints, memory dumps and bounded single-step traces work on every phase of every release, with or without a profile:

```sh
python3 shcdbg.py replay /tmp/demo_run --phase SHCGEN \
  --break +0x3b26a \
  --trace +0x3b26a:+0x3b28a \
  --dump esp:32 --dump eip:16 \
  --limit 20
```

### 3. Trace high-level SHC 5.1r08 decisions (`decision_trace.py`)

`decision_trace.py` answers the most common SHC 5.1r08 matching questions directly on any C file (it refuses other releases):

| Subcommand | What it traces |
|---|---|
| `cache` | Per-line `FR`/`R` register cache state, exclusion/preference masks, and winning register (`SHCGEN`) |
| `match` | Code-generation instruction template matches (`SHCGEN`) |
| `nodes` | Global register-colouring priority & quicksort tie-break ordinals (`SHCMDL`) |
| `hoist` | Middle-end hoisted `glbx_cnt` temporaries and tail-call markings (`SHCMDL`) |
| `order` | Subexpression evaluation order and assignment-hint propagation (`SHCGEN`) |
| `place` | Initialiser placement and cross-jump merge movement (`SHCMDL`) |

```sh
SDK_PATH=~/sdk/shc-v5.1r08-dl python3 decision_trace.py cache examples/demo.c
```

```text
L18   FR select  excl=00f0 pref=0001  cache: (FR empty) | (R empty)
       -> FR0
L18   FR select  excl=00f1 pref=000e  cache: (FR empty) | (R empty)
       -> FR3
L18   cache constant 3f000000 in reg id 16
L19   FR select  excl=00f8 pref=000f  cache: (FR empty) | (R empty)
       -> FR2
```

```sh
SDK_PATH=~/sdk/shc-v5.1r08-dl python3 decision_trace.py hoist examples/demo.c
```

```text
glbx_cnt temporaries (function, temp, expression, first source line, uses):
  integrate_body           tmp-1  qualify(aster(b))                                line 18   uses 2
calls marked tail by SHCMDL (function, line): none
```

### 4. Deterministic explanations (`explain.py`, SHC 5.1r08)

`explain.py` combines multi-phase `wibo-dbg` traces (`SHCGEN`, `SHCASM`, `SHCPEP`, `SHCMDL`) with an aligned diff report (`--diagnosis diagnosis.json`) to emit structured JSONL or text explanations for the first byte divergence. See [`docs/explain-map.md`](docs/explain-map.md) for the schemas and the internal address map.

---

## Porting to another SHC release

```sh
# propose addresses by matching against a verified release of the same host build family
python3 port_profile.py match ~/sdk/shc-v5.1r32-dl --reference profiles/5.1r13.json \
    --reference-sdk ~/sdk/shc-v5.1r13-dl --release 5.1r32 --out /tmp/5.1r32.json
# run every recipe live and check it; --write records the evidence
python3 port_profile.py verify /tmp/5.1r32.json --sdk ~/sdk/shc-v5.1r32-dl \
    --compare-sdk ~/sdk/shc-v5.1r13-dl --compare-profile profiles/5.1r13.json --write
cp /tmp/5.1r32.json profiles/5.1r32.json
```

[`docs/porting-versions.md`](docs/porting-versions.md) is the step-by-step guide, covering cross-family ports (how 5.1r01 and 5.0r28 were anchored by hand), decoder parameters, coverage sources and the verification rules.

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

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

Unit tests cover the wrapper, profile schema and SHA-256 uniqueness, SHA-256 selection and the unsupported-release message, decoder value locations, the event/dump decoders and the quicksort colouring model. They need no SDK. Live tests run when the compilers are present:

* `tests/test_profiles.py` verifies every profile live against each installed `$SHC_SDK_ROOT/shc-v<release>-dl` (default `~/sdk`). Releases that aren't installed are skipped.
* The 5.1r08 decision-tracer tests use `SDK_PATH`.
* All live tests need `$SHCDBG_ROOT/bin/wibo-dbg` and skip without it.

---

## Repository layout

| Path | What |
|---|---|
| [`wibo.patch`](wibo.patch), [`build_wibo.sh`](build_wibo.sh) | In-process x86 debugger patch on pinned upstream `wibo` + static Linux builder |
| [`shcdbg.py`](shcdbg.py) | CLI for phase capture, deterministic replay, profile-selected recipes (`--list-profiles`) and custom breakpoints/traces |
| [`profiles/`](profiles/), [`profiles.py`](profiles.py) | One SHA-256-pinned JSON profile per SHC release (symbols, decoder parameters, recipes, live evidence) and their loader/validator |
| [`port_profile.py`](port_profile.py) | Porting kit: `match` (candidate addresses from a verified release) and `verify` (live checks, evidence) |
| [`decode.py`](decode.py) | Profile-driven decoders for allocator, FR, scheduler, delay-slot, literal-pool and colouring events |
| [`decision_trace.py`](decision_trace.py) | High-level SHC 5.1r08 decision tracers (`cache`, `match`, `nodes`, `hoist`, `order`, `place`) |
| [`explain.py`](explain.py) | Multi-phase deterministic divergence explanation engine (SHC 5.1r08) |
| [`internals.json`](internals.json), [`decisions.json`](decisions.json) | Hash-pinned SHC 5.1r08 module map and the original recipe table (kept as a fallback map) |
| [`docs/porting-versions.md`](docs/porting-versions.md) | How to port the recipes to a new SHC release |
| [`docs/internals-and-recipes.md`](docs/internals-and-recipes.md) | Event formats, recipes, validation and internal notes |
| [`docs/explain-map.md`](docs/explain-map.md) | Internal SHC 5.1r08 probe map used by `explain.py` |
| [`examples/demo.c`](examples/demo.c), [`examples/coverage.c`](examples/coverage.c) | Synthetic sources: the demo, and the companion that reaches every remaining recipe breakpoint |
| [`tests/`](tests/) | Unit and live-compiler test suites |

---

## Credits

- **[decompals/wibo](https://github.com/decompals/wibo)**: the lightweight Win32 runner that `wibo-dbg` patches (MIT notice preserved in [`LICENSE.wibo`](LICENSE.wibo)).
- **[decomp.me](https://decomp.me)**: maintains the [`decompme/compilers`](https://github.com/decompme/compilers) archive hosting the Hitachi SHC releases.
- **[reshaped](https://github.com/reshaped)**: [`sonic-adventure`](https://github.com/reshaped/sonic-adventure) and [`sonic-adventure-2`](https://github.com/reshaped/sonic-adventure-2), which helped shape our Dreamcast SHC decompilation workflow.

## License

Released under the [MIT License](LICENSE). Contains no Hitachi SHC binaries, Sega SDK files, or copyrighted game assets.
