# Watching SHC on Linux

`shcdbg.py` captures an SHC driver's phase commands and inputs, replays a
chosen phase under a separate `wibo-dbg`, and reports x86 breakpoints, SH-4
register-allocation decisions, FR temporaries, scheduling selections, delay-slot
acceptance stores, literal-pool emission and SHCMDL global colouring. No gdb or
system installation is needed. The existing `wibo` on `PATH` and the SDK are
unchanged.

Recipes are selected from `profiles/<release>.json` by the SHA-256 of the replayed
phase executable; ten releases (5.0r26 to 5.1r13) are profiled. The phase-level
observations below are from 5.1r08 (whose static map is `internals.json`).
Other releases use the same recipes at their own addresses. See the README's
support matrix and [porting-versions.md](porting-versions.md).

## Build

```sh
bash build_wibo.sh
```

The installed binary is `$SHCDBG_ROOT/bin/wibo-dbg` (`SHCDBG_ROOT` defaults to `~/.shcdbg`). Source is a Git
clone at `$SHCDBG_ROOT/wibo`, branch `work/shcdbg`, based on upstream
`74517de90dc92855571c8fb76941b1051bc41d8e`. The debugger commit is `68ed8d1`.
`wibo.patch` reproduces that commit on the pinned upstream revision. The build
script preserves an existing checkout and uses upstream's Docker dependencies
stage with its static x86-64 Clang/musl toolchain. It disables LTO, liburing and
MinGW fixture builds. Neither host cmake nor 32-bit libc is required. Set
`SHCDBG_ROOT` and `SHCDBG_BUILD_IMAGE` to relocate the build; pass `--wibo` when
running a relocated binary. Allow roughly 3 GiB including the Docker image.
Docker's Alpine tag and downloaded tools can change; the wibo and mimalloc
source revisions are pinned, but this is not a hermetic toolchain image.

Wibo's MIT notice is preserved in the fork and in `LICENSE.wibo`, also installed
beside the binary. SHC binaries and proprietary intermediate files are not
included in this repository.

## Run and replay

```sh
python3 shcdbg.py run examples/demo.c \
  --phase SHCGEN --recipe registers

python3 shcdbg.py run path/to/candidate.c \
  --unit-header '/* @unit 0c2f92c0-0c2f9360 @fill 00 -extra=a=400 */' \
  --phase SHCGEN --break 0x413f60,0x41412a \
  --dump esp:64 --dump 0x468178:32

python3 shcdbg.py replay /absolute/path/to/run \
  --phase SHCASM --recipe schedule
python3 shcdbg.py replay /absolute/path/to/run \
  --phase SHCPEP --recipe delay-slot
python3 shcdbg.py replay /absolute/path/to/run \
  --phase SHCASM --recipe pools

python3 shcdbg.py replay /absolute/path/to/run \
  --phase SHCASM --point sh4_schedule_window --limit 20
```

A first-line `@unit` header is consumed automatically. Layout annotations
`@unit`, `@data`, `@fill`, `@poolalign` are omitted from compiler flags; other
flags override baseline options by key. Compilation uses the same SH4/single
FPU/size/optimization settings as the repository. `-object=output.s` is always
relative, avoiding SHC's rejection of hyphens in object paths. Headers in the
source directory are read through a private `include` symlink; keep those
headers immutable while capturing/replaying. External headers are not archived
or individually hashed by this tool. The demonstration is standalone C.

Default runs are retained under `$SHCDBG_ROOT/runs/`; `--out` selects
a **new** directory. Run in a fresh output directory:

```sh
python3 "$PWD/shcdbg.py" run \
  "$PWD/examples/demo.c" --recipe registers
```

Every run contains `manifest.json` with compiler/input hashes, the exact phase
command lines and observed exit codes; immutable `capture/` inputs;
`baseline.s`; `replay.s`; `replay_comparison.json`; raw JSON-lines logs;
`debug_config.json`; and `report.txt`. Recipes also produce `allocator.json`,
`schedule.json`, `delays.json` or `pools.json`. Replaying overwrites the prior
replay report/log/decoded results. Save them before selecting another recipe.
A per-run lock prevents concurrent replays. Do not move a retained run: `.cmn`
files embed absolute paths, and replay deliberately restores those original
paths inside that run's private `work/` directory.

The actual observed phase chain is SHCPRM, SHCFRT, SHCMDL, SHCGEN, SHCPEP,
SHCASM, SHCTIL. SHC.EXE's CreateProcess/CRT spawn path reaches wibo's
`spawnWithCommandLine`/`spawnWithArgv` and re-executes `/proc/self/exe`.
Each phase receives one parameter file: `.prm`, `.cmn` or `.til`. The loader
hook records the exact Windows command line, argv, cwd and `SHC_LIB`, `SHC_INC`,
`SHC_TMP`, then copies cwd regular files and current SHC_TMP files **before the
phase starts**. SDK paths are only read. Each snapshot is limited to 64 MiB,
16 MiB per file. The driver removes intermediates normally; snapshots survive.

Release08's seven phases return **1 on success**, while SHC.EXE returns 0.
The wrapper requires the exit code recorded in the successful complete driver
run; it does not globally accept failures as success. It compares changed
phase outputs with the next phase's input snapshot, excluding `.cmn` (serialized
heap addresses relocate) and `.til` (driver-created control data). It then
replays the remaining phases and requires final assembly identity. Missing
control files are supplied from the next snapshot, preserving all outputs
already produced. This validates observational replay of these saved inputs;
it does not reproduce arbitrary driver transformations for hypothetical edits
to intermediate files. SHCTIL has no next phase, so only final assembly and its
recorded exit status are checked. SHCPREP/SHCPP were not invoked by this C case;
selection fails explicitly when a requested phase was not captured.

## Breakpoints and tracing

Addresses are **x86 PCs in the compiler**, not SH-4 game addresses. An absolute
VA such as `0x413f60` is rebased from the PE preferred base. `+0x13f60` means
RVA. Supply instruction boundaries. The module name is case-insensitive.

`--dump` accepts `EXPRESSION:LENGTH` (repeatable). Expressions include x86
registers, integer addresses, addition/subtraction and nested 32-bit pointer
reads: `esi:28`, `eip:16`, `[esp+4]:64`, `[[esp+0x68]+0x28]:144`.
Lengths cap at 4096 bytes per dump. Unreadable memory has an empty/short `hex`;
it does not crash the guest. A failed pointer dereference resolves to address
zero. Unused entry-specific dumps may therefore be unreadable at other PCs.

```sh
python3 shcdbg.py replay /absolute/path/to/run --phase SHCGEN \
  --break +0x3b26a --trace +0x3b26a:+0x3b28a --dump eip:16 --limit 10
```

`--trace START:END` plants a breakpoint at START, then single-steps while the PC
is in the half-open range. Leaving the range, including a call to a helper
outside it, ends stepping until START or another configured breakpoint is
reached. The limit bounds the total break/instruction events; reaching it
restores every patched byte and resumes without tracing. A `limit` event makes
truncation explicit. There is no unbounded whole-compiler instruction trace.

The built-in supervisor forks before wibo starts threads, uses
`PTRACE_TRACEME`, and receives the loaded PE base over a private pipe. It patches
INT3 into the child's private mapped image, captures registers/memory, restores
the original byte, single-steps it and rearms. SDK files are never patched.
`PTRACE_O_EXITKILL` kills the tracee if the supervisor dies. The Python launcher
also kills its owned process group on a 120-second timeout/interruption.
No debugger process, ptrace operation or snapshot is created without debug
environment settings; the no-debug path was compared against installed wibo.

Direct facility settings:

| Environment variable | Meaning |
| --- | --- |
| `WIBODBG_LOG` | Absolute JSONL path; enables module/exit recording |
| `WIBODBG_CAPTURE` | Snapshot root; use an isolated cwd and SHC_TMP |
| `WIBODBG_MODULE` | Target main PE basename, e.g. `SHCGEN` |
| `WIBODBG_BREAK` | Comma-separated VA / +RVA breakpoints |
| `WIBODBG_DUMP` | Comma-separated expression:length captures |
| `WIBODBG_TRACE` | Start:end instruction range |
| `WIBODBG_LIMIT` | Maximum break/instruction events, default 10000 |

A debugger supervisor reports signals faithfully, except its own SIGSTOP
handshake. Existing INT3 instructions are rejected. Only Linux x86-64 and the
single guest execution thread are supported; loaded DLL breakpoints, hardware
watchpoints, a remote gdb stub, concurrent guest threads and guest exception
handling are not implemented. Seccomp/ptrace restrictions can prevent use;
errors fail explicitly. Kernel32's process-exit hook only records the exit and
preserves the original implementation.

## Event format

Each line is a JSON object. All addresses/register values are unsigned decimal
numbers; reports format addresses as hex. `pid` identifies the guest process.

* `module`: module/path, actual `base`, `preferred`, `size`, exact
  `command_line`, `argv`, `cwd`, the three SHC environment settings, snapshot.
* `phase_exit`: exit status requested by the guest; used to establish replay's
  expected status. `exit` additionally records the supervisor-observed status.
* `armed`: target module and number of unique breakpoints.
* `break` / `instruction`: module, actual `pc`, preferred-image `va`, sequence,
  x86 `registers` (`eax` through `edi`, `ebp`, `esp`, `eip`, `eflags`), 128-byte
  `stack`, requested `dumps`, and 16-byte `code`. Each memory record has
  `address`, `requested`, and little-endian byte `hex`. Capture is **before** the
  instruction executes; breakpoint `pc` is rewound to the original instruction.
* `signal`: forwarded Linux signal number. `limit`: event budget exhausted.

## Decision points and maps

`internals.json` is a snapshot of the concurrently produced Release08 map
(`$SHCDBG_ROOT/map/shc-r08-map.json`), with module hashes, state
layouts, confidence and unresolved questions. Original map SHA-256:
`30eb6f3d54ada92023b833a471890303f309c1892b5c4fa0ad289ed7d7e7f61c`.
The explanation integration refreshes that snapshot from the supplied map, SHA-256
`5a522835256470b46885e075a79756926c33d3d26e45caa92e6e55d210a44e04`,
adding state layouts, opcode signatures and the scheduler comparator notes.
Its static confidence labels are preserved; our dynamic evidence is separate.
Use `--point NAME --map /path/to/shc-r08-map.json` to break at any named entry,
or command-line addresses for new discoveries. The release profiles
(`profiles/*.json`) supply the multi-point recipes. A recipe or automatic
decoder runs only on a phase executable whose SHA-256 a profile pins; each
profile records the live evidence of what was hit. `decisions.json` (the
original 5.1r08 recipe table) remains as a fallback map and for `--map`. These
are analyst names, not recovered compiler symbols. `004104b1` (the a400
conditional-candidate rejection) was found statically and is not reached by the
example sources, so it is not part of the profiled `delay-slot` recipe; break on
it manually.

| Phase / VA | Observation |
| --- | --- |
| SHCGEN `00413f60` | Temporary GPR selector; stack arguments are exclusion mask, preferred mask, order selector |
| SHCGEN `00414061` | Candidate class in AX, register index in ESI |
| SHCGEN `0041412a` | Winning register in BX |
| SHCGEN `0040fad5` | Writes BL to instruction-template register slot `[ECX+EAX]` |
| SHCPEP `0040fab0` / `00410980` | Backward / forward delay candidate analysis |
| SHCPEP `004104b1` / `004104c0` | a400 conditional-candidate rejection / acceptance flag store |
| SHCASM `0041dc89` / `0041de0d` | First / second SH4 issue selection; recipe decodes window metadata |
| SHCASM `0040c4fe` | Calls pool writer after pool-after flag and nonempty-list checks |
| SHCASM `00409870` / `00409b40` | Flush pool / emit value, expression and width |

See [the worked example](../examples/demo.c) for the r2/r3 cause and
verified scheduling/delay/pool observations. The tool exposes decisions; it
does not recover historical C or establish candidate equivalence/matching.
The example remains a cost-3 diagnostic source outside the game build.

## Validation

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 port_profile.py verify profiles/5.1r08.json --sdk ~/sdk/shc-v5.1r08-dl
```

The unit tests cover flag handling, input integrity, private restoration,
phase selection/status, environment isolation, profile schema and SHA-256
selection, decoder value locations and decoded observations.
`tests/test_profiles.py` additionally replays every recipe of every profile
against each installed `$SHC_SDK_ROOT/shc-v<release>-dl`, live, with the same
checks as `port_profile.py verify` (byte-identical assembly, valid decoded
output, every breakpoint hit).

## Deterministic explanations

```sh
export SDK_PATH=~/sdk/shc-v5.1r08-dl   # explain.py and decision_trace.py require SHC 5.1r08
python3 explain.py examples/demo.c
python3 explain.py path/to/job --candidate best.c --format jsonl
python3 explain.py candidate.c --diagnosis path/to/diagnosis.json --format jsonl
python3 explain.py stats
```

`explain.py` captures/replays the four existing recipes with the hash-pinned
Release08 map. It adds the probes documented in [docs/explain-map.md](explain-map.md):
final emitter output positions/source lines, current tree source location,
literal first discovery and mapped pool-planning predicates. Its compiler
snapshots are private and removed after the run; no compiler policy is patched.
The map SHA-256, probe documentation hash, candidate/header input hashes, phase,
static map confidence and observed sequence accompany the evidence. Supplied
`diagnosis.json` must bind the same candidate hash. A truncated trace is a failure.

`--format jsonl` emits schema-1 objects with `type` equal to `register`,
`fpu_register`, `global_colouring`, `schedule`, `delay_slot`, `pool`, or
`first_difference`. `fpu_register` is the FR counterpart of `register` (SHCGEN
`temporary_fpr_select`); `global_colouring` is one SHCMDL function's priority sort,
equal-priority ties, colour commits and the hoisted constants held in a different
callee-saved register than the original's, with the competing node and the tie-break
order ([probes and verification](explain-map.md#fr-temporaries-and-shcmdl-global-colouring-toolfix5-2026-11-15)). Every decision includes
`phase`, `decision`, and `outputs` (aligned candidate/original listing rows and
the association evidence, or an empty list). Register records have observed
`candidates` with rank/reason codes, exclusion masks, `chosen`, `needed`,
`history_decision`, `source_line`, and a structured `flip`. The final
`first_difference.decision` embeds the uniquely associated record, or is
`"unknown"`. Text output puts that explanation first, then a fixed layout for
the decisions that explanation depends on, followed by a count of omitted
records. `--all` keeps the complete text listing; JSONL always contains all
records. Briefs and `try_candidate.py --explain` use the same trimmed form.
Register fields in text consistently use names such as R2 and R3.

The example's first explanation is:

```text
first difference 0c2f932e: candidate MOV.B @R4,R2 / original MOV.B @R4,R3
cost=3 (body 3, pool 0)
register decision 22 (SHCGEN, C line 29: if ((*flag & 0x40) != 0) return 1;)
  chose R2, original needs R3
  ranks   R3=3 [recent: decision 21, line 26 chose R3]  R2=2  R1=2  R0=3 [avoid]
  excluded R4 [excluded:mask] R5 [excluded:mask] R6 [excluded:mask]
  rule    lowest rank wins; ties go to the higher register
  flip    R3 wins if it is not 'recent': decision 21 must pick another register
register decision 21 phase=SHCGEN line=26 chosen=R3 needed=R3 ranks ...
217 remaining records (use --all to show them)
```

The current tree global reports line 26 for decision 21 (the preceding flag
update); it does not establish the following return on line 27 as its source.
An exclusion mask proves exclusion; its individual bits are not automatically
labeled live. Rank-1/4/5 ties use cached age, rather than always descending
register number. `flip` replays that comparator before stating a sufficient
change to the immediate input. It does not claim that a particular C edit will
make that input change.

Missing evidence is the literal `"unknown"`. In particular, the map does not
recover all global allocation/coalescing/spill choices (global colouring records
cover hoisted integer constants only; variables and FP nodes are listed with their
priorities but not compared with the original), complete scheduler
readiness/alias/latency/pairing rules, every forward delay candidate or rejection,
or symbolic literal equality. A schedule record exposes the unissued priority
queue and the picked instruction's known acceptance gate; the complete ready
set and the original's internal index stay unknown. Pool planning records show
range comparisons and branch-around insertion separately from actual flushes;
planner reservations join final flushes only through a unique preserved IR
source tag/file/line/opcode, including known pseudo-return lowering. Ambiguous
joins and an independent size trigger remain unknown. End-of-section placement
is observed from the linked listing and labeled as such, not recovered historical
compiler state. Range counterfactuals describe the captured estimated span and
reservation only; the carried-distance sentinel 0x400 suppresses that advice.
A shifted entry's placement constraint is conditional on unchanged order/padding,
not a sufficient C edit. First discovery of symbolic pool entries with unequal expression
pointers cannot be equated by value alone. Unmapped or ambiguous instruction
associations remain unknown, including repeated emitted IR identities.

Hoisted moves can share the source tag/opcode/file/line key. Scheduler records
may refine an otherwise ambiguous key with the two captured operand identities
and transfer width, only within the same SHCASM capture that supplied the final
emitter records. Exactly one matching emission is required; missing identities,
width disagreements and duplicates remain unknown. These pointers are opaque
identities, never operand values, and are not compared with SHCPEP delay records
or across runs. [Focused reproduction](explain-map.md).

For exactly equal PC-displacement-normalized instruction sequences, instruction
associations use that sequence and the explanation focuses the actual first
differing image byte. Raw-word matching can otherwise invent an earlier gap by
matching a displaced load with an unrelated later word. Data/pool associations
retain raw alignment; data-only differences remain visible. Changed instruction
bodies keep the ordinary alignment. This changes neither scoring nor acceptance.
[Pool-focus reproduction](explain-map.md).

### Shared experiment log

Briefs, `--explain` requests and bounded permuter probes append locked JSONL to
`$SHCDBG_ROOT/explain-log/<unit>.jsonl`, shared across worktrees.
`SHCDBG_EXPLAIN_LOG` (or CLI `--log-dir`) relocates it for tests. Each observation
records the candidate SHA-256, first decision/reasons, decoded records, source
and a diff from the preceding observation. Later observations compare the old
first decision's aligned output positions or stable source anchor and record whether a better candidate
changed its choice/ranks (or known schedule cycle/issue, slot outcome, or pool order). Ordinary tries and best permuter results append cheap
`outcome` records, including whether the unit matched; decision changes without
a subsequent trace stay unknown. Concurrent entries are serialized by per-unit
`flock`; interrupted JSON tails are ignored. These are observed transitions,
not proof that a source diff caused a choice. Log I/O cannot fail a matching try.

`stats` outputs JSON counts of register miss reasons, delay rejection rules,
actual pool flush triggers, separate pool planning predicates, matched units,
and source diffs associated with changed decisions on subsequent better
candidates. Counts are observations (including repeated candidates), not a
controlled evaluation or unique-unit success rates.

### Verification

```sh
# explain_integration.py lived in the original Power Stone 2 tree (not shipped here)
```

That script checked the actual worked example and performed a bounded timing smoke
check on that one example with explanations disabled/enabled. It saves compact
JSONL, text and timing data under `DC_RESULT_DIR`, removes compiler scratch,
and does not run a multi-unit or parked-unit evaluation.

### Pool verification

```sh
# pool_integration.py lived in the original Power Stone 2 tree (not shipped here)
```

This compiles numeric width/order/padding and range controls and checks every
emitted entry's offset, width and value against `.s` directives. It then diagnoses
and decodes the worked example and the lowest recorded raw-cost row from each
of the four specified parked units. It hash-checks peer journals, copies only
selected sources into private work, and removes compiler scratch. It performs
no agent session, mutation search or multi-unit evaluation. The pool trace's
`offset` is SHCASM's code count, before `fill.py` recipe alignment; linked
addresses remain in `outputs`. `first_discovery_position` is the literal-append
observation ordinal; its `first_discovery_code_count` may still be zero during
sizing. Symbolic expression identities that change between passes stay unknown.

## Decision traces for FR caches, templates and colouring ordinals (trace4, 2026-11-15)

```sh
export SDK_PATH=~/sdk/shc-v5.1r08-dl   # explain.py and decision_trace.py require SHC 5.1r08
python3 decision_trace.py cache  control.c [--header H]
python3 decision_trace.py match  control.c [--header H] [--line N]
python3 decision_trace.py nodes  candidate.c [--function K] [--want c6,c3,...] [--simulate]
python3 decision_trace.py hoist  candidate.c [--header H] [--dump]
python3 decision_trace.py order  candidate.c [--header H] [--line N]
python3 decision_trace.py place  candidate.c [--header H]
python3 -m unittest tests/test_trace4_decision_trace.py
python3 -m unittest tests/test_decision_trace_hoist.py
python3 -m unittest tests/test_decision_trace_place.py
```

The header defaults to the file's first-line `@unit` header. Each run compiles once under
`shcdbg` in a private temporary directory (removed afterwards) and spends no target compile.

- **cache**: SHCGEN's GPR (R0..R3, `0x4681a0`) and FR (FR0..FR3, `0x4691e0`) caches at every FR
  temporary selection (`0x414170`, winner `0x4142e8`), with constant (`0x417cb0`) and variable
  (`0x417a10`) cache stores. A cached FR0..FR3 ranks 4, an empty one 2, and the scan is FR4..FR15
  then FR3..FR0. Each bank keeps two cached entries (FUN_00417c10 evicts the oldest). An `else`
  label inherits the branch's cache state; the label after an if-body that ends in a jump
  (`return`/`break`) starts empty. Verified on match_0c15d61c (accepted, notes/trace4).
- **match**: the template matcher `0x40c800`. For every match it prints the node and children
  (IR opcode/type), the children's states (0 in a register, 1 in its designated location
  info+0x74, 2 constant, 3 unevaluated/memory), the sub-table, row, column, template and the
  template's decoded instruction records (`class:source,destination`; `a9` left child, `aa` right
  child, `5e`/`5f` temporaries; `02` AND/OR/XOR, `00` SUB, `0c` load, `0f` store). The second
  match (`after-children`) is the one emitted. Verified on match_0c0e4f8c controls (the short AND
  table `0x4599d0`: m0 → `0x449af8`, a register-variable operand → `0x449868`).
- **nodes**: SHCMDL global colouring per function, in creation order: kind, weight, priority,
  origin operand (`#value` constant, `symT:ordinal` hoisted symbol, `var@…` variable), sorted
  position, register and interference list from the priority walk FUN_0041c290
  (`0x41c29c`/`0x41c2ad`/`0x41c2c0`). Priority = weight − truncated mean weight of the
  interfering nodes. `--simulate --want` replays the unstable quicksort and lists the single
  changes (priority, removal, added node, creation swap) that give the wanted sorted prefix.
  Ordinals: each identifier's first reference in the function, in source order; an initialised
  declaration counts, an uninitialised one does not; hoisted invariants are created in key order
  (constant value / symbol ordinal, constant first on a tie) after the variable nodes. Verified on
  match_0c031a94 (`Obj *o = 0;` → accepted) and against all 18 nodes of match_0c1193c8's
  inventory_visible_icons_tick.

- **hoist**: SHCMDL's own tree dumps. The tool compiles once, restores SHCMDL's saved inputs, sets the
  debug word (options +0x12c, read at `0x403a6b`; file offset `0x12e` of the SHCMDL `.cmn`) to 2 and reruns
  SHCMDL, which prints `read tree`, `after merge tree`, `after glbx_cnt tree` and `write tree` for each function.
  The summary lists every temporary `symx:-N` that the global expression-hoisting pass glbx_cnt (`0x40f180`)
  created, with its expression, first source line and number of uses, plus every call the merge pass marked
  `call tail`. `--dump` prints the full dumps.
  glbx_cnt hoists an expression that occurs at least twice to the common dominator of its occurrences
  (`0x40fee0`, dominator `0x410640`). For a switch whose arms share it, that is the switch head. An occurrence is
  dropped when a path from the dominator assigns its variable operand (`0x4102c0`/`0x410410`/`0x4104e0`); for a
  memory expression, a non-pure call or a store through a pointer or to static/extern storage also drops it
  (`0x4105a0`). An expression is never registered when it first appears in operands 2..n of `?:`, `&&` or `||`
  (`0x40f490`, guard `u8[0x456f54]`), or when it is a memory expression in a block with a non-pure call.
  Verified on the regression test's controls and on match_0c0cfc04 (next3_parked1): `level*4` in three switch arms
  becomes a temporary; the nested `?:` form hoists nothing. SHCMDL marks pushed-argument calls tail as well; the jmp
  refusal for them is downstream (not mapped).

- **order**: SHCGEN's evaluation order and destination hints. A break on the expression evaluator
  `0x403c50` lists every node of the selected source line in evaluation order: opcode, type, info+1 state and the
  destination-hint register mask at info+0x12 (`0x0010` = R4). The binary-node handler `0x40b2c0` always evaluates
  the left child (`+0x10`) before the right child (its `+0x14` sibling), so operand order is SHCMDL's write-tree order
  (see `hoist --dump`; SHCFRT canonicalisation puts a scaled index to the left of a plain symbol). Before evaluating,
  `0x40b2c0` copies the parent's hints (+0x12/+0x20, +0x16, +0x24, +0x48) to a child whose own +0x12 and +0x20 are
  zero; the right child gets them only for add/sub/compare-class parents and when the left child carries no +0x20.
  Every node of both chains of `t = base + index` therefore carries t's register, and the first chain evaluated
  claims it (match_0c0bffbc: the table load takes R4).

- **place**: where SHCMDL puts the initial load of each coloured constant or symbol node (next3_parked1b). The tool
  reruns SHCMDL with debug word `0x2000000` (register-allocation trees) and lists every node-init `assign tmpN =
  value` (flag 0x0002) of the "after" tree with the statement whose comma received it, plus every cross-jump `goto`
  the merge pass created (unnamed label, dummy `const` with pp=2). Rule (verified on match_0c0cf944, accepted, and the
  regression test's controls): a node is live from its first to its last use in SHCMDL's linear order. Its init goes
  into the comma of the first statement, in the innermost statement that contains every use, that contains a use. For
  uses inside one switch, that is the switch head. When the range contains a cross-jump label (two identical tail
  statements merged, for example `if (!flag) f(p); else if (h != i) f(p);`), the node is live at the merge's dummy,
  whose pp is 2, and its init moves to the top of the function. A user `goto`, `continue` or loop does not do this
  (loops are never cross-jumped). match_0c0cf944 needed the merge to get the original's entry loads of four loop
  invariants; match_0c057a48's constant 1 before its first test needs a use of 1 in that test.

Variable interference lists are joined to the colouring records by label; heap addresses of
variable nodes differ between the two captures, so their lists print as `?` (constants and
symbols are joined). Static readings named above are from the Release08 decompilation in the
map; everything printed is observed.
