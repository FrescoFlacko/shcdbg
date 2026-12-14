# Porting shcdbg recipes to another SHC release

This guide adds a profile for an SHC release that `shcdbg.py --list-profiles` does not know yet, e.g. 5.1r26, 5.1r32, a Saturn SHC 5.0 build, or SHC 6/7. The ten shipped profiles were produced exactly this way. The examples below are taken from those ports.

Raw tracing needs no profile: `shcdbg.py run --sdk DIR --phase SHCGEN --break ... --dump ...` works on every release. A profile is only needed to make `--recipe` decode the events.

## 1. What a profile contains

`profiles/<release>.json` (validated by [`profiles.py`](../profiles.py)):

| Key | Content |
|---|---|
| `release`, `label` | e.g. `"5.1r08"`, a human-readable name |
| `phases.<PHASE>.sha256` | SHA-256 of each phase executable the recipes use (`SHCGEN`, `SHCPEP`, `SHCASM`, `SHCMDL`). `shcdbg.py` selects the profile by this hash, never by directory name. |
| `symbols.<PHASE>.<name>` | `{"kind": "code"\|"data", "address": "0x…", "note": …}`: breakpoint PCs and global-state addresses (preferred-image VAs). Data symbols carry `size` (1, 2 or 4) and record arrays carry `"records": true`. |
| `decoder.<recipe>` | Where each decoder finds its values: guest registers (`"ebx"`, `"bx"`, `"bl"`), stack slots (`"esp+0x12:2"` = 2 bytes at ESP+0x12), record strides and field offsets. |
| `recipes.<recipe>` | `phase`, literal `breaks`/`dumps` (every image address must be a symbol of that phase), `description`, `verified`, and the live `verification` evidence written by `port_profile.py verify --write` |

The six recipes and the symbols they need:

| Recipe | Phase | Code symbols | Data symbols |
|---|---|---|---|
| `registers` | SHCGEN | `alloc_entry`, `alloc_score`, `alloc_select`, `alloc_write` | `last_register`, `gpr_cache` |
| `fp-registers` | SHCGEN | `fr_entry`, `fr_score`, `fr_select`, `fr_write_a`, `fr_write_b` | `last_register`, `fr_extra`, `fr_cache` |
| `delay-slot` | SHCPEP | `delay_backward`, `delay_gate_a`, `delay_accept`, `delay_forward`, `delay_forward_end` | `pep_state_a/b/c` |
| `pools` | SHCASM | `pool_writer_call`, `pool_flush`, `pool_constant` | `output_offset`, `pool_long_list` |
| `schedule` | SHCASM | `sched_issue_first`, `sched_issue_second` | `sched_last`, `sched_ready`, `sched_window`, `sched_window_tail` |
| `colouring` | SHCMDL | `colour_sort_before/after`, `colour_commit_r/fr`, `colour_serialize_r/fr` | `colour_table_r/fr`, `colour_node_count`, `colour_nodes` |

The meaning of each symbol is in its `note` and in [internals-and-recipes.md](internals-and-recipes.md). `profiles/5.1r08.json` is the most thoroughly documented release (its static map is [`internals.json`](../internals.json)).

## 2. Identify the release and pick a reference

```sh
python3 port_profile.py info ~/sdk/shc-v5.1r32-dl
```

This prints every phase SHA-256, the PE linker version and the link date. SHC phases were built with three host toolchains, and byte-level matching only works **within** one:

| PE linker | Releases with profiles | Notes |
|---|---|---|
| 3.0 | 5.0r26 | 5.0r10 (same linker) has an older SHCASM and no profile |
| 4.20 | 5.0r28, 5.0r31, 5.0r32, 5.1r01, 5.1r03 | 5.0r28's SHCASM is a frame-pointer (unoptimised) build |
| 6.0 | 5.1r04, 5.1r08, 5.1r11, 5.1r13 | the Katana R9 compiler (5.1r08) and its successors |

Use the profiled release with the same linker version and the closest link date as the reference.

## 3. Propose addresses with `port_profile.py match`

```sh
python3 port_profile.py match ~/sdk/shc-v5.1r32-dl \
    --reference profiles/5.1r13.json --reference-sdk ~/sdk/shc-v5.1r13-dl \
    --release 5.1r32 --out /tmp/5.1r32.json --report /tmp/5.1r32.txt
```

* **Code symbols:** byte windows around the reference PC are searched in the target `.text`. Bytes that legitimately move between builds are wildcards: rel32 call/jump targets and any dword that points into the image. Each unique hit votes for a target PC. A symbol is `OK` with at least 3 agreeing votes and at most half as many for the runner-up. The result is then *snapped* to the nearest address (±3) whose bytes match the reference instruction (`snapped -1` in the report).
* **Data symbols:** every reference instruction that references the global is located in the target. The dword it carries there votes for the target address. Exact references decide when there are at least 3, because neighbouring globals can move independently. References to nearby addresses (struct-field accesses) are only a fallback.
* Recipes are rendered by translating every reference address through the symbol map. A recipe with an unresolved symbol is dropped from the candidate and listed in the report.

Within one linker family this usually resolves every symbol (5.1r04, 5.1r11, 5.1r13 from 5.1r08; 5.0r31, 5.0r32, 5.1r03 from 5.1r01; 5.0r26 from 5.0r28). The candidate keeps the reference's decoder parameters and every recipe is `"verified": false`.

## 4. Resolve the rest by hand

Unresolved symbols, symbols with few votes, and every symbol of a **cross-family** port (the first L4.20 release, 5.1r01, was anchored from 5.1r08 this way) need a disassembler and some judgement. Useful techniques:

1. **Disassemble both sides.** `objdump -d -M intel --start-address=0x413f40 --stop-address=0x414140 SHCGEN.EXE` works on these PE files. Find the reference instruction and its neighbourhood: which globals it touches, which constants it compares, which function it calls.
2. **Match functions, then instructions.** Function order differs completely between families (5.1r08's allocator at `0x413f60` is `0x4028d0` in 5.1r01), but immediates, displacements and call counts are stable. Pair functions by their constant fingerprints, then align instruction sequences with registers abstracted away.
3. **Anchor on unique globals and constants.** Good anchors are a global that only the target function writes (`mov byte ptr [last_register], bl`), a distinctive compare (`cmp cl, 0x25` for the BT/BF records in SHCPEP), or a record stride computation (`lea`/`shl` sequences giving `0xe8`, `0xe4` or `0xe0`).
4. **Re-derive every decoder parameter at the new site.** Host compilers allocate registers differently, so a semantically identical breakpoint may hold its value elsewhere. Examples from the shipped profiles:
   * 5.1r01 keeps the GPR winner on the stack, not in BX: `"select_register": "esp+0x12:2"` at `alloc_select`.
   * All PE linker 3.0/4.20 builds (5.0r26..5.1r03) store the delay flag with `or byte ptr [reg+1], 0x40`, with no register holding the new value: `"flags_or": 64` instead of `"flags_register"`. The candidate record is in EDI (5.0r26, 5.0r31, 5.0r32, 5.1r01) or ESI (5.0r28, 5.1r03; 5.1r04+ use ESI with an AL store).
   * The template-write node is the 7th stack argument of the code generator, so its dump follows the frame size: `[esp+0x68]` (5.1r08), `[esp+0x64]` (5.1r01), `[esp+0x60]` (5.0r28).
   * Scheduler window records: stride `0xe8` with latency `+0x54`/priority `+0x5c` (5.1r03, 5.1r04+); `0xe4`, `+0x50`/`+0x58` (5.0r31..5.1r01); `0xe0`, `+0x50`/`+0x54` (5.0r26/5.0r28, older scheduler). In 5.0r28's frame-pointer SHCASM the issue index and cycle are `ebp`-relative locals, which become fixed `esp+` slots once the frame size is known (`ebp - esp = 0x50`).
5. **Probe live.** Any guess can be checked without a profile:

   ```sh
   python3 shcdbg.py run examples/coverage.c --sdk ~/sdk/shc-v5.1r32-dl --out /tmp/probe \
       --phase SHCPEP --break 0x404030 --dump edi:8 --dump '[esp+4]:16' --limit 50
   ```

   A wrong address shows up as a breakpoint that is never hit, as garbage values, or as `Final assembly identical: False` (an INT3 planted inside an instruction).

## 5. Verify live

```sh
python3 port_profile.py verify /tmp/5.1r32.json --sdk ~/sdk/shc-v5.1r32-dl \
    --compare-sdk ~/sdk/shc-v5.1r13-dl --compare-profile profiles/5.1r13.json
```

`verify` captures [`examples/demo.c`](../examples/demo.c) and [`examples/coverage.c`](../examples/coverage.c) under the candidate profile, replays every recipe, and reports PASS only when all of these hold:

* **Byte-identical final assembly** after every traced replay.
* **Structurally valid decoded output.** Registers are r0..r15 / FR0..FR15 (internal ids 16..31) and each winner is among the ranked candidates. At least one template write carries a valid source line. Every delay acceptance sets bit 0x40. Pools contain flushes and constants, the widths are 2 or 4, and every long constant value appears as `.DATA.L H'…` in the assembly. Schedule latencies are ≤ 32 and priorities and cycles are plausible. Colouring priorities are sorted descending and every commit resolves to a valid register.
* **Every breakpoint is hit** at least once across the two sources. `coverage.c` exists to reach the paths `demo.c` does not: the second FR attempt under FP register pressure, integer colour commits, and forward (join-successor) delay fills.
* **Differential agreement** (with `--compare-sdk`). When both releases compile a source to identical assembly, the decoded records must be equal (ignoring PCs and heap pointers), and every dumped global must hold the same value at every event. The comparison is pointer-tolerant, at the global's own `size`; record arrays are covered by the decoded fields. During the shipped ports it caught 5.1r04's GPR cache (moved by 0x20, not the proposed 0xc) and 5.0r26's scheduler breakpoints and stack slots. Byte-matched candidates for dump-only globals deserve the same suspicion: the ready-row addresses proposed for 5.0r26/5.0r28 were wrong and were corrected from the code. When the assembly differs but the event streams still line up, the comparison is recorded as evidence without being fatal. Example: 5.0r28's register, delay, pool and colouring decisions equal 5.0r31's although its scheduler orders the output differently.

Fix and repeat until every recipe passes. A recipe that genuinely does not exist in a release (e.g. `fp-registers` on an FPU-less SH-2 compiler) is removed from `recipes` and explained under an optional top-level `"unsupported": {"fp-registers": "reason"}`. `shcdbg.py` prints that reason, and `--list-profiles` shows it.

## 6. Install

```sh
python3 port_profile.py verify /tmp/5.1r32.json --sdk ~/sdk/shc-v5.1r32-dl \
    --compare-sdk ~/sdk/shc-v5.1r13-dl --compare-profile profiles/5.1r13.json --write
cp /tmp/5.1r32.json profiles/5.1r32.json
python3 shcdbg.py --list-profiles
SHC_SDK_ROOT=~/sdk python3 -m unittest tests.test_profiles -v
```

`--write` sets `"verified": true` and stores the evidence: per-source assembly SHA-256, decoded counts, per-breakpoint hit counts and the differential results. `tests/test_profiles.py` re-validates the schema and SHA-256 uniqueness everywhere, and re-runs the live verification for every release installed under `$SHC_SDK_ROOT/shc-v<release>-dl`. Finally, add the release to the matrix in the README.

## 7. Other compilers in the family

* **Later SHC 5.1 releases (5.1r26, 5.1r32, …)** are most likely PE linker 6.0 builds. Start from `profiles/5.1r13.json` with `match`; expect most symbols to resolve automatically.
* **Saturn SHC 5.0 (SH-2).** Pick the reference by linker version. The baseline flags are SH-4 Dreamcast flags: override them with a first-line unit header (`/* -cpu=sh2 */`, see `shcdbg.py --unit-header`) and drop options the driver rejects with `--drop-flag`. Without an FPU, `fp-registers` (and FR colouring) have nothing to observe. List them under `unsupported` rather than shipping unverified addresses. Add SH-2 coverage sources if `demo.c`'s float code does not compile.
* **SHC 6/7 (Renesas).** The driver may use a different phase chain. `shcdbg.py run --phase X --limit 1` on any source lists the captured phases in `manifest.json`, and capture/replay and raw tracing work unchanged. Recipes need a fresh reverse-engineering pass (step 4) because the code generator was rewritten. The profile schema, decoder value locations and `verify` stay the same.
* **Not supported by the porting kit:** `decision_trace.py` and `explain.py` read about 120 additional 5.1r08 internals (caches, template tables, SHCMDL debug words, pool planning). They refuse other releases. Porting them follows the same method, but their addresses are not in profiles yet.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `No shcdbg profile matches this SHCGEN.EXE` | Expected for a new release. The message lists the SHA-256 and the supported releases. |
| `breakpoint 0x… never hit` | Wrong function, or a path the sources do not reach. Extend `coverage.c` only if the path is real. |
| `Final assembly identical: False` / `DIFFERS` | A breakpoint is not on an instruction boundary (check the disassembly) |
| garbage register numbers / `implausible` schedule rows | Wrong decoder register, stack slot, stride or field offset (step 4) |
| `globals differ from …` on identical assembly | Wrong data-symbol address, or `size` too wide for a byte/halfword global |
| `Invalid command parameter "fpu"` (5.0r10) | Old driver: `--drop-flag fpu --drop-flag round` |
