# Additional Release08 explanation probes

The base map is `internals.json` (the supplied `shc-r08-map.json` snapshot).
These two extensions come from the same hash-pinned SHCGEN/SHCASM listings.
Confidence is **high_static** until a trace association succeeds. They do not
change any of the base map's unknowns.

* SHCGEN `004027c4` / `004027d4` and tree dispatcher `004313d0` copy
  node+8 (source file) to `0046828c` and node+10 (source line) to `0046821e`.
  The explanation recipe reads `u16[0046821e]` at allocator entry for calls
  without a template-write node. A template-write node's line remains preferred.
  This reports decision 21's current tree line 26 in the worked example (the
  preceding flag update); it does not relabel it as the following return on line 27.
  The global identifies
  the current node's source location, not necessarily a unique C expression.
* SHCASM `004163c0` is the final instruction emitter, reached by the mapped
  `pool_flush_dispatch` writer both for ordinary records and its saved delay
  record. `[ESP+4]` points to a 0x1c-byte IR record; `u32[00442de0]` is its
  output position before emission. The explanation recipe captures the record
  and output position. It associates an allocator template with an instruction
  only when the source line and destination register identify exactly one
  decision. Repeated/ambiguous associations are `unknown`.

The expanded existing recipes also observe `00409510` (mapped literal append)
for first discovery order and `0041028b` (mapped dependency result gate).
The emitter and source-line probes are covered by the example integration test;
no claim about arbitrary source locations or complete IR-to-output recovery is
made. Causal inputs not captured at a decision remain `unknown`.


## Pool records and cross-phase boundaries

The pool explanation also observes the mapped planner entry `SHCPEP 004025a0`
(`[ESP+4]` IR), and its two caller return sites `00414228` / `00414470`
(`MOV ESI,EAX`, before stack cleanup). Signed AX is the reservation result;
`004291dc` is the estimated position, not the final output PC. At entry and
range gates the decoder reads the mapped state `00428b2c..00428b43`: pending
literal bytes, current code span, carried reservation/distance, short-range and
new-short bytes, and forced-boundary flag. `00402d7d`, `00402e75`, `00402fca`
retain separate range predicates. Only a strictly exceeded known threshold
gets a conditional immediate-input flip. Carried distance `0x400` is a boundary
sentinel and does not justify a request to shorten the actual body by that amount.
There is no independently established size-only trigger in this map.

At `SHCASM 0040c4fe`, `ESP+0x10` is the current 0x1c-byte record itself (not a
pointer stored at that slot). Its source identity can join a unique planner
reservation; pseudo-return opcodes 0x21/0x22 lower to RTS 0x96. No phase-relative
sequence number is used to join decisions. An ambiguous or changed source tag
leaves the link unknown. An observed final pool with no following reachable
instructions is reported as end-of-section placement; this is separate evidence
from the planner's estimated trigger. `0040fa66` calls the writer before switch
table emission; its return address `0040fa6b` is **not** an end-of-section probe.

`0040998c` observes whether the long list is empty (ESI); `004099a5` observes
the actual count-modulo-four padding gate (ECX). Padding records include byte
count and the pre-padding code count. The ordinary writer emits words, optionally
two reserved bytes, then longs. It does not implement the separate `@poolalign`
layout recipe. All pool offsets are compiler counts before fill.py transforms.
Append observations at `00409510` provide ordinal discovery positions within
width classes, conditional on exact numeric/expression identity. Reallocated
symbolic expressions cannot be joined by equal numeric values alone.

The compiled `pool_integration.py` controls compare entry order, widths, offsets,
values and padding against final `.s`, including multiple flushes. This validates
those decoded observations, not every compiler path or the original compiler's
internal decisions. The pinned phase hashes still gate all replay recipes.


The form stream carries reservations across branch/return opportunities. The
next reservation whose non-sentinel carried-span predicate exceeds its limit
commits the preceding opportunity: the final flush joins that preceding IR
identity, and depends on the following range record as well. The decoder links
only the immediately following reservation with a unique known range predicate.
A paired 45-function control verifies this rule: estimated 466 exceeds the
short-range threshold 462; removing four bytes from the preceding bodies
postpones the first emitted pool from source line 39 to line 40. Every entry and
padding offset is checked against each resulting `.s`. More distant or ambiguous
reservation-to-flush relationships stay unknown.

## FR temporaries and SHCMDL global colouring (toolfix5, 2026-11-15)

`fpu_register` records come from SHCGEN `temporary_fpr_select` (`00414170`, listing in
the map's decompiled SHCGEN folder). Probes: entry `00414170` (stack: return, forbidden
FR mask, preferred mask; dumps `0x468178` last selection, `0x468190` extra mask,
`0x4691e0` FR0..FR3 cache), rank `00414222` (AX rank from `00414510`, ESI internal id
16..31 = FR0..FR15), winner `004142e8` (BX), and the caller's template-slot writes
`0040f9fd`/`0040fa23` (same frame as `0040fad5`, so `[esp+0x68]` is the IR node and its
+0x0a the C line). The scan is FR4..FR15 ascending, then FR3..FR0 descending; rank 0 wins
at once, otherwise the lowest rank wins and equal ranks keep scan order (cached ranks
1/4/5 compare ages). FR4..FR15 rank 6 unless preferred; FR0..FR3 rank 2 empty / 4 cached,
+1 when the last selection of either bank (`u8[0x468178]`, FR ids 16..31) was that FR.
The GPR avoidance mask does not apply. Selections without a template write keep the
current-node line global `0x46821e`. Several selections on one line (a macro) are joined
to a first difference only by the labelled ordinal heuristic (earliest selection of the
line that chose the candidate's FR). Verified on match_0c0a24b0: b00 decision 14 ties
FR3/FR2 at rank 2; the identical c01 makes FR3 the previous selection (`recent`, rank 3)
and the same decision chooses FR2. A first difference that is an insertion (0c0d6dfc
b00) stays unknown.

`global_colouring` records come from an SHCMDL replay: `0041cfed` (creation-ordered node
array `0x43dce4`, count `0x445ce8`) and `0041cff2` (after the sort `0041e5b0`), integer
and FP colour commits `0041d7b0` (EDI node, BP colour) / `0041dd07` (EAX node, EBP
colour), and the serializer `0041fe12` / `0041fdfd` (SI colour, EDI origin: +0x0c line,
+0x28 allocation node). Node: +2 kind (0 = hoisted invariant), +4 weight, +8 priority,
+0x20 origin operand (a constant's value at +4 when its type (+0) and +8 are zero; observed 0/4/5/543 on
match_0c1193c8). Colours map through `[0x43dcd8]` (R4..R7, R14..R8) and `[0x44df24]`
(FR internal ids) read at the commit; a serializer disagreement makes the register
unknown. At most 128 nodes per function are dumped (`truncated` otherwise); heap pointers
are reported as `opaque`. A miss is a hoisted integer constant whose callee-saved register
(R8..R14) differs from the original's unique `MOV #v,Rn` in the same function (sort k =
function k by address); R4..R7 are not compared (they coincide with argument set-up) and
variables stay unknown. Ties list equal priorities in sorted and creation order. The rule
text (descending priority, unstable first-element-pivot quicksort, greedy colouring in
sorted order) is the static reading plus DISCOVERY `resolve3-c-shcmdl-priority-ties`;
each record's orders and commits are observed. Verified: match_0c1193c8 b00 (constants 4
and 5 at priority -3, 4 sorted first takes R8; the original holds 5 in R8) and
match_0c031a94 c02 (6 and 28 at priority -1, creation order kept, R10/R9 swapped).
