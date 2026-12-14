#!/usr/bin/env python3
"""Deterministic SHC Release08 explanations. No model, inferred historical C, or compiler edits.

explain.py candidate.c [--format text|jsonl] [--diagnosis diagnosis.json]
explain.py job_folder [--candidate best.c]
explain.py stats [--log-dir DIR]

The JSONL schema is version 1. Unknown evidence is the literal string "unknown".
"""
from __future__ import annotations
import argparse
from collections import Counter
import contextlib
import difflib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE
UNKNOWN = 'unknown'
LOG_DIR = Path(os.environ.get('SHCDBG_ROOT', os.path.expanduser('~/.shcdbg'))) / 'explain-log'
RULE = 'lowest rank wins; ties keep scan order (cached ranks 1/4/5 prefer oldest age)'
FP_RULE = ('scan FR4..FR15 ascending, then FR3..FR0 descending; rank 0 wins at once; otherwise lowest rank '
           'wins, ties keep scan order (cached ranks 1/4/5 prefer oldest age)')

# Package imports work both from the CLI and the matching pipeline.
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from decode import allocator_calls, fpr_calls, read_dump, schedule_issues


def number(event, address, size=4):
    raw = read_dump(event, address, size)
    return int.from_bytes(raw, 'little') if raw is not None else UNKNOWN


def ir(event, address, mapping=None):
    mapping = mapping or json.loads((HERE/'internals.json').read_text())
    layout = mapping['state_layouts']['ir_record']
    offsets = {f['name']:int(f['offset'], 0) for f in layout['fields']}
    raw = read_dump(event, address, int(layout['size'], 0)) if isinstance(address, int) else None
    if raw is None:
        return UNKNOWN
    def value(name, size):
        start = offsets[name]
        return int.from_bytes(raw[start:start+size], 'little')
    return dict(opcode=value('opcode',1), flags=value('flags',1), source_tag=value('source_tag',4),
                source_file=value('source_file_id',2), source_line=value('source_line',2),
                operand1=value('operand1',4), operand2=value('operand2',4))



def provenance(mapping, name):
    entry = next(e for e in mapping['entries'] if e['name'] == name)
    return dict(map_entry=name, confidence=entry['confidence']['level'])


def decode_registers(events, source, mapping):
    """Observed ranks are authoritative; explain only the mapped GPR rank inputs."""
    entries = {e['sequence']: e for e in events if e.get('va') == 0x413f60}
    lines = source.splitlines()
    rows = []
    for call in allocator_calls(events):
        e = entries[call['entry_sequence']]
        state = read_dump(e, 0x468178, 32)
        avoid = int.from_bytes(state[28:30], 'little') if state else UNKNOWN
        previous = call.get('previous_register', UNKNOWN)
        special = number(e, 0x4686c0)
        extra = number(e, 0x4686f6, 2)
        extra_byte = number(e, 0x4691c5, 1)
        effective = UNKNOWN
        if isinstance(extra, int) and isinstance(extra_byte, int):
            signed = extra_byte if extra_byte < 128 else extra_byte-256
            effective = (call['excluded'] | (extra & 0xfff0) | signed) & 0xffff
        # special mode resets history/avoidance inside the allocator after ENTRY.
        if special != UNKNOWN and special:
            previous, avoid = 0, 1
        preferred = call['preferred'] & (~1 if special != UNKNOWN and special else 0xffff)
        history = rows[-1] if rows and rows[-1]['chosen'] == previous and special == 0 else None
        candidates = []
        for c in call['candidates']:
            reg, rank = c['register'], c['class']
            reasons = []
            cache = read_dump(e, 0x4681a0+reg*24, 24) if reg < 4 else None
            occupied = bool(int.from_bytes(cache[:4], 'little') or cache[9] & 0x40) if cache else UNKNOWN
            if preferred & (1 << reg):
                reasons.append('preferred')
            elif reg > 3:
                reasons.append('fallback')
            if reg < 4 and occupied is True:
                reasons.append('cached')
            if reg < 4 and not preferred & (1 << reg):
                if previous == reg:
                    reasons.append('recent')
                if isinstance(avoid, int) and avoid & (1 << reg):
                    reasons.append('avoid')
            if reg < 4 and (not cache or avoid == UNKNOWN or previous == UNKNOWN):
                reasons.append(UNKNOWN)
            candidates.append(dict(register=reg, rank=rank, reasons=reasons,
                                   age=int.from_bytes(cache[12:16], 'little') if cache else UNKNOWN,
                                   occupied=occupied,
                                   history_decision=history['decision'] if 'recent' in reasons and history else UNKNOWN,
                                   history_source_line=history['source_line'] if 'recent' in reasons and history else UNKNOWN))
        line = call.get('source_line', number(e, 0x46821e, 2))
        rows.append(dict(type='register', decision=call['call'], phase='SHCGEN',
                         sequence=call['entry_sequence'], source_line=line,
                         source_origin='template-node+0x0a' if 'source_line' in call else 'current-node-line-global',
                         source=lines[line-1].strip() if isinstance(line, int) and 0 < line <= len(lines) else UNKNOWN,
                         chosen=call.get('selected', UNKNOWN), needed=UNKNOWN, candidates=candidates,
                         excluded=[dict(register=r, reason='excluded:mask' if call['excluded'] & (1 << r)
                                        else 'excluded:effective-mask') for r in range(15)
                                   if isinstance(effective, int) and effective & (1 << r)],
                         effective_excluded=effective, input_excluded=call['excluded'],
                         previous_register=previous, history_decision=history['decision'] if history else UNKNOWN,
                         rule=RULE, ascending=call['ascending'] if special == 0 else False,
                         special_mode=special, flip=UNKNOWN, outputs=[],
                         **provenance(mapping, 'temporary_gpr_select')))
    return rows


def decode_fp_registers(events, source, mapping):
    """SHCGEN temporary_fpr_select (0x414170): observed ranks are authoritative.
    Classifier 0x414510 on the FR cache 0x4691e0: FR4..FR15 rank 6 unless preferred
    (then 0); FR0..FR3 rank 2 empty / 4 cached, +1 when 'recent' (the last selection of
    either bank, u8[0x468178], was this FR's internal id); the GPR avoidance mask does
    not apply to FR."""
    entries = {e['sequence']: e for e in events if e.get('va') == 0x414170}
    lines = source.splitlines()
    rows = []
    for call in fpr_calls(events):
        e = entries[call['entry_sequence']]
        extra = number(e, 0x468190, 2)
        effective = (call['excluded'] | (extra & 0xfff0)) & 0xffff if isinstance(extra, int) else UNKNOWN
        previous = call.get('previous_id', UNKNOWN)
        history = None
        if isinstance(previous, int) and previous >= 16:
            history = next((r for r in reversed(rows) if r['chosen'] == previous-16), None)
        candidates = []
        for c in call['candidates']:
            reg, rank = c['id']-16, c['class']
            reasons = []
            cache = read_dump(e, 0x4691e0+reg*24, 24) if 0 <= reg < 4 else None
            occupied = bool(int.from_bytes(cache[:4], 'little') or cache[9] & 0x40) if cache else UNKNOWN
            if call['preferred'] & (1 << reg):
                reasons.append('preferred')
            elif reg > 3:
                reasons.append('fallback')
            if reg < 4 and occupied is True:
                reasons.append('cached')
            if reg < 4 and not call['preferred'] & (1 << reg) and previous == reg+16:
                reasons.append('recent')
            if reg < 4 and (not cache or previous == UNKNOWN):
                reasons.append(UNKNOWN)
            candidates.append(dict(register=reg, rank=rank, reasons=reasons,
                                   age=int.from_bytes(cache[12:16], 'little') if cache else UNKNOWN,
                                   occupied=occupied,
                                   history_decision=history['decision'] if 'recent' in reasons and history else UNKNOWN,
                                   history_source_line=history['source_line'] if 'recent' in reasons and history else UNKNOWN))
        line = call.get('source_line', number(e, 0x46821e, 2))
        chosen = call['selected_id']-16 if isinstance(call.get('selected_id'), int) else UNKNOWN
        rows.append(dict(type='fpu_register', bank='FR', decision=call['call'], phase='SHCGEN',
                         sequence=call['entry_sequence'], source_line=line,
                         source_origin='template-node+0x0a' if 'source_line' in call else 'current-node-line-global',
                         source=lines[line-1].strip() if isinstance(line, int) and 0 < line <= len(lines) else UNKNOWN,
                         chosen=chosen, needed=UNKNOWN, candidates=candidates,
                         excluded=[dict(register=r, reason='excluded:mask' if call['excluded'] & (1 << r)
                                        else 'excluded:effective-mask') for r in range(16)
                                   if isinstance(effective, int) and effective & (1 << r)],
                         effective_excluded=effective, input_excluded=call['excluded'],
                         previous_register=('FR%d' % (previous-16) if isinstance(previous, int) and previous >= 16
                                            else 'R%d' % previous if isinstance(previous, int) else UNKNOWN),
                         history_decision=history['decision'] if history else UNKNOWN,
                         rule=FP_RULE, flip=UNKNOWN, outputs=[],
                         **provenance(mapping, 'temporary_fpr_select')))
    return rows


COLOUR_NODES = 128          # node dumps per sort; a larger function is reported as truncated
COLOUR_RULE = ('nodes sorted by descending priority with an unstable first-element-pivot quicksort over the '
               'creation-ordered list (0x41e5b0); each colour then goes greedily, in sorted order, to every '
               'uncoloured eligible node without an interfering owner (integer 0x41d7b0, FP 0x41dd07)')


def colouring_capture_args():
    args = ['--break', '0x41cfed,0x41cff2,0x41d7b0,0x41dd07,0x41fdfd,0x41fe12',
            '--dump', 'edi:64', '--dump', '0x43dcd8:4', '--dump', '0x44df24:4',
            '--dump', '[0x43dcd8]:12', '--dump', '[0x44df24]:12',
            '--dump', '0x445ce8:4', '--dump', '0x43dce4:%d' % (4*COLOUR_NODES)]
    for k in range(COLOUR_NODES):
        args += ['--dump', '[0x43dce4+%d]:44' % (4*k), '--dump', '[[0x43dce4+%d]+0x20]:16' % (4*k)]
    return args


def u32(event, address):
    raw = read_dump(event, address, 4)
    return struct.unpack('<I', raw)[0] if raw is not None else UNKNOWN


def colour_nodes(event):
    """(count, [node dicts]) of the node array 0x43dce4 at a sort breakpoint."""
    count = u32(event, 0x445ce8)
    if not isinstance(count, int):
        return UNKNOWN, []
    out = []
    for k in range(min(count, COLOUR_NODES)):
        ptr = u32(event, 0x43dce4+4*k)
        raw = read_dump(event, ptr, 44) if isinstance(ptr, int) else None
        if raw is None:
            out.append(dict(node=ptr, weight=UNKNOWN, priority=UNKNOWN, kind=UNKNOWN, value=UNKNOWN))
            continue
        origin = struct.unpack_from('<I', raw, 0x20)[0]
        o = read_dump(event, origin, 16)
        value = UNKNOWN
        # A hoisted invariant whose origin operand has type 0 and no expression pointer
        # (+8) holds its constant at +4 (observed: 0, 4, 5, 543 on match_0c1193c8). Other
        # operand types (1, 4: their +4 shifts when a local is removed) are not constants.
        if raw[2] == 0 and o is not None and struct.unpack_from('<HI', o, 0)[0] == 0 \
                and struct.unpack_from('<I', o, 8)[0] == 0:
            value = struct.unpack_from('<i', o, 4)[0]
        out.append(dict(node=ptr, kind=struct.unpack_from('<H', raw, 2)[0],
                        weight=struct.unpack_from('<i', raw, 4)[0], priority=struct.unpack_from('<i', raw, 8)[0],
                        value=value))
    return count, out


def colour_table(event, fp):
    pointer = u32(event, 0x44df24 if fp else 0x43dcd8)
    return read_dump(event, pointer, 12) if isinstance(pointer, int) else None


def decode_global_colouring(events, source, mapping):
    """SHCMDL global colouring per function: node order before/after the priority sort,
    colour commits and the colour-to-register map used by the serializer."""
    rows, group = [], None
    lines = source.splitlines()
    for e in events:
        if e.get('event') not in ('break', 'instruction'):
            continue
        va, regs = e['va'], e['registers']
        if va == 0x41cfed:
            count, nodes = colour_nodes(e)
            group = dict(type='global_colouring', phase='SHCMDL', decision=len(rows)+1, sequence=e['sequence'],
                         node_count=count, truncated=isinstance(count, int) and count > COLOUR_NODES,
                         creation=[n['node'] for n in nodes], nodes=[], ties=[], misses=[], outputs=[],
                         rule=COLOUR_RULE, **provenance(mapping, 'global_color_assign'))
            rows.append(group)
        elif group is None:
            continue
        elif va == 0x41cff2:
            _, nodes = colour_nodes(e)
            for i, n in enumerate(nodes):
                n.update(id='n%d' % (group['creation'].index(n['node'])+1 if n['node'] in group['creation'] else 0),
                         creation_index=group['creation'].index(n['node'])+1 if n['node'] in group['creation'] else UNKNOWN,
                         sorted_index=i+1, colour=UNKNOWN, bank=UNKNOWN, register=UNKNOWN, source_line=UNKNOWN)
            group['nodes'] = nodes
        elif va in (0x41d7b0, 0x41dd07):
            node = regs['edi'] if va == 0x41d7b0 else regs['eax']
            fp = va == 0x41dd07
            colour = regs['ebp'] & 0xffff
            table = colour_table(e, fp)
            for n in group['nodes']:
                if n['node'] == node:
                    n.update(colour=colour, bank='FR' if fp else 'R')
                    if table:
                        group.setdefault('colour_registers_fp' if fp else 'colour_registers',
                                         [('FR%d' % (x-16)) if fp else 'R%d' % x for x in (table if fp else table[:11])])
                    if table and 1 <= colour <= len(table):
                        n['register'] = ('FR%d' % (table[colour-1]-16)) if fp else 'R%d' % table[colour-1]
                        n['register_evidence'] = 'colour table at the commit (FR: [0x44df24], R: [0x43dcd8])'
        elif va in (0x41fe12, 0x41fdfd):
            o = read_dump(e, regs['edi'], 64)
            fp = va == 0x41fdfd
            table = colour_table(e, fp)
            colour = regs['esi'] & 0xffff
            if o is None or table is None or not 1 <= colour <= len(table):
                continue
            node = struct.unpack_from('<I', o, 0x28)[0]
            line = struct.unpack_from('<i', o, 12)[0]
            physical = ('FR%d' % (table[colour-1]-16)) if fp else 'R%d' % table[colour-1]
            for n in group['nodes']:
                if n['node'] == node and n['colour'] == colour:
                    if n['register'] not in (UNKNOWN, physical):
                        n['register'] = UNKNOWN      # the serializer disagrees: do not claim either
                        n['register_evidence'] = 'commit table and serializer disagree'
                    if line > 0:
                        n['source_line'] = line
                        n['source'] = lines[line-1].strip() if line <= len(lines) else UNKNOWN
    for g in rows:
        by_priority = {}
        for n in g['nodes']:
            if isinstance(n['priority'], int):
                by_priority.setdefault(n['priority'], []).append(n)
        g['ties'] = [dict(priority=p, sorted=[n['id'] for n in ns],
                          creation=[n['id'] for n in sorted(ns, key=lambda n: n['creation_index'])])
                     for p, ns in sorted(by_priority.items(), reverse=True) if len(ns) > 1]
        for n in g['nodes']:
            n['node'] = UNKNOWN if not isinstance(n['node'], int) else 'opaque'   # heap pointers vary per run
        g.pop('creation')
    return rows


def unit_functions(report):
    """[(start, end)] of the unit's functions in address order (functions.txt)."""
    recipe = report.get('recipe', {})
    lo, hi = recipe.get('start'), recipe.get('end')
    rows = []
    fn_file = Path.cwd() / 'functions.txt'
    if not fn_file.is_file():
        return rows
    for line in fn_file.read_text().splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] == 'F':
            a = int(f[1], 16)
            if isinstance(lo, int) and lo <= a < hi:
                rows.append((a, a+int(f[2])))
    return sorted(rows)


def colouring_misses(records, report):
    """Hoisted integer constants held in a different global register than the original's.
    The original side is a unique MOV #v,Rn in the same function with Rn in the colour table;
    the candidate side is the node's committed colour (or none). Variables stay unknown."""
    groups = [r for r in records if r['type'] == 'global_colouring']
    funcs = unit_functions(report)
    code = next((s for s in report.get('sections', []) if s.get('section') == 'P'), None)
    if not code or len(groups) != len(funcs):
        for g in groups:
            g['association'] = UNKNOWN if not code else 'unknown: %d colouring groups for %d functions' % (len(groups), len(funcs))
        return
    pairs = aligned_pairs(report)
    for g, (lo, hi) in zip(groups, funcs):
        g['function'] = '%08x' % lo
        g['association'] = 'sort k of the unit = function k by address'
        # Callee-saved colours only: R4..R7 colours coincide with call-argument set-up.
        colours = {x for x in g.get('colour_registers', []) if x in ('R8', 'R9', 'R10', 'R11', 'R12', 'R13', 'R14')}
        by_register = {n['register']: n for n in g['nodes'] if n['register'] != UNKNOWN}

        def loads(side, value):
            rows = [(o, c) for o, c in pairs if (o if side == 'original' else c)
                    and (o if side == 'original' else c).get('kind') == 'instruction'
                    and lo <= (o if side == 'original' else c)['address'] < hi
                    and normalized((o if side == 'original' else c)['text']).startswith('MOV #%d,' % value)]
            return rows
        for n in g['nodes']:
            if n['value'] == UNKNOWN or n['bank'] not in ('R', UNKNOWN) or n['kind'] != 0:
                continue
            orig = loads('original', n['value'])
            held = [normalized(o['text']).split(',')[-1] for o, _ in orig]
            needed = held[0] if len(orig) == 1 and held[0] in colours else None
            chosen = n['register'] if n['register'] in colours else 'none' if n['register'] == UNKNOWN else None
            if chosen is None:
                continue
            if needed is None and chosen != 'none' and orig and all(h not in colours for h in held):
                needed = 'none'        # the original loads it into a temporary at each use
            if needed is None or needed == chosen:
                continue
            rival = by_register.get(needed) if needed != 'none' else None
            miss = dict(node=n['id'], value=n['value'], chosen=chosen, needed=needed, priority=n['priority'],
                        sorted_index=n['sorted_index'], creation_index=n['creation_index'],
                        rival=rival['id'] if rival else UNKNOWN, rival_value=rival['value'] if rival else UNKNOWN,
                        rival_priority=rival['priority'] if rival else UNKNOWN,
                        rival_sorted_index=rival['sorted_index'] if rival else UNKNOWN,
                        rival_creation_index=rival['creation_index'] if rival else UNKNOWN,
                        tie=bool(rival) and rival['priority'] == n['priority'],
                        evidence=('original: unique MOV #%d,%s in the function; candidate: committed colour'
                                  % (n['value'], needed)) if needed != 'none' else
                                 ('original: MOV #%d only into temporaries %s; candidate: committed colour'
                                  % (n['value'], '/'.join(sorted(set(held))))),
                        flip=UNKNOWN)
            if rival and rival['priority'] == n['priority']:
                first, second = sorted((n, rival), key=lambda x: x['sorted_index'])
                miss['tie_break'] = ('equal priority %d: the sort put %s (creation %s) before %s (creation %s), '
                                     'so %s was coloured first (%s)' % (
                                         n['priority'], first['id'], first['creation_index'], second['id'],
                                         second['creation_index'], first['id'], first['register'] if first['register'] != UNKNOWN else 'its colour'))
                miss['flip'] = dict(kind='priority-order', holds=False,
                                    condition='%s must sort before %s: a higher priority (more references, or '
                                              'fewer/lighter interfering neighbours) or an input order the quicksort '
                                              'partitions the other way' % (second['id'], first['id']))
            elif rival and isinstance(rival['priority'], int) and isinstance(n['priority'], int):
                first, second = sorted((n, rival), key=lambda x: x['sorted_index'])
                miss['flip'] = dict(kind='priority', holds=False,
                                    condition='%s (priority %d) must sort before %s (priority %d)' % (
                                        second['id'], second['priority'], first['id'], first['priority']))
            g['misses'].append(miss)
            for o, c in orig:
                g['outputs'].append(dict(candidate=c, original=o, evidence=miss['evidence']+' (original row)'))
            if chosen != 'none':
                for o, c in loads('candidate', n['value']):
                    if normalized(c['text']).endswith(','+chosen):
                        g['outputs'].append(dict(candidate=c, original=o, evidence=miss['evidence']+' (candidate row)'))


def fp_scan_index(reg):
    """Position in temporary_fpr_select's scan: FR4..FR15 ascending, then FR3..FR0."""
    return reg-4 if reg >= 4 else 12+(3-reg)


def fp_winner(cands):
    """Replay the comparator over observed ranks: rank 0 at once in scan order, else lowest
    rank; equal ranks keep scan order (ranks 1/4/5 compare ages instead: None)."""
    best = min(cands, key=lambda c: (c['rank'], fp_scan_index(c['register'])))
    if best['rank'] in (1, 4, 5) and sum(c['rank'] == best['rank'] for c in cands) > 1:
        return None
    return best


def compute_fp_flip(record):
    """Sufficient input change for a rank/scan-order FR loss, replaying the comparator."""
    needed, chosen = record.get('needed'), record.get('chosen')
    cands = record.get('candidates', [])
    target = next((c for c in cands if c['register'] == needed), None)
    winner = next((c for c in cands if c['register'] == chosen), None)
    if not target or not winner or needed == chosen or UNKNOWN in target['reasons']:
        return UNKNOWN
    if fp_winner(cands) is not winner:
        return UNKNOWN          # the observed choice does not replay: no claim
    if target['rank'] == winner['rank']:
        penalised = [dict(c, rank=c['rank']+1) if c is winner else c for c in cands]
        removed = [c for c in cands if c is not winner]
        if fp_winner(penalised) is target and fp_winner(removed) is target:
            return dict(kind='scan-order-tie', register=needed, against=chosen, rank=target['rank'],
                        condition='FR%d and FR%d tie at rank %d and the scan reaches FR%d first; FR%d wins if FR%d '
                                  'ranks one higher (it was the previous selection: recent) or is excluded (live)'
                                  % (needed, chosen, target['rank'], chosen, needed, chosen), holds=False)
    if 'recent' in target['reasons'] and target['rank'] == winner['rank']+1:
        lowered = [dict(c, rank=c['rank']-1) if c is target else c for c in cands]
        best = fp_winner(lowered)
        if best is not None and best['register'] == needed:
            return dict(kind='not-recent', register=needed, history_decision=target['history_decision'],
                        condition='FR%d wins if it is not recent: the previous selection must choose another register'
                                  % needed, holds=False)
    return UNKNOWN


def decode_schedule(events, mapping):
    issues = {x['sequence']: x for x in schedule_issues(events)}
    rows = []
    for e in events:
        if e.get('sequence') not in issues or e.get('va') not in (0x41dc89, 0x41de0d):
            continue
        x = issues[e['sequence']]
        last = number(e, 0x442e04)
        ready = []
        if isinstance(last, int) and last < 32:
            for i in range(last+1):
                raw = read_dump(e, 0x43ede0+12*i, 12)
                if raw is not None and not raw[0]:
                    ready.append(dict(index=raw[1], priority=int.from_bytes(raw[4:8], 'little', signed=True),
                                      dependency_ready=UNKNOWN))
        node = ir(e, 0x445d80+x['index']*0xe8, mapping)
        rows.append(dict(type='schedule', decision=len(rows)+1, phase='SHCASM', sequence=e['sequence'],
                         ready_set=UNKNOWN, priority_queue=ready, ready_set_semantics='complete ready set unknown; picked instruction passed gates',
                         picked=x['index'], needed=UNKNOWN, cycle=x['cycle'], issue=x['issue'],
                         source_line=node['source_line'] if isinstance(node, dict) else UNKNOWN,
                         node=node, reason='dependency-ready' if x['issue'] == 1 else 'pair-compatible',
                         rejection_details=UNKNOWN, outputs=[], **provenance(mapping, 'sh4_issue_select')))
    return rows


def decode_delays(events, mapping):
    rows, branch = [], UNKNOWN
    for e in events:
        if e.get('event') not in ('break', 'instruction'):
            continue
        va, regs = e['va'], e['registers']
        stack = bytes.fromhex(e['stack']['hex'])
        offered = UNKNOWN
        if va in (0x40fab0, 0x410980) and len(stack) >= 12:
            offered = ir(e, int.from_bytes(stack[8:12], 'little'), mapping)
            branch = offered if isinstance(offered, dict) and offered['opcode'] in (0x25,0x26,0x8e,*range(0x92,0x9b)) else UNKNOWN
            offered = UNKNOWN
            accepted, rule = UNKNOWN, 'not offered'  # routine entry is not a candidate offer
        elif va in (0x41028b, 0x410432, 0x4104b1, 0x4104c0, 0x410db0):
            offered = ir(e, regs['esi'], mapping) if va != 0x410db0 else UNKNOWN
            if va == 0x41028b:
                accepted, rule = (UNKNOWN, 'dependency-passed') if regs['eax'] & 255 == 1 else (False, 'dependency')
            elif va == 0x4104b1:
                accepted, rule = (False, 'a400-R0') if regs['eax'] else (UNKNOWN, 'a400-gate-passed')
            elif va == 0x4104c0:
                accepted, rule = True, 'dependency-passed'
            else:
                accepted, rule = UNKNOWN, UNKNOWN
        else:
            continue
        rows.append(dict(type='delay_slot', decision=len(rows)+1, phase='SHCPEP', sequence=e['sequence'],
                         branch=branch, candidate=offered, accepted=accepted, rule=rule,
                         status='accepted' if accepted is True else 'rejected' if accepted is False else UNKNOWN,
                         source_line=offered['source_line'] if isinstance(offered, dict) else UNKNOWN,
                         outputs=[], **provenance(mapping, 'backward_delay_candidate')))
    return rows


def decode_pools(events, mapping):
    rows, discoveries, pending, discovery_position = [], [], UNKNOWN, 0
    boundary = UNKNOWN
    for e in events:
        if e.get('event') not in ('break', 'instruction'):
            continue
        stack = bytes.fromhex(e['stack']['hex'])
        va = e['va']
        if va == 0x409510 and len(stack) >= 20:
            _, descriptor, value, expression, flags = struct.unpack_from('<5I', stack)
            if rows and rows[-1].get('_emitted'):
                discoveries = []
                rows[-1].pop('_emitted')
            discovery_position += 1
            discoveries.append(dict(value=value, expression=expression, flags=flags,
                                    width={0x447cc0:2, 0x447ee0:4}.get(descriptor, UNKNOWN),
                                    first_discovery_position=discovery_position,
                                    first_discovery_code_count=number(e, 0x442de0)))
        elif va == 0x40c4fe:
            pending = 'pool-after-flag'
            boundary = ir(e, e['registers']['esp']+0x10, mapping)
        elif va == 0x409870:
            caller = int.from_bytes(stack[:4], 'little') if len(stack) >= 4 else 0
            before_table = caller == 0x40fa6b
            rows.append(dict(type='pool', decision=len(rows)+1, phase='SHCASM', sequence=e['sequence'],
                             offset=number(e, 0x442de0),
                             trigger='before-switch-table' if before_table else UNKNOWN,
                             dispatch='before-switch-table' if before_table else pending,
                             boundary=boundary if not before_table else UNKNOWN,
                             padding=UNKNOWN, size_limit=UNKNOWN, planner=UNKNOWN, dependencies=[],
                             rule='halfwords first, then two-byte pad if longs follow at count 2 mod 4, then longs',
                             entry_order=[], outputs=[], **provenance(mapping, 'literal_pool_writer')))
            pending, boundary = UNKNOWN, UNKNOWN
        elif va == 0x40998c and rows and e['registers']['esi'] == 0:
            rows[-1]['padding'] = dict(bytes=0, offset=number(e, 0x442de0), rule='no longs')
        elif va == 0x4099a5 and rows:
            pos = number(e, 0x442de0)
            rows[-1]['padding'] = dict(bytes=2 if e['registers']['ecx'] else 0, offset=pos,
                                       rule='long-list alignment: count mod 4')
        elif va == 0x409b40 and len(stack) >= 16:
            _, value, expression, width = struct.unpack_from('<4I', stack)
            width = {1:2, 2:4}.get(width, UNKNOWN)
            if not rows:
                continue
            discovery = next((d for d in discoveries if (d['value'], d['expression'], d['width']) ==
                              (value, expression, width)), {})
            rows[-1]['_emitted'] = True
            rows[-1]['entry_order'].append(dict(value=value, expression=expression,
                width='halfword' if width == 2 else 'long' if width == 4 else UNKNOWN,
                offset=number(e, 0x442de0), first_discovery_position=discovery.get('first_discovery_position', UNKNOWN),
                first_discovery_code_count=discovery.get('first_discovery_code_count', UNKNOWN)))
    for row in rows:
        row.pop('_emitted', None)
    return rows


def pool_state(event):
    names = ('pending_literal_bytes', 'code_span', 'carried_reservation', 'carried_distance')
    state = {name:number(event, 0x428b2c+i*4) for i, name in enumerate(names)}
    state.update(short_range=number(event, 0x428b3c, 1), new_short=number(event, 0x428b3d, 1),
                 forced_boundary=number(event, 0x428b40))
    return state


def decode_pool_plan(events, mapping):
    rows, active = [], None
    for e in events:
        if e.get('event') not in ('break', 'instruction'):
            continue
        va, regs = e['va'], e['registers']
        if va == 0x4025a0:
            stack = bytes.fromhex(e['stack']['hex'])
            ptr = int.from_bytes(stack[4:8], 'little') if len(stack) >= 8 else UNKNOWN
            active = dict(node=ir(e, ptr, mapping), state=pool_state(e), predicates=[])
            continue
        if va in (0x414470, 0x414228):
            if active is not None:
                reservation = regs['eax'] & 0xffff
                reservation = reservation if reservation < 32768 else reservation-65536
                if reservation:
                    node = active['node']
                    op = node['opcode'] if isinstance(node, dict) else None
                    predicates = active['predicates']
                    exceeded = [r for r in predicates if r['trigger'] == 'range']
                    trigger = ('end-of-section' if op == 0x11 else 'displacement-range-limit' if exceeded
                               else 'before-unconditional-branch/return' if op in (0x92,0x94,0x96,0x8e,0x21,0x22,0x24,0x9a)
                               else UNKNOWN)
                    row = dict(type='pool', decision='boundary-%d' % (len(rows)+1), phase='SHCPEP',
                               sequence=e['sequence'], offset=UNKNOWN, estimated_position=number(e, 0x4291dc), trigger=trigger,
                               dispatch='planner reservation', reservation=reservation, node=node,
                               state=active['state'], entry_order=[], outputs=[], size_limit=UNKNOWN,
                               dependencies=[dict(type=r['type'],phase=r['phase'],decision=r['decision']) for r in predicates],
                               scope='reservation at IR boundary; actual flush requires emitter association',
                               **provenance(mapping, 'optimized_pool_plan'))
                    rows.append(row)
            active = None
            continue
        if va not in (0x402d7d, 0x402e75, 0x402fca, 0x414e90):
            continue
        if va == 0x414e90:
            trigger, total, limit = 'branch-around', UNKNOWN, UNKNOWN
        else:
            total = regs['ebx'] if va == 0x402fca else regs['ecx']
            limit = regs['esi'] if va == 0x402fca else 0x3cc if va == 0x402d7d else 0x1ce
            total = total if total < 0x80000000 else total-0x100000000
            limit = limit if limit < 0x80000000 else limit-0x100000000
            trigger = 'range' if total > limit else 'postponed'
        row = dict(type='pool', decision='plan-%d' % (len(rows)+1), phase='SHCPEP',
                   sequence=e['sequence'], offset=UNKNOWN, estimated_position=number(e, 0x4291dc), trigger=trigger, dispatch=UNKNOWN,
                   total=total, limit=limit, entry_order=[], outputs=[], state=pool_state(e),
                   node=active['node'] if active else ir(e, regs['edi'], mapping),
                   scope='planning predicate; final flush association unknown',
                   flip=(dict(kind='range', bytes_shorter=total-limit,
                              condition='reduce estimated code plus literal reservation by at least %d bytes to postpone this range trigger' % (total-limit))
                         if trigger == 'range' and pool_state(e)['carried_distance'] != 0x400 else UNKNOWN),
                   **provenance(mapping, 'optimized_pool_plan' if va != 0x414e90 else 'insert_branch_around_pool'))
        rows.append(row)
        if active is not None:
            active['predicates'].append(row)
    return rows


def associate_pools(records):
    """Join phases only on a unique preserved IR identity, never relative event order."""
    def identity(node):
        if not isinstance(node, dict):
            return None
        key = tuple(node[k] for k in ('source_tag','source_file','source_line'))+(('return' if node['opcode'] in (0x21,0x22,0x96) else node['opcode']),)
        return key if any(key[:3]) else None
    plans = [r for r in records if r['type'] == 'pool' and r.get('dispatch') == 'planner reservation']
    for r in records:
        if r['type'] != 'pool' or r['phase'] != 'SHCASM':
            continue
        anchor = identity(r.get('boundary'))
        peers = [p for p in plans if anchor is not None and identity(p['node']) == anchor]
        if len(peers) == 1:
            p = peers[0]
            r['planner'] = p['decision']
            r['dependencies'].append(dict(type='pool',phase='SHCPEP',decision=p['decision']))
            r['planner_trigger'] = p['trigger']
            sentinel = p['state'].get('carried_distance') == 0x400
            r['trigger'] = ('before-unconditional-branch/return' if sentinel and p['trigger'] == 'displacement-range-limit'
                            else p['trigger'])
            r['trigger_evidence'] = 'associated planner reservation; boundary kind observed in final IR'
            flips = [x.get('flip') for x in records if any(x.get('decision') == dep['decision'] and x.get('phase') == dep['phase']
                     for dep in p['dependencies']) and isinstance(x.get('flip'), dict)]
            if len(flips) == 1:
                r['flip'] = flips[0]
            r['association'] = 'unique preserved IR source tag/file/line and opcode (including pseudo-return lowering)'
            # .ofb postpones a carried pool across opportunities until the next
            # boundary's range gate commits the preceding opportunity. Require
            # an immediate succeeding reservation and a non-sentinel range flip.
            index = plans.index(p)
            following = plans[index+1] if index+1 < len(plans) else None
            if following and following['trigger'] == 'displacement-range-limit':
                gates = [x for x in records if x['phase'] == 'SHCPEP' and any(
                         x.get('decision') == dep['decision'] for dep in following['dependencies'])
                         and x.get('trigger') == 'range' and isinstance(x.get('flip'), dict)]
                if len(gates) == 1:
                    r['trigger'] = 'displacement-range-limit'
                    r['trigger_evidence'] = 'next planner opportunity exceeds carried-span limit; flush emitted at this preceding opportunity'
                    r['dependencies'].append(dict(type='pool', phase='SHCPEP', decision=following['decision']))
                    r['flip'] = gates[0]['flip']



def emissions(events, mapping=None):
    rows = []
    for e in events:
        if e.get('event') not in ('break', 'instruction') or e.get('va') != 0x4163c0:
            continue
        stack = bytes.fromhex(e['stack']['hex'])
        if len(stack) < 8:
            continue
        node = ir(e, int.from_bytes(stack[4:8], 'little'), mapping)
        if isinstance(node, dict):
            rows.append(dict(offset=number(e, 0x442de0), node=node,
                             source_line=node['source_line'], sequence=e['sequence']))
    return rows


def normalized(text):
    parts = text.split(';')[0].strip().upper().split(None, 1)
    return parts[0]+' '+re.sub(r'\s+', '', parts[1]) if len(parts) == 2 else (parts[0] if parts else '')


def aligned_pairs(report):
    """Same raw-word SequenceMatcher objective as common.aligned_cost; pair replacement rows.
    Data rows participate in alignment but never become register evidence.
    """
    pairs = []
    for section in report.get('sections', []):
        left, right = section['original'], section['candidate']
        sm = difflib.SequenceMatcher(None, [r['bytes'] for r in left], [r['bytes'] for r in right], autojunk=False)
        for tag, a, b, c, d in sm.get_opcodes():
            for i in range(max(b-a, d-c)):
                pairs.append((left[a+i] if a+i < b else None, right[c+i] if c+i < d else None))
    return pairs


def identical_body_pairs(report):
    """An exact normalized sequence, not a heuristic correspondence or proof.
    Raw-word matching can align a displaced PC load with a later unrelated word,
    inventing an earlier insertion in an otherwise identical instruction body.
    """
    from matching.cost import body_word
    pairs = []
    for section in report.get('sections', []):
        left, right = ([r for r in section[k] if r.get('kind') == 'instruction' and not r.get('padding')]
                       for k in ('original', 'candidate'))
        if [body_word(r) for r in left] != [body_word(r) for r in right]:
            return None
        pairs.extend(zip(left, right))
    return pairs or None


def first_physical_difference(report):
    """Actual first differing image byte and the rows containing it, including data."""
    sides = []
    for key in ('original', 'candidate'):
        cells = {}
        for section in report.get('sections', []):
            for row in section[key]:
                for i, byte in enumerate(bytes.fromhex(row['bytes'])):
                    cells[row['address']+i] = (byte, row)
        sides.append(cells)
    address = next((a for a in sorted(sides[0].keys() | sides[1].keys())
                    if sides[0].get(a, (None,))[0] != sides[1].get(a, (None,))[0]), None)
    if address is None:
        return None, None
    return tuple(side.get(address, (None, None))[1] for side in sides), address


def needed_register(candidate, original, chosen, bank='R'):
    if not candidate or not original or candidate.get('kind') != 'instruction' or original.get('kind') != 'instruction':
        return UNKNOWN
    c, o = normalized(candidate['text']), normalized(original['text'])
    # Only an otherwise identical instruction with one consistent register substitution.
    for reg in range(16):
        if reg != chosen and re.sub(r'\b%s%d\b' % (bank, chosen), '%s%d' % (bank, reg), c) == o:
            return reg
    return chosen if c == o else UNKNOWN


def compute_flip(record):
    needed = record.get('needed')
    cands = record.get('candidates', [])
    target = next((c for c in cands if c['register'] == needed), None)
    if not target or needed == record.get('chosen') or 'recent' not in target['reasons'] or any(x in target['reasons'] for x in ('avoid', UNKNOWN)):
        return UNKNOWN
    if target['rank'] not in (3, 5):
        return UNKNOWN
    # Replay the rank comparator, including cached-age and observed scan-order ties.
    def score(c):
        rank = c['rank']-(1 if c is target else 0)
        age = c['age'] if rank in (1, 4, 5) else 0
        return (rank, age) if isinstance(age, int) else (rank, float('inf'))
    winner = min(cands, key=score)
    if winner is not target or any(c['age'] == UNKNOWN for c in cands if c['rank'] in (1, 4, 5)):
        return UNKNOWN
    return dict(kind='not-recent', register=needed, history_decision=target['history_decision'],
                condition='history decision must choose another register', holds=False)


def align(records, emitted, report):
    counts = Counter(r['offset'] for r in emitted if isinstance(r['offset'], int))
    by_offset = {r['offset']: r for r in emitted if counts.get(r['offset']) == 1}
    raw_pairs = aligned_pairs(report)
    body_pairs = identical_body_pairs(report)
    pairs = body_pairs if body_pairs is not None else raw_pairs
    code = next((s for s in report.get('sections', []) if s.get('section') == 'P'), None)
    code_rows = (code or {}).get('candidate', [])
    code_origin = code_rows[0]['address']-code_rows[0]['offset'] if code_rows else None
    transformed = report.get('recipe', {}).get('poolalign') not in (None, '-', '2')
    # Allocation template writes: unique C line + destination register only. Ambiguity stays unknown.
    for original, candidate in pairs:
        if not candidate or candidate.get('kind') != 'instruction':
            continue
        em = by_offset.get(candidate['offset'])
        if not em:
            continue
        line = em['source_line']
        matches = [r for r in records if r['type'] == 'register' and r['source_line'] == line
                   and isinstance(r['chosen'], int)
                   and re.search(r',R%d$' % r['chosen'], normalized(candidate['text']))]
        if len(matches) == 1:
            r = matches[0]
            r['outputs'].append(dict(candidate=candidate, original=original,
                                     evidence='emitter offset + unique source line + destination register'))
            needed = needed_register(candidate, original, r['chosen'])
            if needed != UNKNOWN:
                if r['needed'] == UNKNOWN or needed != r['chosen']:
                    r['needed'] = needed
                    r['flip'] = compute_flip(r)
        fmatches = [r for r in records if r['type'] == 'fpu_register' and r['source_line'] == line
                    and isinstance(r['chosen'], int)
                    and re.search(r',FR%d$' % r['chosen'], normalized(candidate['text']))]
        if len(fmatches) == 1:
            r = fmatches[0]
            r['outputs'].append(dict(candidate=candidate, original=original,
                                     evidence='emitter offset + unique source line + destination FR register'))
            needed = needed_register(candidate, original, r['chosen'], 'FR')
            if needed != UNKNOWN and (r['needed'] == UNKNOWN or needed != r['chosen']):
                r['needed'] = needed
                r['flip'] = compute_fp_flip(r)
        # Schedule/delay associations use source tag/opcode/file/line of emitted IR.
        for r in records:
            node = r.get('node') if r['type'] == 'schedule' else r.get('candidate') if r['type'] == 'delay_slot' else None
            if isinstance(node, dict) and all(node[k] == em['node'][k] for k in ('source_tag', 'opcode', 'source_line', 'source_file')):
                peers = [x for x in emitted if all(x['node'][k] == node[k] for k in ('source_tag', 'opcode', 'source_line', 'source_file'))]
                evidence = 'unique emitted IR identity'
                # Hoisted MOVs often share tag/opcode/file/line. Scheduler and
                # emitter here come from ONE SHCASM replay, where the captured
                # operand pointers can refine that identity. Never compare
                # these opaque pointers across compiler phases (e.g. delays)
                # or runs, infer operand values, or choose among duplicates.
                if (len(peers) > 1 and r['type'] == 'schedule' and r.get('phase') == 'SHCASM'
                        and all(isinstance(node.get(k), int) and node[k] != 0 for k in ('operand1', 'operand2'))
                        and isinstance(node.get('flags'), int)):
                    peers = [x for x in peers
                             if all(x['node'].get(k) == node[k] for k in ('operand1', 'operand2'))
                             and isinstance(x['node'].get('flags'), int)
                             and x['node']['flags'] & 3 == node['flags'] & 3]
                    evidence = 'unique same-SHCASM operand identities and width within shared IR source identity'
                if len(peers) == 1 and peers[0] is em:
                    r['outputs'].append(dict(candidate=candidate, original=original, evidence=evidence))
    for r in records:
        if r['type'] == 'pool':
            if r['phase'] == 'SHCASM':
                later = [x for x in code_rows if x['kind'] == 'instruction' and x['offset'] >= r['offset']]
                r['placement'] = 'end-of-section' if code_rows and not later else 'within-section' if code_rows else UNKNOWN
                if r['placement'] == 'end-of-section' and r['trigger'] in (UNKNOWN, 'before-unconditional-branch/return'):
                    r['trigger'] = 'end-of-section'
                    r['trigger_evidence'] = 'pool-after boundary with no later reachable code in section; historical planner unknown'
            for item in r['entry_order']:
                for original, candidate in raw_pairs:
                    if not transformed and candidate and candidate.get('kind') == 'data' and candidate['offset'] == item['offset'] and (
                            code_origin is None or candidate['address'] == code_origin+item['offset']):
                        r['outputs'].append(dict(candidate=candidate, original=original, evidence='pool writer output offset'))
    # A shifted PC-load is associated with the pool entry it addresses, even though
    # the entry itself may align later. Keep registers/opcodes distinct from displacement.
    from matching.cost import body_word
    for original, candidate in pairs:
        if not candidate or not candidate.get('pool') or not original or not original.get('pool'):
            continue
        if body_word(candidate) != body_word(original):
            continue
        offset = candidate['pool']['address']-code_origin if code_origin is not None else None
        pools = [r for r in records if r['type'] == 'pool' and r['phase'] == 'SHCASM'
                 and any((x['offset'] == offset if not transformed else
                          x['expression'] == 0 and x['value'] == candidate['pool'].get('value') and
                          {'halfword':2,'long':4}.get(x['width']) == candidate['pool']['width'])
                         for x in r['entry_order'])]
        if len(pools) == 1:
            r = pools[0]
            r['outputs'].append(dict(candidate=candidate, original=original, evidence='unique numeric entry after recipe alignment' if transformed else 'PC-relative load targets emitted entry'))
            if candidate['bytes'] != original['bytes'] and 'first_shifted_entry' not in r:
                r['first_shifted_entry'] = dict(candidate=candidate['pool'], original=original['pool'])
                a, b = candidate['pool'], original['pool']
                if a.get('value') is not None and a.get('value') == b.get('value') and a['width'] == b['width']:
                    delta = a['address']-b['address']
                    if delta:
                        r['flip'] = dict(kind='pool-position', bytes_shorter=delta,
                            condition='with unchanged entry order and padding/recipe, move this pool by %+d bytes by changing preceding body length or flush placement; this is a placement constraint, not a sufficient source edit' % -delta)
    physical_address = None
    if body_pairs is not None:
        diff, physical_address = first_physical_difference(report)
    else:
        diff = next(((o, c) for o, c in pairs if o is None or c is None or o['bytes'] != c['bytes']), None)
    if diff is None:
        return dict(type='first_difference', status='identical', decision=UNKNOWN)
    o, c = diff
    context_pairs = pairs if diff in pairs else raw_pairs
    at = context_pairs.index(diff) if diff in context_pairs else next(
        (i for i,(a,b) in enumerate(context_pairs) if (c is not None and b == c) or (o is not None and a == o)), 0)
    context = [dict(original=a, candidate=b) for a,b in context_pairs[max(0, at-3):at+4]]
    causes = [r for r in records if r['type'] == 'pool' and r['phase'] == 'SHCASM' and any(x['candidate'] == c for x in r['outputs'])]
    if not causes:
        causes = [r for r in records if r['type'] == 'register' and any(x['candidate'] == c for x in r['outputs'])]
    if not causes:
        causes = [r for r in records if r['type'] == 'fpu_register' and any(x['candidate'] == c for x in r['outputs'])]
    if not causes and c is not None and o is not None and c.get('kind') == 'instruction':
        # Several FR selections on one line (a macro or compound expression) defeat the unique
        # line+register association. For a pure FR substitution at the first difference, take
        # the earliest FR selection of the emitted line that chose that FR (verified on
        # match_0c0a24b0: decision 14, which the identical candidate flips through 'recent').
        em = by_offset.get(c['offset'])
        m = re.search(r',FR(\d+)$', normalized(c['text']))
        needed = needed_register(c, o, int(m[1]), 'FR') if m else UNKNOWN
        if em and m and needed not in (UNKNOWN, int(m[1])):
            sel = [r for r in records if r['type'] == 'fpu_register' and r['source_line'] == em['source_line']
                   and r['chosen'] == int(m[1])]
            if sel:
                r = sel[0]
                r['outputs'].append(dict(candidate=c, original=o, evidence=(
                    'ordinal heuristic: earliest of %d FR selections on line %s that chose FR%s '
                    '(several selections share the line; not a unique association)' % (len(sel), em['source_line'], m[1]))))
                r['needed'] = needed
                r['association'] = 'ordinal-heuristic'
                r['flip'] = compute_fp_flip(r)
                causes = [r]
    if not causes:
        causes = [r for r in records if r['type'] == 'global_colouring'
                  and any((c is not None and x['candidate'] == c) or (o is not None and x['original'] == o) for x in r['outputs'])]
    if not causes:
        causes = [r for r in records if any(x['candidate'] == c for x in r['outputs'])]
    cause = causes[0] if len(causes) == 1 else UNKNOWN
    return dict(type='first_difference', status='differs', address=physical_address if physical_address is not None else (o or c)['address'],
                candidate=c, original=o, decision=cause, aligned_context=context,
                alignment=('identical PC-displacement-normalized instruction bodies; first actual differing byte; data uses raw alignment'
                           if body_pairs is not None else 'raw-word order-preserving alignment; insertions/deletions explicit'))


def decision_distance(records, reference=None):
    """Comparable only when the reference decision can be identified again.
    Stable source text + occurrence anchors survive changed C line numbers. Unknown cannot win.
    """
    known = [r for r in records if r['type'] == 'register' and isinstance(r.get('needed'), int)]
    misses = sum(r['chosen'] != r['needed'] for r in known)
    progress = 1
    if reference:
        covered = {x['original']['address'] for r in known for x in r['outputs'] if x['original']}
        if not set(reference.get('required_outputs', [])) <= covered:
            return None
        flip = reference.get('flip')
        if isinstance(flip, dict):
            old = reference.get('history_anchor')
            addresses = set(reference.get('history_outputs', []))
            anchored = [r for r in records if r['type'] == 'register' and addresses.intersection(
                x['original']['address'] for x in r['outputs'] if x['original'])] if addresses else []
            if len(anchored) != 1:
                anchored = [r for r in records if r['type'] == 'register' and r.get('anchor') == old] if old and old != UNKNOWN else []
            if len(anchored) != 1:
                return None
            progress = int(anchored[0]['chosen'] == flip['register'])
    if not known and not reference:
        return None
    return misses*2+progress


def add_anchors(records):
    counts = Counter()
    for r in records:
        if r['type'] != 'register':
            continue
        # Unknown source lines must never align to another unknown line.
        if r['source'] == UNKNOWN:
            r['anchor'] = UNKNOWN
            continue
        key = re.sub(r'\s+', '', r['source'])
        counts[key] += 1
        r['anchor'] = [key, counts[key]]
    by_decision = {r['decision']:r for r in records if r['type'] == 'register'}
    for r in by_decision.values():
        h = by_decision.get(r['history_decision'])
        r['history_anchor'] = h.get('anchor') if h and h.get('anchor') != UNKNOWN else None


def render_first(first):
    if first.get('status') == 'identical':
        return 'first difference: none (identical)'
    def asm(row): return normalized(row['text']) if row else '<end>'
    lines = ['first difference %08x: candidate %s / original %s' %
             (first['address'], asm(first['candidate']), asm(first['original']))]
    if first['original'] is None and first['candidate'] is not None:
        lines[0] = 'first difference %08x: insertion (candidate has an extra instruction here): %s' % (
            first['address'], asm(first['candidate']))
    elif first['candidate'] is None and first['original'] is not None:
        lines[0] = 'first difference %08x: deletion (candidate omits this instruction): %s' % (
            first['address'], asm(first['original']))
    for pair in first.get('aligned_context', []):
        lines.append('  original %-36s | candidate %s' % (asm(pair['original']), asm(pair['candidate'])))
    if 'body_cost' in first:
        from matching.cost import cost_text, POOL_ONLY
        lines.append('cost='+cost_text(first))
        if first['body_cost'] == 0 and first['pool_cost']:
            lines.append(POOL_ONLY)
    r = first['decision']
    if not isinstance(r, dict):
        return '\n'.join(lines+['decision unknown (no unique emitted-instruction association)'])
    if r['type'] == 'fpu_register':
        return '\n'.join(lines+render_fpu(r))
    if r['type'] == 'global_colouring':
        return '\n'.join(lines+render_colouring(r, first))
    if r['type'] != 'register':
        if r['type'] == 'pool':
            lines.append('pool decision %s (%s): %s at offset %s' % (r['decision'], r['phase'], r['trigger'], r['offset']))
            if r.get('first_shifted_entry'):
                lines.append('  first shifted entry '+json.dumps(r['first_shifted_entry'], sort_keys=True))
            lines.append('  flip    '+json.dumps(r.get('flip', UNKNOWN), sort_keys=True))
            return '\n'.join(lines)
        return '\n'.join(lines+["%s decision %s (%s), rule %s" % (r['type'], r['decision'], r['phase'], r.get('rule', UNKNOWN))])
    reg = lambda x: 'R%d' % x if isinstance(x, int) else UNKNOWN
    lines += ['register decision %d (%s, C line %s: %s)' % (r['decision'], r['phase'], r['source_line'], r['source']),
              '  chose %s, original needs %s' % (reg(r['chosen']), reg(r['needed']))]
    ranks = []
    for c in r['candidates']:
        if c['rank'] == 6:
            continue
        reason = ', '.join(x+(': decision %s, line %s chose %s' % (c['history_decision'], c.get('history_source_line', UNKNOWN), reg(c['register'])) if x == 'recent' else '') for x in c['reasons'])
        ranks.append('%s=%s%s' % (reg(c['register']), c['rank'], ' ['+reason+']' if reason else ''))
    lines += ['  ranks   '+'  '.join(ranks),
              '  excluded '+' '.join('%s [%s]' % (reg(c['register']), c['reason']) for c in r['excluded']),
              '  rule    '+('lowest rank wins; ties go to the higher register' if r['chosen'] in range(4) and min(c['rank'] for c in r['candidates']) in (2,3) and all(c['rank'] not in (1,4,5) for c in r['candidates']) and not r['ascending'] else r['rule'])]
    f = r['flip']
    lines.append("  flip    %s wins if it is not 'recent': decision %s must pick another register" %
                 (reg(f['register']), f['history_decision']) if isinstance(f, dict) else '  flip    unknown')
    return '\n'.join(lines)


def render_fpu(r):
    reg = lambda x: 'FR%d' % x if isinstance(x, int) else UNKNOWN
    ranks = []
    for c in r['candidates']:
        reason = ', '.join(x+(': decision %s, line %s chose %s' % (c['history_decision'], c.get('history_source_line', UNKNOWN), reg(c['register'])) if x == 'recent' else '') for x in c['reasons'])
        ranks.append('%s=%s%s' % (reg(c['register']), c['rank'], ' ['+reason+']' if reason else ''))
    f = r['flip']
    return ['fpu register decision %s (%s temporary_fpr_select, C line %s: %s)' % (r['decision'], r['phase'], r['source_line'], r['source']),
            '  chose %s, original needs %s (previous selection %s)' % (reg(r['chosen']), reg(r['needed']), r['previous_register']),
            '  ranks   '+'  '.join(ranks),
            '  excluded '+' '.join('%s [%s]' % (reg(c['register']), c['reason']) for c in r['excluded']),
            '  rule    '+r['rule'],
            '  flip    '+(f['condition'] if isinstance(f, dict) else 'unknown')]


def render_colouring(r, first=None):
    out = ['global colouring decision %s (%s, function %s, %s nodes%s)' % (
        r['decision'], r['phase'], r.get('function', UNKNOWN), r['node_count'], ', truncated' if r.get('truncated') else '')]
    for m in r['misses']:
        out.append('  node %s (constant %s, priority %s, sorted %s, created %s): candidate %s, original %s' % (
            m['node'], m['value'], m['priority'], m['sorted_index'], m['creation_index'], m['chosen'], m['needed']))
        if m['rival'] != UNKNOWN:
            out.append('    competitor %s (constant %s, priority %s, sorted %s, created %s) holds %s%s' % (
                m['rival'], m['rival_value'], m['rival_priority'], m['rival_sorted_index'], m['rival_creation_index'],
                m['needed'], ' -- TIE' if m['tie'] else ''))
        if m.get('tie_break'):
            out.append('    tie     '+m['tie_break'])
        out.append('    flip    '+(m['flip']['condition'] if isinstance(m.get('flip'), dict) else 'unknown'))
    for t in r['ties']:
        out.append('  tie priority %s: sorted %s; created %s' % (t['priority'], ' '.join(t['sorted']), ' '.join(t['creation'])))
    out.append('  nodes   '+'  '.join('%s:%s/%s%s->%s' % (n['id'], n['weight'], n['priority'],
                                                       '=#%s' % n['value'] if n['value'] != UNKNOWN else '',
                                                       n['register'] if n['register'] != UNKNOWN else '-')
                                        for n in r['nodes']))
    out.append('  (id:weight/priority[=#constant]->register, in sorted order)')
    out.append('  rule    '+r['rule'])
    return out


def register_name(value):
    return 'R%d' % value if isinstance(value, int) else UNKNOWN


def relevant_records(records):
    """Transitive, typed dependencies only. Decision numbers are phase/type local."""
    first = next(r for r in records if r['type'] == 'first_difference')
    cause = first.get('decision')
    if not isinstance(cause, dict):
        return []
    selected, pending = [], [cause]
    while pending:
        r = pending.pop(0)
        if any((x['type'], x['phase'], x['decision']) == (r['type'], r['phase'], r['decision']) for x in selected):
            continue
        selected.append(r)
        deps = list(r.get('dependencies', []))
        if r['type'] == 'register':
            # Only dependencies actually named by ranks or a sufficient flip.
            ids = [c.get('history_decision') for c in r.get('candidates', []) if 'recent' in c.get('reasons', [])]
            if isinstance(r.get('flip'), dict):
                ids.append(r['flip'].get('history_decision'))
            deps += [dict(type='register', phase='SHCGEN', decision=i) for i in ids if i != UNKNOWN]
        for dep in deps:
            pending += [x for x in records if all(x.get(k) == dep[k] for k in ('type', 'phase', 'decision'))]
    return selected


def render(records, all_records=False):
    lines = [render_first(next(r for r in records if r['type'] == 'first_difference'))]
    selected = [r for r in records if r['type'] != 'first_difference'] if all_records else relevant_records(records)
    cause = next(r for r in records if r['type'] == 'first_difference').get('decision')
    for r in selected:
        if not all_records and r is cause and r['type'] == 'register':
            continue  # render_first already prints this decision in detail
        if r['type'] == 'register':
            ranks = ' '.join('R%s=%s[%s]' % (c['register'], c['rank'], ','.join(c['reasons'])) for c in r['candidates'])
            lines.append('register decision %s phase=%s line=%s chosen=%s needed=%s ranks %s' %
                         (r['decision'], r['phase'], r['source_line'], register_name(r['chosen']), register_name(r['needed']), ranks))
        elif r['type'] == 'fpu_register':
            if not all_records and r is cause:
                continue
            ranks = ' '.join('FR%s=%s[%s]' % (c['register'], c['rank'], ','.join(c['reasons'])) for c in r['candidates'])
            lines.append('fpu register decision %s phase=%s line=%s chosen=FR%s needed=%s ranks %s' %
                         (r['decision'], r['phase'], r['source_line'], r['chosen'],
                          'FR%d' % r['needed'] if isinstance(r['needed'], int) else UNKNOWN, ranks))
        elif r['type'] == 'global_colouring':
            if not all_records and r is cause:
                continue
            lines += render_colouring(r)
        elif r['type'] == 'schedule':
            lines.append('schedule decision %s picked=%s needed=%s ready=%s reason=%s' %
                         (r['decision'], r['picked'], r['needed'], r['ready_set'], r['reason']))
            lines.append('  priority_queue '+json.dumps(r['priority_queue'], sort_keys=True))
        elif r['type'] == 'delay_slot':
            lines.append('delay_slot decision %s line=%s status=%s rule=%s' %
                         (r['decision'], r['source_line'], r['status'], r['rule']))
        elif r['type'] == 'pool':
            lines.append('pool decision %s offset=%s trigger=%s dispatch=%s' %
                         (r['decision'], r['offset'], r['trigger'], r['dispatch']))
            lines.append('  planner=%s padding=%s size_limit=%s' % (r.get('planner', UNKNOWN), json.dumps(r.get('padding', UNKNOWN), sort_keys=True), r.get('size_limit', UNKNOWN)))
            if r.get('total') is not None:
                lines.append('  range total=%s limit=%s flip=%s' % (r.get('total'), r.get('limit'), json.dumps(r.get('flip', UNKNOWN), sort_keys=True)))
            for x in r['entry_order']:
                lines.append('  %s value=%08x first_discovery=%s offset=%s' %
                             (x['width'], x['value'], x['first_discovery_position'], x['offset']))
    if not all_records:
        omitted = sum(r['type'] != 'first_difference' for r in records)-len(selected)
        lines.append('%d remaining records (use --all to show them)' % omitted)
    return '\n'.join(lines)


def corresponding(records, old):
    """Match decision evidence by original output positions, then source/occurrence.
    No choice is made when multiple records fit either identifier.
    """
    same = [r for r in records if r['type'] == old.get('type')]
    addresses = {x['original']['address'] for x in old.get('outputs', []) if x['original']}
    hits = [r for r in same if addresses.intersection(x['original']['address'] for x in r.get('outputs', []) if x['original'])]
    if len(hits) == 1:
        return hits[0]
    anchor = old.get('anchor')
    hits = [r for r in same if anchor and anchor != UNKNOWN and r.get('anchor') == anchor]
    return hits[0] if len(hits) == 1 else None


def fingerprint(r):
    if r['type'] == 'register':
        return (r['chosen'], [(c['register'],c['rank'],c['reasons']) for c in r['candidates']])
    if r['type'] == 'schedule':
        return (r['cycle'],r['issue'])
    if r['type'] == 'delay_slot':
        return (r['accepted'],r['rule'])
    if r['type'] == 'pool':
        return (r['trigger'],[(x['value'],x['width'],x['first_discovery_position']) for x in r['entry_order']])
    return UNKNOWN


def append_log(unit, source, records, cost=None, channel='cli', directory=None):
    """One locked JSONL per unit across worktrees. Each observation includes a later outcome
    for the preceding observation and a source diff. Never infer causation from it.
    """
    directory = Path(directory or os.environ.get('SHCDBG_EXPLAIN_LOG', LOG_DIR))
    directory.mkdir(parents=True, exist_ok=True)
    if not re.fullmatch(r'[\w.]+', unit):
        raise ValueError('invalid unit log name')
    first = next(r for r in records if r['type'] == 'first_difference')
    row = dict(schema=1, type='observation', unit=unit, candidate_hash=hashlib.sha256(source.encode()).hexdigest(),
               channel=channel, cost=cost, first_difference=first, records=records, source=source)
    path = directory/(unit+'.jsonl')
    with path.open('a+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.seek(0)
        previous = None
        for line in stream:
            try:
                x = json.loads(line)
                if x.get('type') == 'observation': previous = x
            except ValueError:
                continue  # interrupted final line is not evidence
        if previous:
            row['change'] = '\n'.join(difflib.unified_diff(previous['source'].splitlines(), source.splitlines(),
                                                        fromfile=previous['candidate_hash'], tofile=row['candidate_hash'], lineterm=''))
            old = previous['first_difference'].get('decision')
            new = corresponding(records, old) if isinstance(old, dict) else None
            row['previous_outcome'] = dict(candidate_hash=previous['candidate_hash'],
                subsequent_better=cost is not None and previous.get('cost') is not None and cost < previous['cost'],
                decision_changed=fingerprint(old) != fingerprint(new)
                                 if isinstance(old, dict) and isinstance(new, dict) else UNKNOWN,
                matched=first['status'] == 'identical',
                decision_type=old.get('type', UNKNOWN) if isinstance(old, dict) else UNKNOWN)
        # Repair a partial tail before appending a complete record.
        stream.seek(0, 2)
        if stream.tell():
            stream.seek(stream.tell()-1)
            if stream.read(1) != '\n': stream.write('\n')
        stream.write(json.dumps(row, sort_keys=True)+'\n')
    return row


def record_outcome(unit, source, cost, matched, channel='pipeline', directory=None):
    """Cheap outcome for a normal compile. Changed decision stays unknown until recaptured."""
    directory = Path(directory or os.environ.get('SHCDBG_EXPLAIN_LOG', LOG_DIR))
    directory.mkdir(parents=True, exist_ok=True)
    if not re.fullmatch(r'[\w.]+', unit):
        raise ValueError('invalid unit log name')
    row = dict(schema=1, type='outcome', unit=unit, channel=channel,
               candidate_hash=hashlib.sha256(source.encode()).hexdigest(), cost=cost,
               matched=matched, decision_changed=UNKNOWN)
    with (directory/(unit+'.jsonl')).open('a+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.seek(0)
        previous = None
        for line in stream:
            try:
                x = json.loads(line)
                if x.get('type') == 'observation': previous = x
            except ValueError: pass
        if previous:
            row['previous_candidate_hash'] = previous['candidate_hash']
            row['subsequent_better'] = cost is not None and previous.get('cost') is not None and cost < previous['cost']
        stream.seek(0, 2)
        if stream.tell():
            stream.seek(stream.tell()-1)
            if stream.read(1) != '\n': stream.write('\n')
        stream.write(json.dumps(row, sort_keys=True)+'\n')
    return row


def stats(directory):
    counts = {k:Counter() for k in ('register_misses', 'delay_slot_rejections', 'pool_flush_triggers', 'pool_planning_predicates', 'changes')}
    observations, units, matches, outcomes = 0, set(), set(), 0
    for path in sorted(Path(directory).glob('*.jsonl')):
        for line in path.read_text().splitlines():
            try: row = json.loads(line)
            except ValueError: continue
            if row.get('type') == 'outcome':
                units.add(row['unit'])
                if row.get('matched'): matches.add(row['unit'])
                continue
            if row.get('type') != 'observation': continue
            observations += 1
            units.add(row['unit'])
            first = row['first_difference']
            if first['status'] == 'identical': matches.add(row['unit'])
            r = first.get('decision')
            if isinstance(r, dict) and r['type'] == 'register':
                needed = next((c for c in r['candidates'] if c['register'] == r['needed']), None)
                for reason in needed['reasons'] if needed else [UNKNOWN]: counts['register_misses'][reason] += 1
            for r in row.get('records', []):
                if r['type'] == 'delay_slot' and r['accepted'] is False: counts['delay_slot_rejections'][r['rule']] += 1
                if r['type'] == 'pool':
                    counts['pool_planning_predicates' if r.get('phase') == 'SHCPEP' else 'pool_flush_triggers'][r['trigger']] += 1
            outcome = row.get('previous_outcome', {})
            if outcome.get('subsequent_better') and outcome.get('decision_changed') is True:
                outcomes += 1
                counts['changes'][outcome.get('decision_type', UNKNOWN)+'\n'+row.get('change', '')] += 1
    return dict(schema=1, observations=observations, units=len(units), matched_units=len(matches),
                better_candidates_changing_decision=outcomes, **{k:dict(sorted(v.items())) for k,v in counts.items()})


def capture(source, run_dir):
    import shcdbg
    with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink):
        # The registers recipe plus temporary_fpr_select (entry, rank, winner). Explicit
        # --break replaces the recipe's list, so its four points are repeated here.
        rc = shcdbg.main(['run', str(source), '--out', str(run_dir), '--recipe', 'registers',
            '--break', '0x413f60,0x414061,0x41412a,0x40fad5,0x414170,0x414222,0x4142e8,0x40f9fd,0x40fa23',
            '--dump', '0x468178:32', '--dump', '0x4681a0:96', '--dump', '[esp+0x68]:48',
            '--dump', '0x46821e:2', '--dump', '0x4686f6:2', '--dump', '0x4691c5:1', '--dump', '0x4686c0:4',
            '--dump', '0x468190:2', '--dump', '0x4691e0:96'])
    if rc: raise RuntimeError('register capture failed')
    streams = {'register':shcdbg.events(run_dir/'replay_events.jsonl')}
    # Extra emitter breakpoint extends the existing schedule recipe with final IR provenance.
    extra = dict(schedule=['--break','0x41dc89,0x41de0d,0x4163c0', '--dump','0x442e04:4',
                          '--dump','0x43ede0:384','--dump','0x445d80:4096','--dump','0x446d80:3328',
                          '--dump','[esp+4]:28', '--dump','0x442de0:4'],
                 **{'delay-slot':['--break','0x40fab0,0x41028b,0x410432,0x4104b1,0x4104c0,0x410980,0x410db0,0x402d7d,0x402e75,0x402fca,0x414e90,0x4025a0,0x414470,0x414228',
                    '--dump','[esp+4]:64','--dump','[esp+8]:32','--dump','esi:28','--dump','edi:28',
                    '--dump','0x42a200:8','--dump','0x429000:8','--dump','0x42a228:16','--dump','0x428b2c:24','--dump','0x4291dc:4'],
                    'pools':['--break','0x40c4fe,0x409870,0x409b40,0x409510,0x40998c,0x4099a5',
                              '--dump','esp+0x10:28','--dump','0x447ee0:12','--dump','0x442de0:32']})
    for name, phase in [('schedule','SHCASM'), ('delay-slot','SHCPEP'), ('pools','SHCASM')]:
        with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink):
            rc = shcdbg.main(['replay', str(run_dir), '--phase', phase, '--recipe', name, *extra[name]])
        if rc: raise RuntimeError(name+' capture failed')
        streams[name] = shcdbg.events(run_dir/'replay_events.jsonl')
    # SHCMDL global colouring: priority sort before/after, colour commits, serializer.
    with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink):
        rc = shcdbg.main(['replay', str(run_dir), '--phase', 'SHCMDL', '--limit', '20000', *colouring_capture_args()])
    if rc: raise RuntimeError('colouring capture failed')
    streams['colouring'] = shcdbg.events(run_dir/'replay_events.jsonl')
    if any(e.get('event') == 'limit' for ev in streams.values() for e in ev):
        raise RuntimeError('debugger event budget truncated; explanation unavailable')
    return streams


def explain(source, diagnosis=None, channel='cli', log=True):
    """Capture and diagnose source, without editing input."""
    try:
        import common
    except ImportError:
        return _explain(Path(source).resolve(), diagnosis, channel, log)
    source = Path(source).resolve()
    original = source.read_bytes()
    text = original.decode()
    mapped = common.apply_renames(text)
    if mapped == text:
        return _explain(source, diagnosis, channel, log)
    # Keep relative quoted includes resolvable. The private sibling is removed
    # on every exit; the user's historical candidate and its hash are retained.
    fd, name = tempfile.mkstemp(prefix='explain_normalized_', suffix='.c', dir=source.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            out.write(mapped)
        result = _explain(Path(name), diagnosis, channel, log)
        if source.read_bytes() != original:
            raise ValueError('candidate changed during explanation')
        for row in result:
            row['original_candidate_hash'] = hashlib.sha256(original).hexdigest()
            # The private sibling's random name is not evidence: key its hash by the
            # candidate's own path so repeated explanations are byte-identical.
            if isinstance(row.get('inputs'), dict) and name in row['inputs']:
                row['inputs'] = {(str(source) if k == name else k): v for k, v in row['inputs'].items()}
        return result
    finally:
        Path(name).unlink(missing_ok=True)


def _explain(source, diagnosis=None, channel='cli', log=True):
    source = Path(source).resolve()
    text = source.read_text()
    m = re.match(r'/\* @unit ([0-9a-fA-F]{8})-([0-9a-fA-F]{8})', text)
    if not m: raise ValueError('candidate requires a first-line @unit header')
    unit = 'match_'+m[1].lower()
    # Temporary compiler snapshots never accumulate across variants/worktrees.
    headers = {}
    pending = [source]
    while pending:
        path = pending.pop()
        if path in headers:
            continue
        headers[path] = hashlib.sha256(path.read_bytes()).hexdigest()
        for name in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(), re.M):
            header = next((p.resolve() for p in (path.parent/name, ROOT/'include'/name, ROOT/'src'/name) if p.is_file()), None)
            if header is None:
                raise ValueError('unresolved header: '+name)
            pending.append(header)
    with tempfile.TemporaryDirectory(prefix='shc_explain_') as tmp:
        streams = capture(source, Path(tmp)/'capture')
        mapping = json.loads((HERE/'internals.json').read_text())
        records = (decode_registers(streams['register'], text, mapping)
                   +decode_fp_registers(streams['register'], text, mapping)
                   +decode_global_colouring(streams['colouring'], text, mapping)
                   +decode_schedule(streams['schedule'], mapping)
                   +decode_delays(streams['delay-slot'], mapping)+decode_pools(streams['pools'], mapping)
                   +decode_pool_plan(streams['delay-slot'], mapping))
        if diagnosis:
            report = json.loads(Path(diagnosis).read_text())
        else:
            raise ValueError('standalone mode requires --diagnosis <diagnosis.json>')
        if not report.get('sections'): raise ValueError('diagnosis has no aligned sections')
        if report.get('recipe', {}).get('source', {}).get('sha256') != hashlib.sha256(text.encode()).hexdigest():
            raise ValueError('diagnosis source hash differs from candidate')
        if any(hashlib.sha256(p.read_bytes()).hexdigest() != sha for p, sha in headers.items()):
            raise ValueError('candidate/header changed during explanation')
        associate_pools(records)
        colouring_misses(records, report)
        add_anchors(records)
        first = align(records, emissions(streams['schedule'], mapping), report)
        try:
            from matching.cost import split_cost
            first.update(split_cost(report))
        except ImportError:
            pass
        records.append(first)
        map_hash = hashlib.sha256((HERE/'internals.json').read_bytes()).hexdigest()
        for r in records:
            r.update(schema=1, inputs={str(p):sha for p,sha in headers.items()}, unit=unit, candidate_hash=hashlib.sha256(text.encode()).hexdigest(), map_sha256=map_hash,
                     probe_extension_sha256=hashlib.sha256((HERE/'docs/explain-map.md').read_bytes()).hexdigest())
        if log:
            try:
                import common
                cost_val = common.aligned_cost(report)
            except ImportError:
                cost_val = None
            try:
                append_log(unit, text, records, cost_val, channel)
            except OSError as e:
                first['log_error'] = str(e)[:240]
        return records


def best_effort(source, diagnosis=None, channel='pipeline', timeout=8):
    """Isolated worker; timeout interrupts Python so shcdbg kills its owned compiler group."""
    command = [sys.executable, str(Path(__file__).resolve()), str(source), '--format', 'jsonl', '--channel', channel]
    if diagnosis and Path(diagnosis).is_file(): command += ['--diagnosis', str(diagnosis)]
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGINT)
        try: proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
        return None, 'timeout after %ss' % timeout
    if proc.returncode:
        return None, (err.strip().splitlines() or ['worker failed'])[-1][:240]
    try: return [json.loads(line) for line in out.splitlines()], None
    except ValueError: return None, 'invalid worker JSONL'


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('input')
    p.add_argument('--candidate', default='best.c')
    p.add_argument('--format', choices=['text','jsonl'], default='text')
    p.add_argument('--all', action='store_true', help='show every decision in text output; JSONL always includes all records')
    p.add_argument('--diagnosis', type=Path)
    p.add_argument('--channel', default='cli')
    p.add_argument('--log-dir', type=Path, default=None)
    p.add_argument('--no-log', action='store_true')
    args = p.parse_args(argv)
    if args.input == 'stats':
        print(json.dumps(stats(args.log_dir or os.environ.get('SHCDBG_EXPLAIN_LOG', LOG_DIR)), indent=2))
        return 0
    if args.log_dir: os.environ['SHCDBG_EXPLAIN_LOG'] = str(args.log_dir)
    try:
        # The probe map is SHC 5.1r08's (docs/explain-map.md); refuse other releases.
        import shcdbg
        import profiles
        profiles.require_release(shcdbg.DEFAULT_SDK, ['SHCGEN', 'SHCPEP', 'SHCASM', 'SHCMDL'],
                                 '5.1r08', 'explain.py')
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    source = Path(args.input)
    if source.is_dir():
        job = json.loads((source/'job.json').read_text())
        source = source/args.candidate
        if source.read_text().splitlines()[0].strip() != job['header'].strip():
            p.error('candidate header differs from job.json')
    try:
        records = explain(source, args.diagnosis, args.channel, not args.no_log)
        print('\n'.join(json.dumps(r, sort_keys=True) for r in records) if args.format == 'jsonl' else render(records, args.all))
    except (OSError, ValueError, RuntimeError, KeyError) as e:
        print('explain: '+str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
