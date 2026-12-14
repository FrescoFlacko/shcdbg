#!/usr/bin/env python3
"""Trace the three compiler decisions that trace4 (2026-11-15) needed, on any C file.

    python3 tools/shcdbg/decision_trace.py cache  FILE.c [--header H]
    python3 tools/shcdbg/decision_trace.py match  FILE.c [--header H] [--line N]
    python3 tools/shcdbg/decision_trace.py nodes  FILE.c [--header H] [--function K]
                                                  [--want A,B,...] [--simulate]
    python3 tools/shcdbg/decision_trace.py hoist  FILE.c [--header H] [--dump]
    python3 tools/shcdbg/decision_trace.py order  FILE.c [--header H] [--line N]
    python3 tools/shcdbg/decision_trace.py place  FILE.c [--header H]

cache  SHCGEN register caches (GPR R0..R3 at 0x4681a0, FR0..FR3 at 0x4691e0; 24-byte entries,
       +9 bit 0x40 = constant) at every FR temporary selection (0x414170 / winner 0x4142e8),
       plus constant-cache stores (0x417cb0) and variable-cache stores (0x417a10). A selection
       ranks a cached FR0..FR3 4 and an empty one 2 (the scan goes FR3..FR0 after FR4..FR15),
       so which constants are still cached decides FR3 versus a lower FR.
match  SHCGEN template matcher 0x40c800: the node and its children (IR opcode, type), the
       children's states (info+1: 0 in a register, 1 in its designated location, 2 constant,
       3 not yet evaluated / memory), the sub-table row and column and the chosen template with
       its decoded instruction list (op, operand slots: a9 = left, aa = right, 5e/5f = temps).
nodes  SHCMDL global colouring per function: nodes in creation order with kind, weight,
       priority (= weight - mean weight of interfering nodes, FUN_0041c290), the origin operand
       (type 0 = constant, value = the constant; type 1/4 = symbol, value = per-function
       ordinal), the interference list, the sorted position and the register. --simulate
       replays the unstable quicksort (first-element pivot) and lists every single change
       (priority +-1..3, removal, an added node, a creation swap) that makes the sorted prefix
       equal --want (node ids in sorted order, e.g. c6,c3,c1,c4,c10,c5,c12).
hoist  SHCMDL's own tree dumps (the debug word at common-state offset 0x12c, read at 0x403a6b, set
       to 2 in the replayed .cmn): read tree, after merge tree (tail calls are marked
       `call tail` here), after glbx_cnt tree and write tree. The glbx_cnt pass (0x40f180) moves an
       expression that occurs at least twice into a temporary `symx:-N` assigned at the common
       dominator of its occurrences (0x40fee0, dominator 0x410640, kill checks 0x4102c0/0x410410/
       0x4104e0/0x4105a0). An expression met first inside the 2nd+ operand of ?:, && or || is not
       registered (0x40f490 raises the guard 0x456f54), so it is never hoisted. The summary lists
       every temporary with its expression, line and uses; --dump prints the full dumps.
order  SHCGEN expression evaluation order: every node entering the evaluator 0x403c50 (called by the
       binary-node handler 0x40b2c0 for the left child (+0x10) and then the right child (its +0x14
       sibling), i.e. in SHCMDL's write-tree operand order), with its destination hint, the register
       mask at info+0x12 (0x0010 = R4) that 0x40b2c0 copies from the parent to a child whose own
       +0x12/+0x20 are zero. The first child evaluated under a hint claims that register.
place  Where SHCMDL inserts the initial load of every coloured constant/symbol node (debug word 0x2000000,
       "register allocation after tree": an `assign tmpN = value` with flag 0x0002). The live range of such a
       node is its first..last use in SHCMDL's linear order; the init goes into the comma of the first
       statement, in the innermost statement that contains every use, that contains a use (a switch head
       for uses inside one switch). If the range contains the label of a merge-pass cross-jump (an unnamed
       `goto` with a dummy pp=2 constant, listed by this command), the node is live from the function top
       and its init is a statement of the outer block. Verified on match_0c0cf944 (accepted).

Ordinals (verified on match_0c031a94 control s1): every identifier gets a per-function number
at its first reference in the function, in source order; an initialised declaration counts
as a reference, an uninitialised one does not. Hoisted constants and symbols are created in
ascending key order (constant value, symbol ordinal; a constant before a symbol of the same
key); variable nodes are created first and their order does not follow declarations.

The run uses the repository compiler flags and the unit header (first line or --header);
no target compile is spent. Addresses are SHC 5.1 Release08: the tool refuses any other
SHCGEN/SHCMDL (SHA-256 check) and points to the profile-driven shcdbg.py recipes instead.
"""
import argparse
import contextlib
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import shcdbg  # noqa: E402
import profiles  # noqa: E402
from decode import read_dump  # noqa: E402

DEFAULT_HEADER = '/* @unit 0c000000-0c000100 @fill 00 */'
SHCGEN_PE = next((p for p in shcdbg.DEFAULT_SDK.glob('*') if p.name.lower() == 'shcgen.exe'),
                 shcdbg.DEFAULT_SDK/'SHCGEN.EXE')

# ---------------------------------------------------------------- helpers

def s16(b, o=0):
    return struct.unpack_from('<h', b, o)[0]


def u32(b, o=0):
    return struct.unpack_from('<I', b, o)[0]


def dumps(e):
    return [bytes.fromhex(d['hex']) for d in e.get('dumps', [])]


def node_label(b):
    if len(b) < 6:
        return '-'
    op = chr(b[0]) if 32 < b[0] < 127 else '%02x' % b[0]
    return '%s/%02x' % (op, b[5])


def run_capture(src, header, phase, breaks, dump_exprs, limit=20000):
    """Compile `src` under shcdbg, replay `phase` with breakpoints; returns the event list."""
    with tempfile.TemporaryDirectory(prefix='dtrace') as t:
        run = Path(t)/'r'
        args = ['run', str(src), '--unit-header', header, '--out', str(run), '--phase', phase,
                '--break', ','.join('0x%x' % b for b in breaks), '--limit', str(limit)]
        for d in dump_exprs:
            args += ['--dump', d]
        with contextlib.redirect_stdout(io.StringIO()):
            rc = shcdbg.main(args)
        if rc:
            log = run/'compile.log'
            raise SystemExit('compile/capture failed' + (': ' + log.read_text()[-800:] if log.exists() else ''))
        return shcdbg.events(run/'replay_events.jsonl'), None


# ---------------------------------------------------------------- hoist

MDL_DEBUG_WORD = 2 + 0x12c   # .cmn: 2-byte size prefix, options struct; SHCMDL copies +0x12c to 0x456994


def mdl_dumps(src, header, word=2):
    """Compile under shcdbg, then rerun SHCMDL on its saved inputs with the debug word set;
    returns SHCMDL's printed tree dumps (text)."""
    import re, subprocess
    with tempfile.TemporaryDirectory(prefix='dthoist') as t:
        run = Path(t)/'r'
        with contextlib.redirect_stdout(io.StringIO()):
            rc = shcdbg.main(['run', str(src), '--unit-header', header, '--out', str(run)])
        if rc:
            log = run/'compile.log'
            raise SystemExit('compile failed' + (': ' + log.read_text()[-800:] if log.exists() else ''))
        manifest = json.loads((run/'manifest.json').read_text())
        _, phase = shcdbg.select_phase(manifest, 'SHCMDL')
        work = shcdbg.restore(run, phase)
        cmn = shcdbg.host(re.findall(r'"([^"]+)"', phase['command_line'])[-1])
        b = bytearray(cmn.read_bytes())
        if not re.match(rb'\d\d-[A-Z][a-z]{2}-\d{4}', bytes(b[0xf2:0xfd])):
            raise SystemExit('unexpected .cmn layout (compile date not at 0xf2)')
        b[MDL_DEBUG_WORD:MDL_DEBUG_WORD+4] = struct.pack('<I', word)
        cmn.write_bytes(bytes(b))
        env = shcdbg.debug_env()
        env.update(phase['environment'])
        wibo = shcdbg.DEFAULT_ROOT/'bin/wibo-dbg'
        p = subprocess.run([str(wibo), '--cmdline', phase['command_line'], phase['path']], cwd=work,
                           env=env, capture_output=True, timeout=120)
        return p.stdout.decode('latin-1')


def split_dumps(text):
    """[(function name, stage, [lines])] in print order."""
    import re
    out = []
    for block in text.split('----------------------TREE DUMP----------------------'):
        lines = [l for l in block.splitlines() if l.strip()]
        if len(lines) < 2:
            continue
        m = re.match(r'\s*< (.*) >', lines[0])
        f = re.search(r'\+func symx:\d+\("([^"]*)"\)', lines[1])
        if m and f:
            out.append((f.group(1), m.group(1), lines[1:]))
    return out


def subtree(lines, i):
    """Lines of the node at lines[i] and its children (by the dump's indentation)."""
    import re
    col = lambda l: len(re.match(r'[ |]*', l).group(0))
    c = col(lines[i]); j = i + 1
    while j < len(lines) and col(lines[j]) > c:
        j += 1
    return lines[i:j]


def compact(node_lines):
    """One-line prefix form of a dumped subtree: op(child, ...) with id names and constants."""
    import re
    items = []
    for l in node_lines:
        m = re.match(r'([ |]*)\+(\S+)', l)
        depth = len(m.group(1)) // 3
        op = m.group(2)
        n = re.search(r'symx:(-?\d+)\("([^"]*)"\)', l)
        v = re.search(r'val\[([^\]]*)\]', l)
        if op == 'id' and n:
            op = n.group(2) or 'tmp%s' % n.group(1)
        elif op == 'const' and v:
            op = v.group(1)
        items.append((depth, op))
    def build(k):
        d, op = items[k]; kids = []; j = k + 1
        while j < len(items) and items[j][0] > d:
            if items[j][0] == d + 1:
                kids.append(build(j))
            j += 1
        return op + ('(' + ', '.join(kids) + ')' if kids else '')
    return build(0) if items else ''


def hoist_summary(dumps):
    import re
    rows = []
    for fn, stage, lines in dumps:
        if stage != 'after glbx_cnt tree':
            continue
        for i, l in enumerate(lines):
            m = re.match(r'([ |]*)\+assign ', l)
            if not m or i + 2 >= len(lines):
                continue
            t = re.search(r'\+id .*symx:(-\d+)\(""\)', lines[i+1])
            if not t:
                continue
            k = t.group(1)
            expr = compact(subtree(lines, i+2))
            uses = sum(1 for x in lines if re.search(r'symx:%s\(""\)' % k, x)) - 1
            line = re.search(r'nline=(\d+)', ''.join(subtree(lines, i+2)))
            rows.append((fn, 'tmp%s' % k, expr, line.group(1) if line else '?', uses))
    tails = []
    for fn, stage, lines in dumps:
        if stage == 'after merge tree':
            for l in lines:
                if '+call tail' in l:
                    tails.append((fn, re.search(r'nline=(\d+)', l).group(1)))
    return rows, tails


def show_hoist(src, header, full=False):
    text = mdl_dumps(src, header)
    dumps = split_dumps(text)
    if full:
        print(text)
    rows, tails = hoist_summary(dumps)
    print('glbx_cnt temporaries (function, temp, expression, first source line, uses):')
    for r in rows:
        print('  %-24s %-6s %-48s line %-4s uses %d' % r)
    if not rows:
        print('  none')
    print('calls marked tail by SHCMDL (function, line): ' +
          (', '.join('%s:%s' % t for t in tails) or 'none'))


# ---------------------------------------------------------------- order

ORDER_BREAKS = (0x403c50,)
ORDER_DUMPS = ['[esp+4]:8', '[[esp+4]+0x28]:48', '0x46821e:2']


# ---------------------------------------------------------------- place

RA_WORD = 0x2000000   # SHCMDL debug bit: "register allocation before/after tree" dumps


def placement_summary(text):
    """Parse SHCMDL's register-allocation dumps (debug word 0x2000000).

    Returns (inits, merges): inits = [(function, lreg, value, where, line)] for every node-init assign
    (`assign ... flag:0x0002` with a `symx:-N` target) in the "after" tree, where `where` is 'function top'
    when the assign is a direct statement of the function's outer block, else the statement (op:line)
    whose comma received it; merges = [(function, label, line)] for every cross-jump goto (an unnamed
    `goto symx:N("")` that the merge pass created) in the "before" tree."""
    import re
    inits, merges = [], []
    pieces = re.split(r'===== TARGET FUNCTION NAME <([^>]*)> =====', text)
    for fn, body in zip(pieces[1::2], pieces[2::2]):
        before = body.split('< register allocation after tree >')[0]
        for l in before.splitlines():
            m = re.search(r'\+goto symx:(\d+)\(""\)', l)
            if m:
                merges.append((fn, m.group(1), None))
        after = body.split('< register allocation after tree >', 1)[1] if '< register allocation after tree >' in body else ''
        after = after.split('TREE DUMP')[0].splitlines()
        stack = []
        for i, l in enumerate(after):
            m = re.match(r'([ |]*)\+(\w+)', l)
            if not m:
                continue
            depth = len(m.group(1)) // 3
            ln = re.search(r'nline=(\d+)', l)
            stack = stack[:depth] + [(m.group(2), ln.group(1) if ln else None)]
            if m.group(2) != 'assign' or 'flag:0x0002' not in l or i + 2 >= len(after):
                continue
            tgt = re.search(r'symx:(-\d+)\(""\) lreg:(-?\d+)', after[i + 1])
            if not tgt:
                continue
            src = after[i + 2] + (after[i + 3] if i + 3 < len(after) else '')
            v = re.search(r'val\[(-?\d+)\]', after[i + 2]) or re.search(r'symx:\d+\("(\w+)"\)', src)
            value = v.group(1) if v else '?'
            outer = [s for s in stack[:-1] if s[0] != 'comma']
            if len(stack) == 3 and stack[1][0] == 'block':
                where, line = 'function top', None
            elif len(outer) <= 2:
                # a comma that is itself a statement of the outer block: the next statement's line
                line = next((re.search(r'nline=(\d+)', x).group(1) for x in after[i:]
                             if re.match(r'      \+', x) and 'nline=' in x), None)
                where = 'statement:%s' % (line or '?')
            else:
                op, line = outer[-1]
                where = '%s:%s' % (op, line or '?')
            inits.append((fn, int(tgt.group(2)), value, where, line))
    return inits, merges


def show_place(src, header):
    text = mdl_dumps(src, header, RA_WORD)
    inits, merges = placement_summary(text)
    print('SHCMDL node inits (function, logical register, value or symbol, inserted at):')
    for fn, lreg, value, where, _ in inits:
        print('  %-24s lreg %-3d %-14s %s' % (fn, lreg, value, where))
    print('cross-jump gotos from the merge pass (function, label):', 'none' if not merges else '')
    for fn, label, _ in merges:
        print('  %-24s L%s' % (fn, label))
    if merges:
        print('  (a node whose first..last use range contains such a label is live from the function top)')


def mask_regs(m):
    return ','.join('R%d' % i for i in range(16) if m & (1 << i)) or '-'


def decode_order(events):
    rows = []
    for e in events:
        if e.get('event') != 'break' or e['va'] != 0x403c50:
            continue
        d = dumps(e)
        if len(d) < 3 or len(d[2]) < 2 or len(d[0]) < 6 or len(d[1]) < 0x22:
            continue
        node, info = d[0], d[1]
        rows.append(dict(line=s16(d[2]), op=chr(node[0]) if 32 < node[0] < 127 else '%02x' % node[0],
                         type=node[5], state=info[1], hint=struct.unpack_from('<H', info, 0x12)[0],
                         hint2=struct.unpack_from('<H', info, 0x20)[0]))
    return rows


def show_order(rows, line=None):
    for r in rows:
        if line is not None and r['line'] != line:
            continue
        print('L%-4d %-2s type %02x state %d hint %-10s hint2 %s' % (r['line'], r['op'], r['type'], r['state'],
              mask_regs(r['hint']), mask_regs(r['hint2'])))


# ---------------------------------------------------------------- cache

CACHE_BREAKS = (0x417a10, 0x417b7a, 0x417cb0, 0x414170, 0x4142e8)
CACHE_DUMPS = ['[esp+4]:48', '0x4691e0:96', '0x4681a0:96', '0x46821e:2']


def cache_entries(c, bank):
    out = []
    for i in range(4):
        en = c[i*24:i*24+24]
        if len(en) < 24 or (en[9] == 0 and u32(en) == 0):
            continue
        if en[9] & 0x40:
            out.append('%s%d=#%08x@%d' % (bank, i, u32(en), u32(en, 12)))
        else:
            out.append('%s%d=v%d+%d:%02x@%d' % (bank, i, s16(en), s16(en, 4), en[8], u32(en, 12)))
    return out


def decode_cache(events):
    """Rows: dict(kind, line, ...) for FR selections, winners, constant and variable stores."""
    rows = []
    for e in events:
        if e.get('event') != 'break':
            continue
        va = e['va']; d = dumps(e); r = e['registers']
        st = bytes.fromhex(e.get('stack', {}).get('hex', ''))
        line = s16(d[3]) if len(d) > 3 and len(d[3]) > 1 else None
        if va == 0x414170 and len(st) >= 12:
            rows.append(dict(kind='fr_select', line=line, excluded=u32(st, 4) & 0xffff,
                             preferred=u32(st, 8) & 0xffff, fr=cache_entries(d[1], 'FR'),
                             gpr=cache_entries(d[2], 'R')))
        elif va == 0x4142e8:
            rows.append(dict(kind='fr_chosen', line=line, register='FR%d' % ((r['ebx'] & 0xffff) - 16)))
        elif va == 0x417cb0 and len(st) >= 12:
            rows.append(dict(kind='const_store', line=line, register=s16(st, 8), value=u32(d[0], 4)))
        elif va == 0x417a10 and len(st) >= 12:
            n = d[0]
            rows.append(dict(kind='var_store', line=line, register=s16(st, 8), id=s16(n, 2), offset=s16(n, 0x24)))
    return rows


def show_cache(rows):
    for r in rows:
        if r['kind'] == 'fr_select':
            print('L%-4s FR select  excl=%04x pref=%04x  cache: %s | %s' % (
                r['line'], r['excluded'], r['preferred'], ' '.join(r['fr']) or '(FR empty)', ' '.join(r['gpr']) or '(R empty)'))
        elif r['kind'] == 'fr_chosen':
            print('       -> %s' % r['register'])
        elif r['kind'] == 'const_store':
            print('L%-4s cache constant %08x in reg id %d' % (r['line'], r['value'], r['register']))
        elif r['kind'] == 'var_store':
            print('L%-4s cache variable %d+%d in reg id %d' % (r['line'], r['id'], r['offset'], r['register']))


# ---------------------------------------------------------------- match

MATCH_BREAKS = (0x40c800, 0x40c9c3, 0x40ca48, 0x40ca60)
MATCH_DUMPS = ['[esp+4]:48', '[[esp+4]+0x10]:48', '[[[esp+4]+0x10]+0x14]:48', '0x46821e:2',
               '[[[esp+4]+0x10]+0x28]:4', '[[[[esp+4]+0x10]+0x14]+0x28]:4']


def decode_match(events):
    rows = []
    cur = None
    for e in events:
        if e.get('event') != 'break':
            continue
        va = e['va']; d = dumps(e); r = e['registers']
        st = bytes.fromhex(e.get('stack', {}).get('hex', ''))
        if va == 0x40c800:
            cur = dict(line=s16(d[3]) if len(d) > 3 and len(d[3]) > 1 else None, node=node_label(d[0]),
                       left=node_label(d[1]) if len(d) > 1 else '-', right=node_label(d[2]) if len(d) > 2 else '-',
                       after_children=(st[16] == 0) if len(st) > 16 else None)
            rows.append(cur)
        elif cur is None:
            continue
        elif va == 0x40c9c3:
            cur.update(left_state=r['eax'] & 0xff, right_state=r['ebx'] & 0xff, table=r['ecx'])
        elif va == 0x40ca48:
            cur.update(row=struct.unpack('<h', struct.pack('<H', r['edi'] & 0xffff))[0],
                       col=struct.unpack('<h', struct.pack('<H', r['esi'] & 0xffff))[0])
        elif va == 0x40ca60:
            cur['template'] = r['edx']
    return rows


def pe_reader(path=SHCGEN_PE):
    b = path.read_bytes()
    pe = u32(b, 0x3c)
    nsec = struct.unpack_from('<H', b, pe+6)[0]
    opt = struct.unpack_from('<H', b, pe+20)[0]
    base = u32(b, pe+24+28)
    secs = []
    for i in range(nsec):
        _, vs, va, rs, ra = struct.unpack_from('<8sIIII', b, pe+24+opt+40*i)
        secs.append((va+base, vs, ra, rs))

    def rd(addr, n):
        for va, vs, ra, rs in secs:
            if va <= addr < va+max(vs, rs):
                return b[ra+addr-va:ra+addr-va+n]
        return b''
    return rd


def template_ops(rd, template):
    """Decoded instruction list of a template: [(op, source, destination)].
    Records are 12 bytes: byte 1 = SH operation class (0x02 AND/OR/XOR form, 0x0c load,
    0xff end), u16 +4 and +6 = operand slots (0xa9 left child, 0xaa right child, 0x5e/0x5f
    temporaries); `op src,dst` puts the result in dst, as in SH `AND Rm,Rn`."""
    seq = u32(rd(template + 0x38, 4))
    ops = []
    for k in range(8):
        rec = rd(seq + 12*k, 12)
        if len(rec) < 12 or rec[1] == 0xff:
            break
        ops.append((rec[1], struct.unpack_from('<H', rec, 4)[0], struct.unpack_from('<H', rec, 6)[0]))
    return ops


def show_match(rows, line=None):
    rd = pe_reader() if SHCGEN_PE.exists() else None
    for r in rows:
        if line is not None and r['line'] != line:
            continue
        t = r.get('template')
        ops = ''
        if rd and t:
            ops = ' '.join('%02x:%02x,%02x' % o for o in template_ops(rd, t))
        print('L%-4s %s left %s right %s %s states %s/%s table %s row %s col %s -> %s %s' % (
            r['line'], r['node'], r['left'], r['right'], 'after-children' if r['after_children'] else 'first',
            r.get('left_state'), r.get('right_state'), '%x' % r['table'] if 'table' in r else '-',
            r.get('row'), r.get('col'), '%x' % t if t else 'direct', ops))


# ---------------------------------------------------------------- nodes

NODE_BREAKS = (0x41c29c, 0x41c2ad, 0x41c2c0)
NODE_DUMPS = ['edi:44', '[edi+0x20]:16', 'edx:44', '[edx+0x20]:16']


def origin_label(node, org):
    if len(node) < 12 or len(org) < 12:
        return '?'
    kind = struct.unpack_from('<H', node, 2)[0]
    t, v, x = org[0], struct.unpack_from('<i', org, 4)[0], u32(org, 8)
    if kind == 0 and t == 0 and x == 0:
        return '#%d' % v
    if kind == 0 and t in (1, 4):
        return 'sym%d:%d' % (t, v)
    return 'var@%x' % (u32(org, 4) & 0xffffff)


def decode_priorities(events):
    """Per node of FUN_0041c290's walk: dict(ptr, label, weight, priority, interferes=[(ptr,label,weight)]).
    Functions are separated when the walk restarts (a node pointer seen again)."""
    groups, cur, seen = [], None, set()
    for e in events:
        if e.get('event') != 'break':
            continue
        va = e['va']; d = dumps(e); r = e['registers']
        if va == 0x41c29c:
            ptr = r['edi']
            if ptr in seen or not groups:
                groups.append([]); seen = set()
            seen.add(ptr)
            w = struct.unpack_from('<i', d[0], 4)[0] if len(d[0]) >= 8 else None
            cur = dict(ptr=ptr, label=origin_label(d[0], d[1]), weight=w, interferes=[])
            groups[-1].append(cur)
        elif va == 0x41c2ad and cur is not None:
            w = struct.unpack_from('<i', d[2], 4)[0] if len(d[2]) >= 8 else None
            cur['interferes'].append((r['edx'], origin_label(d[2], d[3]), w))
        elif va == 0x41c2c0 and cur is not None:
            cur['priority'] = struct.unpack('<i', struct.pack('<I', r['ecx']))[0]
            cur = None
    return groups


def quicksort(items):
    """SHCMDL's priority sort (0x41e5b0): descending priority, unstable, first-element pivot.
    items: [(id, priority)] in creation order; returns ids in sorted order. (Model from
    notes/explain10/tools/qsim.py, which reproduces every observed sort.)"""
    A = [None] + list(items)

    def qs(p, i, j):
        while True:
            if i > j:
                return
            lo, hi = i, j
            while True:
                key = A[p][1]; done = False
                while not key >= A[i][1]:
                    if i >= j:
                        done = True; break
                    i += 1
                if done:
                    break
                dec = False
                while key >= A[j][1]:
                    if i >= j:
                        dec = True; break
                    j -= 1
                if dec:
                    i -= 1; break
                A[i], A[j] = A[j], A[i]
            A[p], A[i] = A[i], A[p]
            qs(p, lo, i)
            p = j; i = j+1; j = hi
    qs(1, 2, len(items))
    return [x[0] for x in A[1:]]


def simulate(order, pri, want):
    """Single changes whose sorted prefix equals `want`. order: creation ids; pri: id -> priority."""
    def ok(o, p):
        return quicksort([(k, p[k]) for k in o])[:len(want)] == want
    out = []
    for n in order:
        for d in (-3, -2, -1, 1, 2, 3):
            p = dict(pri); p[n] += d
            if ok(order, p):
                out.append('priority %s %+d' % (n, d))
        if n not in want and ok([x for x in order if x != n], pri):
            out.append('remove %s' % n)
    for prio in range(min(pri.values())-1, max(pri.values())+2):
        for pos in range(len(order)+1):
            o = list(order); o.insert(pos, 'X'); p = dict(pri); p['X'] = prio
            if quicksort([(k, p[k]) for k in o])[:len(want)] == want:
                out.append('add node priority %d at creation position %d' % (prio, pos))
    for i in range(len(order)):
        for j in range(i+1, len(order)):
            o = list(order); o[i], o[j] = o[j], o[i]
            if ok(o, pri):
                out.append('swap creation of %s and %s' % (order[i], order[j]))
    return out


def colouring_groups(src, header):
    """explain's global_colouring records (creation order, sorted position, register)."""
    import explain
    with tempfile.TemporaryDirectory(prefix='dtrace') as t:
        run = Path(t)/'r'
        with contextlib.redirect_stdout(io.StringIO()):
            if shcdbg.main(['run', str(src), '--unit-header', header, '--out', str(run), '--recipe', 'registers']):
                raise SystemExit('compile failed')
            shcdbg.main(['replay', str(run), '--phase', 'SHCMDL', '--limit', '20000', *explain.colouring_capture_args()])
        ev = shcdbg.events(run/'replay_events.jsonl')
    mapping = json.loads((ROOT/'internals.json').read_text())
    groups = explain.decode_global_colouring(ev, Path(src).read_text(), mapping)
    pre = [e for e in ev if e.get('va') == 0x41cfed]
    origins = []
    for e in pre:
        n = u32(read_dump(e, 0x445ce8, 4))
        row = []
        for k in range(min(n, 128)):
            p = u32(read_dump(e, 0x43dce4+4*k, 4))
            raw = read_dump(e, p, 44) or b''
            o = read_dump(e, u32(raw, 0x20), 16) if len(raw) >= 0x24 else b''
            row.append(origin_label(raw, o or b''))
        origins.append(row)
    return groups, origins


def show_nodes(src, header, function=None, want=None, sim=False):
    groups, origins = colouring_groups(src, header)
    ev, _ = run_capture(src, header, 'SHCMDL', NODE_BREAKS, NODE_DUMPS, limit=60000)
    prios = decode_priorities(ev)
    for gi, g in enumerate(groups):
        if function is not None and gi+1 != function:
            continue
        print('function %d (%s nodes)' % (gi+1, g['node_count']))
        nodes = sorted(g['nodes'], key=lambda n: n['creation_index'])
        lab = origins[gi] if gi < len(origins) else []
        byprio = {}
        if gi < len(prios):
            for p in prios[gi]:
                byprio.setdefault((p['label'], p['weight'], p.get('priority')), p)
        for nd in nodes:
            ci = nd['creation_index']
            o = lab[ci-1] if ci-1 < len(lab) else '?'
            inter = [p for (l, w, pr), p in byprio.items() if l == o and w == nd['weight'] and pr == nd['priority']]
            inter_s = ' '.join('%s(w%s)' % (x[1], x[2]) for x in inter[0]['interferes']) if len(inter) == 1 else '?'
            print('  c%-3d kind=%s w=%-3s pri=%-4s sorted=%-3s %-12s -> %-7s interferes: %s' % (
                ci, nd['kind'], nd['weight'], nd['priority'], nd.get('sorted_index'), o, nd['register'], inter_s))
        if sim and want:
            order = ['c%d' % n['creation_index'] for n in nodes]
            pri = {'c%d' % n['creation_index']: n['priority'] for n in nodes}
            sorted_ids = quicksort([(k, pri[k]) for k in order])
            print('  model sort: %s (%s)' % (' '.join(sorted_ids), 'reproduces' if sorted_ids == [
                'c%d' % n['creation_index'] for n in sorted(nodes, key=lambda n: n['sorted_index'])] else 'DIFFERS'))
            for line in simulate(order, pri, want):
                print('  flip: ' + line)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('command', choices=['cache', 'match', 'nodes', 'hoist', 'order', 'place'])
    ap.add_argument('source')
    ap.add_argument('--header')
    ap.add_argument('--line', type=int)
    ap.add_argument('--function', type=int)
    ap.add_argument('--want')
    ap.add_argument('--simulate', action='store_true')
    ap.add_argument('--dump', action='store_true', help='hoist: print the full SHCMDL dumps')
    a = ap.parse_args(argv)
    try:
        # Every address below is SHC 5.1r08's; other releases get shcdbg.py recipes.
        profiles.require_release(shcdbg.DEFAULT_SDK, ['SHCGEN', 'SHCMDL'], '5.1r08', 'decision_trace.py')
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    src = Path(a.source).resolve()
    first = src.read_text().splitlines()[0] if src.read_text() else ''
    header = a.header or (first if first.startswith('/* @unit') else DEFAULT_HEADER)
    if a.command == 'cache':
        ev, _ = run_capture(src, header, 'SHCGEN', CACHE_BREAKS, CACHE_DUMPS + ['[esp+8]:4'])
        show_cache(decode_cache(ev))
    elif a.command == 'match':
        ev, _ = run_capture(src, header, 'SHCGEN', MATCH_BREAKS, MATCH_DUMPS)
        show_match(decode_match(ev), a.line)
    elif a.command == 'order':
        ev, _ = run_capture(src, header, 'SHCGEN', ORDER_BREAKS, ORDER_DUMPS, limit=60000)
        show_order(decode_order(ev), a.line)
    elif a.command == 'hoist':
        show_hoist(src, header, a.dump)
    elif a.command == 'place':
        show_place(src, header)
    else:
        show_nodes(src, header, a.function, a.want.split(',') if a.want else None, a.simulate)
    return 0


if __name__ == '__main__':
    sys.exit(main())
