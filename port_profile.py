#!/usr/bin/env python3
"""Port shcdbg recipes to another SHC release and verify them live.

    # 1. propose a candidate profile by matching against a verified release
    python3 port_profile.py match TARGET_SHC_DIR --reference profiles/5.1r08.json \
        --reference-sdk ~/sdk/shc-v5.1r08-dl --release 5.1r32 --out /tmp/5.1r32.json

    # 2. run every recipe live on examples/demo.c + examples/coverage.c and check it
    python3 port_profile.py verify /tmp/5.1r32.json --sdk TARGET_SHC_DIR \
        [--compare-sdk ~/sdk/shc-v5.1r08-dl [--compare-profile profiles/5.1r08.json]] [--write]

match: every symbol of the reference profile (breakpoint PCs and global-state
addresses) is located in the target phase executables:

* code symbols: masked byte windows around the reference PC (rel32 branch targets
  and every dword that points into the image are wildcards) are searched in the
  target's .text; each unique hit votes for a target PC. A symbol is a candidate
  only when at least 3 windows agree, the runner-up has at most half the votes
  and the opcode byte at the target equals the reference's.
* data symbols: every reference instruction that references the global (or an
  address up to 0x40 below it) is itself located in the target, and the dword
  it carries there votes for the target global (plus the same offset).

Byte matching works within one host-compiler family (identical code generation
with shifted addresses). Across families (e.g. 5.1r01 -> 5.1r04) it finds little;
port one anchor release by hand and chain from it (docs/porting-versions.md).

verify: replays every recipe of the profile under wibo-dbg with --profile, requires
byte-identical final assembly, structurally valid decoded output (SH-4 register
numbers, latencies, pool widths/values found in the assembly, sorted priorities,
...) and at least one hit of every breakpoint. With --compare-sdk the decoded
records are also compared with the same compile under a reference release.
--write records the evidence and sets "verified": true for the recipes that pass.
Standard library only.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import profiles as profiles_mod  # noqa: E402


class PE:
    """Minimal 32-bit PE image reader (sections mapped at their preferred VA)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        data = self.path.read_bytes()
        self.sha256 = hashlib.sha256(data).hexdigest()
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        if data[pe:pe + 4] != b'PE\0\0':
            raise ValueError(f'{path}: not a PE image')
        nsec = struct.unpack_from('<H', data, pe + 6)[0]
        opt_size = struct.unpack_from('<H', data, pe + 20)[0]
        opt = pe + 24
        self.base = struct.unpack_from('<I', data, opt + 28)[0]
        self.linker = f'{data[opt + 2]}.{data[opt + 3]:02d}'
        self.timestamp = struct.unpack_from('<I', data, pe + 8)[0]
        self.size = struct.unpack_from('<I', data, opt + 56)[0]
        self.image = bytearray(self.size)
        self.sections = []
        for i in range(nsec):
            s = opt + opt_size + 40 * i
            name = data[s:s + 8].rstrip(b'\0').decode(errors='replace')
            vsize, rva, rsize, rptr = struct.unpack_from('<IIII', data, s + 8)
            chars = struct.unpack_from('<I', data, s + 36)[0]
            n = min(rsize, vsize or rsize)
            self.image[rva:rva + n] = data[rptr:rptr + n]
            self.sections.append((name, self.base + rva, vsize or rsize, chars))
        text = next(s for s in self.sections if s[3] & 0x20)
        self.text_lo, self.text_hi = text[1], text[1] + text[2]

    def read(self, va: int, n: int) -> bytes:
        return bytes(self.image[va - self.base:va - self.base + n])

    def dword(self, va: int) -> int:
        return struct.unpack_from('<I', self.image, va - self.base)[0]

    def in_image(self, value: int) -> bool:
        return self.base + 0x1000 <= value < self.base + self.size

    def text(self) -> bytes:
        return self.read(self.text_lo, self.text_hi - self.text_lo)


def wildcards(pe: PE, start: int, data: bytes) -> list[bool]:
    """Positions whose bytes are expected to differ between builds of the same code."""
    mask = [False] * len(data)
    for i in range(len(data) - 3):
        value = struct.unpack_from('<I', data, i)[0]
        if pe.in_image(value):
            mask[i:i + 4] = [True] * 4
    for i in range(len(data) - 4):
        # call/jmp rel32 and jcc rel32 displacements.
        if data[i] in (0xe8, 0xe9):
            mask[i + 1:i + 5] = [True] * 4
        elif data[i] == 0x0f and i + 5 < len(data) and 0x80 <= data[i + 1] <= 0x8f:
            mask[i + 2:i + 6] = [True] * 4
    return mask


def pattern(pe: PE, start: int, n: int) -> tuple[re.Pattern, int] | None:
    data = pe.read(start, n)
    mask = wildcards(pe, start, data)
    fixed = mask.count(False)
    if fixed < n * 0.6:
        return None
    body = b''.join(b'.' if m else re.escape(bytes([c])) for c, m in zip(data, mask))
    return re.compile(body, re.S), fixed


class Matcher:
    def __init__(self, ref: PE, tgt: PE):
        self.ref, self.tgt = ref, tgt
        self.ttext = tgt.text()

    def hits(self, start: int, n: int) -> list[int]:
        p = pattern(self.ref, start, n)
        if p is None:
            return []
        found = []
        for m in p[0].finditer(self.ttext):
            found.append(self.tgt.text_lo + m.start())
            if len(found) > 1:
                break
        return found

    def locate(self, va: int, spread: int = 96, sizes=(32, 24, 16, 48)) -> dict:
        """Vote for the target address of reference code address va."""
        votes = collections.Counter()
        for n in sizes:
            for off in range(-spread, spread + 1, 4):
                start = va + off
                if not (self.ref.text_lo <= start and start + n <= self.ref.text_hi):
                    continue
                if not (start <= va < start + n) and abs(off) > spread // 2:
                    continue
                h = self.hits(start, n)
                if len(h) == 1:
                    votes[h[0] - off] += 1
            if votes and votes.most_common(1)[0][1] >= 6:
                break
        if not votes:
            return {'address': None, 'votes': 0, 'runner_up': 0}
        (best, count), *rest = votes.most_common(2) + [(None, 0)]
        return {'address': best, 'votes': count, 'runner_up': rest[0][1]}

    def locate_data(self, addr: int, near: int = 0x40) -> dict:
        """Vote for the target address of a reference global via its code xrefs.

        Exact references (the instruction carries addr itself) decide when at least
        three agree; references to addresses up to `near` below it (struct-field or
        array-element accesses) are used only otherwise, because neighbouring
        globals may move independently between builds."""
        text = self.ref.text()
        exact, nearby = collections.Counter(), collections.Counter()
        xrefs = 0
        for i in range(len(text) - 3):
            value = struct.unpack_from('<I', text, i)[0]
            delta = addr - value
            if not 0 <= delta <= near:
                continue
            site = self.ref.text_lo + i
            xrefs += 1
            loc = self.locate(site, spread=32, sizes=(24, 32))
            if loc['address'] is None or loc['votes'] < 3:
                continue
            tv = self.tgt.dword(loc['address'])
            if self.tgt.in_image(tv):
                (nearby if delta else exact)[tv + delta] += 1
            if xrefs > 400:
                break
        votes = exact if sum(exact.values()) >= 3 else exact + nearby
        if not votes:
            return {'address': None, 'votes': 0, 'runner_up': 0, 'xrefs': xrefs}
        (best, count), *rest = votes.most_common(2) + [(None, 0)]
        return {'address': best, 'votes': count, 'runner_up': rest[0][1], 'xrefs': xrefs,
                'note': 'exact xrefs' if votes is exact else 'includes nearby xrefs'}


def snap(ref: PE, tgt: PE, va: int, guess: int, reach: int = 3) -> int | None:
    """The address within +-reach of the vote whose bytes match the reference
    instruction (wildcards excepted), preferring the longest match (8, 4, then 2
    bytes) and the smallest move; votes from windows that straddle a changed
    instruction can land a byte or two off an instruction boundary."""
    for n in (8, 4, 2):
        want = ref.read(va, n)
        mask = wildcards(ref, va, want)
        for d in sorted(range(-reach, reach + 1), key=abs):
            got = tgt.read(guess + d, n)
            if all(m or a == b for a, b, m in zip(want, got, mask)):
                return guess + d
    return None


def find_exe(sdk: Path, module: str) -> Path | None:
    return profiles_mod.find_phase_exe(sdk, module)


def port(reference: dict, sdk: Path, release: str | None) -> tuple[dict, list[str]]:
    report = [f"Reference profile: {reference['release']}", f'Target SDK: {sdk}', '']
    symbols, phases = {}, {}
    for phase, entries in reference['symbols'].items():
        ref_exe = find_exe(Path(reference.get('_sdk', '')), phase) if reference.get('_sdk') else None
        tgt_exe = find_exe(sdk, phase)
        if tgt_exe is None:
            report.append(f'{phase}: not present in target SDK')
            continue
        if ref_exe is None:
            raise ValueError(f'Reference SDK for {phase} not found; pass --reference-sdk')
        ref, tgt = PE(ref_exe), PE(tgt_exe)
        if ref.sha256 != reference['phases'][phase]['sha256']:
            raise ValueError(f'Reference {phase} SHA-256 differs from the reference profile')
        phases[phase] = {'sha256': tgt.sha256}
        m = Matcher(ref, tgt)
        symbols[phase] = {}
        report.append(f'{phase}  {tgt.sha256}')
        for name, spec in entries.items():
            if 'derived_from' in spec:
                continue
            va = int(spec['address'], 16)
            r = m.locate_data(va) if spec['kind'] == 'data' else m.locate(va)
            if spec['kind'] == 'code' and r['address'] is not None:
                snapped = snap(ref, tgt, va, r['address'])
                if snapped is None:
                    r['note'] = 'no instruction match near the vote'
                elif snapped != r['address']:
                    r['note'] = 'snapped %+d' % (snapped - r['address'])
                r['address'] = snapped
            # A rarely referenced global may only have two (unanimous) votes.
            ok = r['address'] is not None and r['votes'] >= 2 * r['runner_up'] and (
                r['votes'] >= 3 or (spec['kind'] == 'data' and r['votes'] == 2 and not r['runner_up']))
            entry = dict(spec)
            entry['address'] = '0x%x' % r['address'] if r['address'] is not None else None
            entry['confidence'] = 'candidate' if ok else 'unresolved'
            symbols[phase][name] = entry
            shown = entry['address'] or '?'
            report.append(f"  {name:22s} {spec['address']} -> {shown:10s} votes={r['votes']}"
                          f" runner_up={r['runner_up']}{' xrefs=%d' % r['xrefs'] if 'xrefs' in r else ''}"
                          f"{' ' + r['note'] if 'note' in r else ''}  {'OK' if ok else 'UNRESOLVED'}")
        for name, spec in entries.items():
            if 'derived_from' not in spec:
                continue
            base = symbols[phase][spec['derived_from']]
            entry = dict(spec)
            entry['address'] = ('0x%x' % (int(base['address'], 16) + spec['offset'])
                                if base['address'] else None)
            entry['confidence'] = base['confidence']
            symbols[phase][name] = entry
            report.append(f"  {name:22s} {spec['address']} -> {entry['address'] or '?':10s} "
                          f"= {spec['derived_from']} + {spec['offset']:#x}")
        report.append('')
    candidate = {
        'format': profiles_mod.FORMAT,
        'release': release or sdk.name,
        'label': f'SHC {release or sdk.name} (candidate from {reference["release"]})',
        'phases': phases,
        'symbols': symbols,
        'decoder': reference['decoder'],
    }
    candidate['recipes'] = {}
    for name in reference['recipes']:
        try:
            r = profiles_mod.render_recipe(candidate, name, reference)
        except ValueError as e:
            report.append(f'Recipe {name} cannot be rendered: {e}')
            continue
        r['verified'] = False
        r.pop('verification', None)
        candidate['recipes'][name] = r
    try:
        profiles_mod.validate(candidate, allow_unverified=True)
        report.append(f"Rendered recipes: {', '.join(candidate['recipes']) or 'none'}")
    except ValueError as e:
        report.append(f'Candidate is incomplete: {e}')
    report += ['', 'Next: run each recipe live on examples/demo.c and inspect the decoded output',
               '(docs/porting-versions.md). Set "verified": true only after that passes.']
    return candidate, report


SOURCES = ('examples/demo.c', 'examples/coverage.c')
DECODED = {'registers': 'allocator.json', 'fp-registers': 'fpr.json', 'delay-slot': 'delays.json',
           'pools': 'pools.json', 'schedule': 'schedule.json', 'colouring': 'colouring.json'}
# Identities that legitimately differ between releases (guest PCs, heap pointers).
VOLATILE = {'caller_return', 'record', 'node', 'expression', 'template_slot', 'creation',
            'sequence', 'entry_sequence', 'write_sequence'}
SH_REGISTER = re.compile(r'(R|FR)(\d+)')


def _sh(reg) -> bool:
    m = SH_REGISTER.fullmatch(reg or '')
    return bool(m) and 0 <= int(m[2]) <= 15


def check_decoded(recipe: str, rows: list, source: str, assembly: str) -> list[str]:
    """Problems with decoded recipe output; empty means structurally valid."""
    if not rows:
        return ['no decoded records']
    lines = len(source.splitlines())
    bad = []
    if recipe == 'registers':
        for c in rows:
            regs = [x['register'] for x in c['candidates']]
            if not 0 <= c.get('selected', -1) <= 15:
                bad.append(f"call {c['call']}: selected {c.get('selected')} is not r0..r15")
            if any(not 0 <= r <= 15 for r in regs) or any(not 0 <= x['class'] <= 15 for x in c['candidates']):
                bad.append(f"call {c['call']}: candidate register/class out of range")
            if c.get('selected') not in regs:
                bad.append(f"call {c['call']}: winner is not a ranked candidate")
            if c.get('previous_register') not in list(range(32)) + [255]:
                bad.append(f"call {c['call']}: previous register {c.get('previous_register')} invalid")
        if not any(1 <= c.get('source_line', 0) <= lines for c in rows):
            bad.append('no template write carries a valid source line')
    elif recipe == 'fp-registers':
        for c in rows:
            ids = [x['id'] for x in c['candidates']]
            if c.get('selected_id') is not None and not 16 <= c['selected_id'] <= 31:
                bad.append(f"call {c['call']}: selected id {c['selected_id']} is not FR0..FR15")
            if any(not 16 <= i <= 31 for i in ids):
                bad.append(f"call {c['call']}: candidate id out of 16..31")
            if c.get('selected_id') is not None and c['selected_id'] not in ids:
                bad.append(f"call {c['call']}: winner is not a ranked candidate")
        if not any('selected_id' in c for c in rows):
            bad.append('no FR winner observed')
        if not any(1 <= c.get('source_line', 0) <= lines for c in rows):
            bad.append('no FR template write carries a valid source line')
    elif recipe == 'delay-slot':
        for r in rows:
            if not r['flags_after'] & 0x40 or not r['record']:
                bad.append(f"store {r['sequence']}: flags {r['flags_after']:#x} lack the delay bit")
    elif recipe == 'pools':
        kinds = {r['kind'] for r in rows}
        if kinds != {'flush', 'constant'}:
            bad.append(f'expected flushes and constants, saw {sorted(kinds)}')
        for r in rows:
            if not 0 <= r.get('offset', -1) < 0x10000:
                bad.append(f"event {r['sequence']}: offset {r.get('offset')} implausible")
            if r['kind'] == 'constant':
                if r.get('width') not in (2, 4):
                    bad.append(f"event {r['sequence']}: width {r.get('width')} is not 2 or 4")
                elif r['width'] == 4 and not r['expression'] and f"H'{r['value']:08X}" not in assembly:
                    bad.append(f"event {r['sequence']}: constant H'{r['value']:08X} is not in the assembly")
    elif recipe == 'schedule':
        for r in rows:
            if r['issue'] not in (1, 2) or 'latency' not in r:
                bad.append(f"issue {r['sequence']}: record unreadable")
                continue
            if not (0 <= r['latency'] <= 32 and r['issue_class'] < 64 and r['priority'] < 10000
                    and r['cycle'] < 100000 and r['index'] < 32):
                bad.append(f"issue {r['sequence']}: implausible {r}")
    elif recipe == 'colouring':
        commits = [c for g in rows for c in g['commits']]
        if not commits:
            bad.append('no colour commits')
        for c in commits:
            if not _sh(c['register']) or c['bank'] != SH_REGISTER.fullmatch(c['register'] or 'x0')[1]:
                bad.append(f"commit {c['sequence']}: register {c['register']} invalid for {c['bank']}")
        for g in rows:
            pri = [n.get('priority') for n in g['sorted']]
            if not g['node_count'] or g['node_count'] > 4096 or None in pri:
                bad.append(f"group {g['group']}: node table unreadable")
            elif pri != sorted(pri, reverse=True):
                bad.append(f"group {g['group']}: priorities not in descending order")
    return bad


def same_state(a: str, b: str) -> bool:
    """Dumped global state equal up to pointers: aligned words that are both
    pointer-sized (>= 0x10000) may differ, because heap and image layouts move
    between releases; every small value (ids, flags, counts, offsets) must match."""
    x, y = bytes.fromhex(a), bytes.fromhex(b)
    if len(x) != len(y):
        return False
    for i in range(0, len(x) - len(x) % 4, 4):
        u, v = struct.unpack_from('<I', x, i)[0], struct.unpack_from('<I', y, i)[0]
        if u != v and (u < 0x10000 or v < 0x10000):
            return False
    return x[len(x) - len(x) % 4:] == y[len(y) - len(y) % 4:]


def normalise(rows):
    if isinstance(rows, list):
        return [normalise(x) for x in rows]
    if isinstance(rows, dict):
        return {k: normalise(v) for k, v in rows.items() if k not in VOLATILE}
    return rows


def run_recipes(profile_path: Path, sdk: Path, source: Path, out: Path, wibo: Path,
                recipes: list[str], drop: list[str] = ()) -> dict:
    """Capture once, then replay each recipe; collect comparison, decoded rows and hits."""
    import subprocess
    results = {}
    base = [sys.executable, str(ROOT / 'shcdbg.py')]
    common = ['--profile', str(profile_path), '--allow-unverified', '--wibo', str(wibo)]
    for i, recipe in enumerate(recipes):
        if i == 0:
            cmd = base + ['run', str(source), '--sdk', str(sdk), '--out', str(out), '--recipe', recipe]
            cmd += [f'--drop-flag={d}' for d in drop]
        else:
            cmd = base + ['replay', str(out), '--recipe', recipe]
        proc = subprocess.run(cmd + common, capture_output=True, text=True, timeout=600)
        r = {'returncode': proc.returncode, 'stderr': proc.stderr[-2000:]}
        if (out / 'replay_comparison.json').is_file():
            r['comparison'] = json.loads((out / 'replay_comparison.json').read_text())
        decoded = out / DECODED[recipe]
        r['rows'] = json.loads(decoded.read_text()) if decoded.is_file() else []
        hits = collections.Counter()
        r['dumps'] = []
        log = out / 'replay_events.jsonl'
        if log.is_file():
            for line in log.read_text().splitlines():
                e = json.loads(line)
                if e.get('event') == 'break':
                    hits[e['va']] += 1
                    r['dumps'].append([d['hex'] for d in e['dumps']])
        r['hits'] = hits
        r['assembly'] = (out / 'baseline.s').read_text(errors='replace') if (out / 'baseline.s').is_file() else ''
        results[recipe] = r
    return results


def verify(profile_path: Path, sdk: Path, wibo: Path, compare_sdk: Path | None,
           work: Path, compare_profile: Path | None = None) -> tuple[dict, list[str]]:
    profile = json.loads(profile_path.read_text())
    profiles_mod.validate(profile, allow_unverified=True)
    recipes = [r for r in DECODED if r in profile['recipes']]
    compare_profile = compare_profile or ROOT / 'profiles' / '5.1r08.json'
    reference_profile = json.loads(compare_profile.read_text())
    tag = reference_profile['release']

    def reference_recipe(name):
        return reference_profile['recipes'][name]

    def literal_dumps(prof, recipe):
        """(index, symbol size) of global-state dumps (record arrays excluded: their
        field layout differs by family and the decoded comparison covers their fields)."""
        phase = prof['recipes'][recipe]['phase']
        records = {int(v['address'], 16) for v in prof['symbols'][phase].values()
                   if v.get('address') and v.get('records')}
        width = {int(v['address'], 16): v.get('size', 4) for v in prof['symbols'][phase].values()
                 if v.get('address')}
        return [(j, width.get(int(d.split(':')[0], 16), 4))
                for j, d in enumerate(prof['recipes'][recipe].get('dumps', []))
                if d.startswith('0x') and int(d.split(':')[0], 16) not in records]

    def compare(entry, ev, src, recipe, r, ref):
        """Differential evidence against the comparison release. With identical final
        assembly the event streams must agree: equal decoded records and, at every
        event, the same value in each dumped global (first word, pointer-tolerant;
        whole windows are informational, neighbouring globals move between builds).
        With different assembly the comparison is recorded when the streams still
        line up (the phase made the same decisions), and is never fatal."""
        same_asm = ref['assembly'] == r['assembly']
        entry[f'same_assembly_as_{tag}'] = same_asm
        literal, ref_literal = literal_dumps(profile, recipe), literal_dumps(reference_profile, recipe)
        aligned = len(r['dumps']) == len(ref['dumps']) and len(literal) == len(ref_literal)
        if not (same_asm or aligned):
            return
        decoded = normalise(ref['rows']) == normalise(r['rows'])
        events = list(zip(r['dumps'], ref['dumps']))
        heads = sum(all(same_state(a[j][:2 * n], b[k][:2 * n]) for (j, n), (k, _) in zip(literal, ref_literal))
                    for a, b in events)
        whole = sum(all(same_state(a[j], b[k]) for (j, _), (k, _) in zip(literal, ref_literal)) for a, b in events)
        entry[f'matches_{tag}_decoded'] = decoded
        entry[f'globals_match_{tag}'] = f'{heads}/{len(r["dumps"])}'
        entry[f'dump_windows_identical_{tag}'] = f'{whole}/{len(r["dumps"])}'
        if same_asm and not decoded:
            ev['problems'].append(f'{src}: decoded records differ from {tag} on the same assembly')
        if same_asm and (not aligned or heads != len(events)):
            ev['problems'].append(f'{src}: globals differ from {tag} ({entry[f"globals_match_{tag}"]}, '
                                  f'{len(ref["dumps"])} reference events)')
    # The first recipe drives the capture; it must be an SHCGEN one for --phase defaults.
    report = [f"Verifying SHC {profile['release']} profile {profile_path}", f'SDK: {sdk}', '']
    evidence = {r: {'sources': {}, 'hits': collections.Counter(), 'problems': []} for r in recipes}
    for src in SOURCES:
        source = ROOT / src
        # Equal-length run paths: .cmn files embed them, which shifts heap layout.
        drop = profile.get('drop_flags', [])
        runs = run_recipes(profile_path, sdk, source, work / 'tgt' / source.stem, wibo, recipes, drop)
        refs = (run_recipes(compare_profile, compare_sdk, source,
                            work / 'ref' / source.stem, wibo, recipes, drop)
                if compare_sdk else {})
        text = source.read_text()
        for recipe, r in runs.items():
            ev = evidence[recipe]
            cmp = r.get('comparison', {})
            if r['returncode'] != 0:
                ev['problems'].append(f'{src}: shcdbg exited {r["returncode"]}: {r["stderr"].strip()[-300:]}')
            identical = cmp.get('assembly_identical') is True
            if not identical:
                ev['problems'].append(f'{src}: final assembly not identical ({cmp.get("status")})')
            problems = check_decoded(recipe, r['rows'], text, r['assembly'])
            ev['problems'] += [f'{src}: {p}' for p in problems]
            ev['hits'].update(r['hits'])
            entry = {'assembly_identical': identical, 'assembly_sha256': cmp.get('assembly_sha256'),
                     'decoded': len(r['rows']),
                     'events': sum(r['hits'].values())}
            if recipe in refs:
                compare(entry, ev, src, recipe, r, refs[recipe])
            ev['sources'][src] = entry
    for recipe in recipes:
        ev = evidence[recipe]
        spec = profile['recipes'][recipe]
        phase = spec['phase']
        names = {int(v['address'], 16): k for k, v in profile['symbols'][phase].items() if v.get('address')}
        for b in spec['breaks']:
            va = int(b, 16)
            if not ev['hits'].get(va):
                ev['problems'].append(f'breakpoint {b} ({names.get(va, "?")}) never hit on {", ".join(SOURCES)}')
        ok = not ev['problems']
        ev['passed'] = ok
        report.append(f"{recipe:13s} {'PASS' if ok else 'FAIL'}  " + '  '.join(
            f"{Path(s).name}: identical={e['assembly_identical']} decoded={e['decoded']} events={e['events']}"
            + (f" vs {tag}: asm={'same' if e[f'same_assembly_as_{tag}'] else 'differs'}"
               f" decoded={'same' if e[f'matches_{tag}_decoded'] else 'differs'} globals={e[f'globals_match_{tag}']}"
               if f'matches_{tag}_decoded' in e else
               (f' vs {tag}: asm differs, streams differ' if f'same_assembly_as_{tag}' in e else ''))
            for s, e in ev['sources'].items()))
        report += [f'    {p}' for p in ev['problems']]
    return evidence, report


def record(profile_path: Path, evidence: dict) -> None:
    profile = json.loads(profile_path.read_text())
    for recipe, ev in evidence.items():
        r = profile['recipes'][recipe]
        r['verified'] = bool(ev['passed'])
        if ev['passed']:
            breaks = {int(b, 16): b for b in r['breaks']}
            r['verification'] = {
                'method': 'port_profile.py verify (live wibo-dbg replay)',
                'assembly_identical': True,
                'decoded': sum(e['decoded'] for e in ev['sources'].values()),
                'breaks_hit': {breaks[va]: ev['hits'][va] for va in sorted(breaks)},
                'sources': ev['sources'],
            }
        else:
            r.pop('verification', None)
    for phase, entries in profile['symbols'].items():
        for spec in entries.values():
            spec.pop('confidence', None)
    profile_path.write_text(json.dumps(profile, indent=2) + '\n')


def info(sdk: Path) -> list[str]:
    """Phase hashes, host build (PE linker version, link date) and the nearest profiles."""
    import datetime
    lines = [f'SHC directory: {sdk}', '']
    builds = {}
    for phase in ('SHC', 'SHCMDL', 'SHCGEN', 'SHCPEP', 'SHCASM'):
        exe = find_exe(sdk, phase)
        if exe is None:
            lines.append(f'  {phase:7s} not found')
            continue
        pe = PE(exe)
        known = profiles_mod.for_sha256(pe.sha256)
        date = datetime.datetime.fromtimestamp(pe.timestamp, datetime.timezone.utc).date()
        builds[phase] = (pe.linker, date)
        lines.append(f'  {phase:7s} {pe.sha256}  linker {pe.linker}  linked {date}'
                     + (f"  = SHC {known[0]['release']}" if known else ''))
    if 'SHCGEN' in builds:
        linker, _ = builds['SHCGEN']
        lines += ['', f'Host build: PE linker {linker}. Pick a reference profile from the same linker',
                  'family and the closest release date (README "Supported SHC versions"):',
                  '  linker 3.0: 5.0r26   linker 4.20: 5.0r28, 5.0r31, 5.0r32, 5.1r01, 5.1r03',
                  '  linker 6.0: 5.1r04, 5.1r08, 5.1r11, 5.1r13']
    return lines


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='action', required=True)
    m = sub.add_parser('match', help='propose a candidate profile for a new release')
    m.add_argument('sdk', type=Path, help='target SHC directory (any layout)')
    m.add_argument('--reference', type=Path, default=ROOT / 'profiles' / '5.1r08.json')
    m.add_argument('--reference-sdk', type=Path, required=True,
                   help='SHC directory of the reference release (its executables are matched)')
    m.add_argument('--release', help='release name for the candidate, e.g. 5.1r32')
    m.add_argument('--out', type=Path, help='write the candidate profile JSON here')
    m.add_argument('--report', type=Path, help='write the match report here')
    i = sub.add_parser('info', help='phase hashes, host build and the closest reference profiles')
    i.add_argument('sdk', type=Path)
    v = sub.add_parser('verify', help='run every recipe of a profile live and check the output')
    v.add_argument('profile', type=Path)
    v.add_argument('--sdk', type=Path, required=True, help='SHC directory of the profile\'s release')
    v.add_argument('--compare-sdk', type=Path, help='SHC directory of the comparison release (differential checks)')
    v.add_argument('--compare-profile', type=Path, default=ROOT / 'profiles' / '5.1r08.json',
                   help='verified profile of the comparison release (default 5.1r08)')
    v.add_argument('--wibo', type=Path, default=Path(__file__).resolve().parent / '.missing',
                   help='wibo-dbg binary (default $SHCDBG_ROOT/bin/wibo-dbg)')
    v.add_argument('--work', type=Path, help='keep run directories here (default: a temp dir)')
    v.add_argument('--write', action='store_true', help='record evidence and verified flags in the profile')
    args = p.parse_args(argv)
    try:
        if args.action == 'info':
            print('\n'.join(info(args.sdk.expanduser())))
            return 0
        if args.action == 'match':
            reference = json.loads(args.reference.read_text())
            reference['_sdk'] = str(args.reference_sdk.expanduser())
            candidate, report = port(reference, args.sdk.expanduser(), args.release)
            text = '\n'.join(report) + '\n'
            print(text, end='')
            if args.report:
                args.report.write_text(text)
            if args.out:
                args.out.write_text(json.dumps(candidate, indent=2) + '\n')
                print(f'Candidate profile: {args.out}')
            return 0
        import os
        import tempfile
        wibo = args.wibo
        if not wibo.is_file():
            wibo = Path(os.environ.get('SHCDBG_ROOT', os.path.expanduser('~/.shcdbg'))) / 'bin/wibo-dbg'
        if not wibo.is_file():
            raise ValueError(f'wibo-dbg not found ({wibo}); run build_wibo.sh or pass --wibo')
        with tempfile.TemporaryDirectory(prefix='shcdbg-verify-') as tmp:
            work = args.work or Path(tmp)
            work.mkdir(parents=True, exist_ok=True)
            evidence, report = verify(args.profile.resolve(), args.sdk.expanduser().resolve(), wibo,
                                      args.compare_sdk.expanduser().resolve() if args.compare_sdk else None,
                                      work.resolve(), args.compare_profile.resolve())
        print('\n'.join(report))
        if args.write:
            record(args.profile, evidence)
            print(f'Recorded verification in {args.profile}')
        return 0 if all(e['passed'] for e in evidence.values()) else 3
    except (OSError, ValueError) as e:
        print(f'port_profile: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
