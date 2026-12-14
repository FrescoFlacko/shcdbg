"""SHA-256-keyed per-release SHC profiles (profiles/*.json).

A profile names one SHC release, pins the SHA-256 of each phase executable it
covers, and records every address the recipes and decoders use:

* ``symbols[PHASE][name]`` -- ``{"kind": "code"|"data", "address": "0x..."}``;
  breakpoint PCs and global-state addresses (preferred-image VAs).
* ``decoder[recipe]`` -- guest registers, stack offsets, record strides and
  field offsets that the decoders in decode.py read.
* ``recipes[name]`` -- ``phase``, literal ``breaks``/``dumps`` (every image
  address in them must be a symbol of that phase), ``description`` and
  ``verified`` plus the live ``verification`` evidence.

Selection is by the SHA-256 of the phase executable actually being replayed,
never by directory names. ``decisions.json`` remains as the 5.1r08 fallback map.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROFILE_DIR = ROOT / 'profiles'
FORMAT = 1
RECIPE_PHASE = {'registers': 'SHCGEN', 'fp-registers': 'SHCGEN', 'delay-slot': 'SHCPEP',
                'pools': 'SHCASM', 'schedule': 'SHCASM', 'colouring': 'SHCMDL'}
X86_REGISTERS = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp',
                 'ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'al', 'bl', 'cl', 'dl'}
STACK_LOCATION = re.compile(r'esp\+(0x[0-9a-f]+|\d+):([124])')
IMAGE_LO, IMAGE_HI = 0x400000, 0x500000
HEX = re.compile(r'0x[0-9a-fA-F]+')
PORTING_DOC = 'docs/porting-versions.md'
# Symbols and decoder parameters each decoder in decode.py reads.
REQUIRED = {
    'registers': ({'alloc_entry', 'alloc_score', 'alloc_select', 'alloc_write', 'last_register'},
                  {'score_register', 'score_class_register', 'select_register', 'write_register',
                   'write_slot_base_register', 'write_slot_index_register', 'node_dump', 'node_line_offset'}),
    'fp-registers': ({'fr_entry', 'fr_score', 'fr_select', 'last_register'},
                     {'score_register', 'score_class_register', 'select_register', 'write_register',
                      'node_dump', 'node_line_offset', 'fr_base_id'}),
    'delay-slot': ({'delay_accept'}, {'record_register', 'flags_offset'}),
    'pools': ({'pool_flush', 'pool_constant', 'output_offset'}, {'width_codes'}),
    'schedule': ({'sched_issue_first', 'sched_issue_second', 'sched_window'},
                 {'first_index_register', 'second_index_stack', 'cycle_stack', 'record_stride',
                  'opcode_offset', 'latency_offset', 'issue_class_offset', 'priority_offset'}),
    'colouring': ({'colour_sort_before', 'colour_sort_after', 'colour_commit_r', 'colour_commit_fr',
                   'colour_table_r', 'colour_table_fr', 'colour_node_count', 'colour_nodes'},
                  {'r_commit_node_register', 'r_commit_colour_register', 'fr_commit_node_register',
                   'fr_commit_colour_register', 'node_kind_offset', 'node_weight_offset',
                   'node_priority_offset', 'max_nodes', 'fr_base_id'}),
}


def stack_location(text: str) -> tuple[int, int]:
    """'esp+0x12:2' -> (0x12, 2): a value in the 128-byte stack capture."""
    m = STACK_LOCATION.fullmatch(text)
    if not m or int(m[1], 0) + int(m[2]) > 128:
        raise ValueError(f'{text!r} is not an x86 register or esp+OFFSET:SIZE stack slot')
    return int(m[1], 0), int(m[2])


class UnsupportedRelease(ValueError):
    """No profile pins this phase executable."""


def find_phase_exe(sdk: Path, module: str) -> Path | None:
    """PHASE.EXE inside an SHC directory of any layout and file-name case."""
    sdk = Path(sdk)
    want = module.upper().removesuffix('.EXE') + '.EXE'
    for folder in (sdk, sdk / 'bin', sdk / 'utils/compiler/Shc/bin'):
        if folder.is_dir():
            for p in folder.iterdir():
                if p.name.upper() == want and p.is_file():
                    return p
    if sdk.is_dir():
        return next((p for p in sorted(sdk.rglob('*')) if p.name.upper() == want and p.is_file()), None)
    return None


def sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def address(text: str) -> int:
    return int(text, 16)


def image_tokens(spec: str) -> list[int]:
    return [v for v in (int(t, 16) for t in HEX.findall(spec)) if IMAGE_LO <= v < IMAGE_HI]


def validate(profile: dict, allow_unverified: bool = False) -> None:
    """Raise ValueError unless the profile is structurally sound."""
    name = profile.get('release', '?')
    for key in ('format', 'release', 'label', 'phases', 'symbols', 'decoder', 'recipes'):
        if key not in profile:
            raise ValueError(f'profile {name}: missing {key!r}')
    if profile['format'] != FORMAT:
        raise ValueError(f'profile {name}: format {profile["format"]} != {FORMAT}')
    if not re.fullmatch(r'\d+\.\d+r\d+', profile['release']):
        raise ValueError(f'profile {name}: release must look like 5.1r08')
    for phase, info in profile['phases'].items():
        if not re.fullmatch(r'[0-9a-f]{64}', info.get('sha256', '')):
            raise ValueError(f'profile {name}: {phase} sha256 is not 64 hex digits')
    for phase, entries in profile['symbols'].items():
        if phase not in profile['phases']:
            raise ValueError(f'profile {name}: symbols for unpinned phase {phase}')
        for sym, spec in entries.items():
            if spec.get('kind') not in ('code', 'data'):
                raise ValueError(f'profile {name}: {phase}.{sym} kind must be code or data')
            if spec['kind'] == 'data' and spec.get('size') not in (1, 2, 4):
                raise ValueError(f'profile {name}: {phase}.{sym} needs size 1, 2 or 4')
            if spec.get('address') is None:
                if allow_unverified:
                    continue
                raise ValueError(f'profile {name}: {phase}.{sym} has no address')
            if not IMAGE_LO <= address(spec['address']) < IMAGE_HI:
                raise ValueError(f'profile {name}: {phase}.{sym} outside the image')
    for recipe, r in profile['recipes'].items():
        phase = r.get('phase')
        if phase != RECIPE_PHASE.get(recipe, phase):
            raise ValueError(f'profile {name}: recipe {recipe} must use {RECIPE_PHASE[recipe]}')
        if phase not in profile['phases']:
            raise ValueError(f'profile {name}: recipe {recipe} phase {phase} not pinned')
        if not r.get('breaks'):
            raise ValueError(f'profile {name}: recipe {recipe} has no breaks')
        known = {address(s['address']) for s in profile['symbols'].get(phase, {}).values()
                 if s.get('address')}
        for spec in r['breaks'] + r.get('dumps', []):
            for v in image_tokens(spec):
                if v not in known:
                    raise ValueError(f'profile {name}: recipe {recipe} uses {v:#x}, '
                                     f'which is not a {phase} symbol')
        if not isinstance(r.get('verified'), bool):
            raise ValueError(f'profile {name}: recipe {recipe} needs verified true/false')
        if r['verified'] and not allow_unverified:
            v = r.get('verification') or {}
            if v.get('assembly_identical') is not True or not v.get('decoded'):
                raise ValueError(f'profile {name}: recipe {recipe} is verified without evidence')
        if recipe not in RECIPE_PHASE:
            continue
        if recipe not in profile['decoder']:
            raise ValueError(f'profile {name}: recipe {recipe} has no decoder parameters')
        symbols, params = REQUIRED[recipe]
        missing = sorted(symbols - set(profile['symbols'].get(phase, {})))
        missing += sorted(params - set(profile['decoder'][recipe]))
        if recipe == 'delay-slot' and not {'flags_register', 'flags_or'} & set(profile['decoder'][recipe]):
            missing.append('flags_register or flags_or')
        if missing:
            raise ValueError(f'profile {name}: recipe {recipe} lacks {", ".join(missing)}')
    for recipe, params in profile['decoder'].items():
        for k, v in params.items():
            if k.endswith('_register') and v not in X86_REGISTERS:
                try:
                    stack_location(v)
                except ValueError:
                    raise ValueError(f'profile {name}: decoder {recipe}.{k}={v!r} is not an x86 '
                                     'register or esp+OFFSET:SIZE stack slot') from None


def render_recipe(profile: dict, recipe: str, reference: dict | None = None) -> dict:
    """The recipe with literal addresses; with ``reference``, translate its addresses."""
    if reference is None:
        return dict(profile['recipes'][recipe])
    r = dict(reference['recipes'][recipe])
    phase = r['phase']
    mapping, unresolved = {}, {}
    for sym, spec in reference['symbols'][phase].items():
        target = profile['symbols'].get(phase, {}).get(sym, {}).get('address')
        if target is None:
            unresolved[address(spec['address'])] = sym
        else:
            mapping[address(spec['address'])] = address(target)

    def sub(spec: str) -> str:
        def one(m):
            v = int(m[0], 16)
            if not IMAGE_LO <= v < IMAGE_HI:
                return m[0]
            if v in unresolved:
                raise ValueError(f'{phase}.{unresolved[v]} is unresolved')
            if v not in mapping:
                raise ValueError(f'{v:#x} in recipe {recipe} is not a reference symbol')
            return '0x%x' % mapping[v]
        return HEX.sub(one, spec)
    r['breaks'] = [sub(s) for s in r['breaks']]
    r['dumps'] = [sub(s) for s in r.get('dumps', [])]
    return r


@functools.lru_cache(maxsize=None)
def _load_dir(directory: str) -> tuple:
    found = []
    for path in sorted(Path(directory).glob('*.json')):
        profile = json.loads(path.read_text())
        validate(profile)
        profile['_path'] = str(path)
        found.append(profile)
    return tuple(found)


def load_all(directory: Path | None = None) -> list[dict]:
    return list(_load_dir(str(directory or PROFILE_DIR)))


def by_release(release: str, directory: Path | None = None) -> dict:
    for p in load_all(directory):
        if p['release'] == release:
            return p
    raise KeyError(release)


def for_sha256(digest: str, directory: Path | None = None) -> tuple[dict, str] | None:
    """(profile, phase) whose pinned phase executable has this SHA-256."""
    for p in load_all(directory):
        for phase, info in p['phases'].items():
            if info['sha256'] == digest:
                return p, phase
    return None


def reference() -> dict:
    """The 5.1r08 profile; decoders default to it for backward compatibility."""
    return by_release('5.1r08')


def symbol(profile: dict, phase: str, name: str) -> int:
    return address(profile['symbols'][phase][name]['address'])


def supported_summary(directory: Path | None = None) -> list[str]:
    lines = []
    for p in sorted(load_all(directory), key=lambda p: release_key(p['release'])):
        ok = [n for n, r in p['recipes'].items() if r['verified']]
        lines.append(f"  {p['release']:8s} {', '.join(ok) or '(no verified recipes)'}")
    return lines


def release_key(release: str) -> tuple:
    m = re.fullmatch(r'(\d+)\.(\d+)r(\d+)', release)
    return tuple(int(x) for x in m.groups()) if m else (999,)


def unsupported_message(phase: str, digest: str, path: Path | None = None,
                        recipe: str | None = None, directory: Path | None = None) -> str:
    where = f' ({path})' if path else ''
    lines = [f'No shcdbg profile matches this {phase}.EXE{where}.',
             f'  observed SHA-256: {digest}']
    if recipe:
        lines.append(f'  requested recipe: {recipe}')
    lines += ['Releases with profiles (verified recipes):', *supported_summary(directory), '',
              'Manual --break / --trace / --dump work on EVERY SHC release (and any Win32',
              'compiler under wibo) without a profile; only --recipe decoding needs one.',
              'To add this release, generate a candidate with port_profile.py and verify it',
              f'live on examples/demo.c + examples/coverage.c ({PORTING_DOC}):',
              '  python3 port_profile.py match /path/to/this/shc --reference profiles/5.1r08.json \\',
              '      --reference-sdk ~/sdk/shc-v5.1r08-dl --release X.YrZZ --out /tmp/X.YrZZ.json',
              '  python3 port_profile.py verify /tmp/X.YrZZ.json --sdk /path/to/this/shc \\',
              '      --compare-sdk ~/sdk/shc-v5.1r08-dl --write']
    return '\n'.join(lines)


def require_release(sdk: Path, phases: list[str], release: str, tool: str) -> None:
    """Refuse to run a tool whose addresses belong to one release on another one."""
    pinned = by_release(release)['phases']
    for phase in phases:
        exe = find_phase_exe(sdk, phase)
        if exe is None:
            raise ValueError(f'{tool}: {phase}.EXE not found under {sdk} (set SDK_PATH)')
        digest = sha256(exe)
        if digest == pinned[phase]['sha256']:
            continue
        found = for_sha256(digest)
        what = f"SHC {found[0]['release']}" if found else 'an SHC release without a profile'
        verified = (', '.join(n for n, r in found[0]['recipes'].items() if r['verified'])
                    if found else 'none')
        raise UnsupportedRelease(
            f'{tool} decodes SHC {release} internals only; {exe} is {what}\n'
            f'  ({phase}.EXE SHA-256 {digest}).\n'
            f'On this release use shcdbg.py run/replay --recipe (verified here: {verified})\n'
            'or manual --break/--trace/--dump, which work on every release.\n'
            'Tool support per release: README.md "Supported SHC versions"; '
            f'porting: {PORTING_DOC}.')
