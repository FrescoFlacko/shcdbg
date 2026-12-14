#!/usr/bin/env python3
"""Capture SHC's phase inputs, replay a phase, and report guest debugger events."""
from __future__ import annotations
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import signal
from decode import (allocator_calls, describe, describe_fpr, fpr_calls, schedule_issues,
                    pool_events, delay_acceptances, colouring_groups)
import profiles

# Debugger builds and run records live outside the repository (tools/shcdbg/build_wibo.sh uses the same root).
DEFAULT_ROOT = Path(os.environ.get('SHCDBG_ROOT', os.path.expanduser('~/.shcdbg')))


def sdk_tools_folder() -> Path:
    """The folder holding the SDK's shc.exe: SDK_PATH from the environment or .env, any layout (as build.sh)."""
    sdk = os.environ.get('SDK_PATH')
    env_file = Path(__file__).resolve().parents[2] / '.env'
    if not sdk and env_file.is_file():
        m = re.search(r'^\s*(?:export\s+)?SDK_PATH\s*=\s*["\']?([^"\'\n]+)', env_file.read_text(), re.M)
        sdk = m[1].strip() if m else None
    if not sdk:
        return Path('utils/compiler/Shc/bin')
    sdk = Path(sdk).expanduser()
    usual = sdk / 'utils/compiler/Shc/bin'
    if usual.is_dir():
        return usual
    found = next((p.parent for p in sdk.rglob('*') if p.name.lower() == 'shc.exe'), None)
    return found or usual


DEFAULT_SDK = sdk_tools_folder()
FLAGS = ['-cpu=sh4', '-endian=little', '-fpu=single', '-division=cpu',
         '-round=nearest', '-pic=0', '-macsave=0', '-optimize=1', '-size',
         '-string=const', '-section=p=P,c=C,d=D,b=B']
PHASES = ['SHC', 'SHCPREP', 'SHCPP', 'SHCPRM', 'SHCFRT', 'SHCMDL', 'SHCGEN',
          'SHCPEP', 'SHCASM', 'SHCTIL']
DECODED = ('schedule.json', 'pools.json', 'delays.json', 'allocator.json', 'fpr.json',
           'colouring.json')
DEBUG_KEYS = ['WIBODBG_LOG', 'WIBODBG_CAPTURE', 'WIBODBG_MODULE', 'WIBODBG_BREAK',
              'WIBODBG_DUMP', 'WIBODBG_TRACE', 'WIBODBG_LIMIT']


def win(path: Path) -> str:
    return 'Z:' + str(path.resolve()).replace('/', '\\')


def host(path: str) -> Path:
    if not path.upper().startswith('Z:'):
        raise ValueError(f'Only wibo Z: paths can be replayed: {path}')
    return Path(path[2:].replace('\\', '/'))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def unit_flags(header: str) -> list[str]:
    """Consume compiler flags only; layout annotations belong to the linker."""
    header = header.strip()
    if header.startswith('/*'):
        header = header[2:]
    if header.endswith('*/'):
        header = header[:-2]
    tokens = shlex.split(header)
    result = []
    i = 0
    annotations = {'@unit', '@data', '@fill', '@poolalign'}
    while i < len(tokens):
        t = tokens[i]
        if t in annotations:
            if i + 1 >= len(tokens):
                raise ValueError(f'Missing value after {t}')
            i += 2
            continue
        if not t.startswith('-'):
            raise ValueError(f'Unexpected unit-header token: {t}')
        # Prevent a header from redirecting output into the SDK or elsewhere.
        if re.match(r'-(object|code|output|subcommand)(=|$)', t, re.I):
            raise ValueError(f'Output option is controlled by shcdbg: {t}')
        result.append(t)
        i += 1
    return result


def effective_flags(extra: list[str], drop: list[str] = ()) -> list[str]:
    """Baseline flags overridden by key; `drop` removes baseline options an older
    driver rejects (e.g. 5.0r10 predates -fpu and -round)."""
    keys = {x.split('=')[0].lower() for x in extra}
    keys |= {'-' + d.lstrip('-').split('=')[0].lower() for d in drop}
    return [x for x in FLAGS if x.split('=')[0].lower() not in keys] + extra


def debug_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in DEBUG_KEYS:
        env.pop(k, None)
    return env


def call(command: list[str], cwd: Path, env: dict, log: Path, expected: int = 0) -> int:
    with log.open('wb') as stream:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=stream,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            proc.wait(timeout=120)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
    if proc.returncode != expected:
        raise RuntimeError(f'Compiler/debugger exited {proc.returncode}; see {log}\n'
                           + log.read_text(errors='replace')[-2000:])
    return proc.returncode


@contextlib.contextmanager
def locked(out: Path):
    with (out / 'lock').open('w') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def snapshot_hashes(snapshot: Path) -> dict[str, str]:
    return {str(p.relative_to(snapshot)): digest(p)
            for p in sorted(snapshot.glob('*/*')) if p.is_file()}


def check_inputs(manifest: dict) -> None:
    for path, sha in manifest['compiler_sha256'].items():
        if digest(Path(path)) != sha:
            raise ValueError(f'Compiler changed: {path}')
    for snapshot, hashes in manifest['snapshots'].items():
        if snapshot_hashes(Path(snapshot)) != hashes:
            raise ValueError(f'Saved phase input changed: {snapshot}')


def restore(out: Path, phase: dict) -> Path:
    """Restore only the private work directory we created; cmn embeds its paths."""
    work = out / 'work'
    if Path(phase['cwd']) != work or work.is_symlink():
        raise ValueError('Replay requires the original run location and private workspace')
    tmp = host(phase['environment']['SHC_TMP'])
    if tmp != work / 'tmp' and work / 'tmp' not in tmp.parents:
        raise ValueError('Refusing to restore temp files outside this run')
    snapshot = Path(phase['snapshot'])
    if snapshot.parent != out / 'capture' or snapshot.is_symlink():
        raise ValueError('Snapshot is outside this run')
    shutil.rmtree(work)
    work.mkdir()
    tmp.mkdir(parents=True)
    for label, dest in [('cwd', work), ('tmp', tmp)]:
        for p in (snapshot / label).iterdir():
            if p.is_symlink() or not p.is_file():
                raise ValueError(f'Unexpected saved input: {p}')
            shutil.copyfile(p, dest / p.name)
    return work


def select_phase(manifest: dict, name: str) -> tuple[int, dict]:
    matches = [(i, p) for i, p in enumerate(manifest['phases'])
               if p['module'].upper() == name.upper().removesuffix('.EXE') + '.EXE']
    if len(matches) != 1:
        raise ValueError(f'Expected one {name} invocation, found {len(matches)}; '
                         f"captured {[p['module'] for p in manifest['phases']]}")
    return matches[0]


def compiler_exe(sdk: Path, module: str) -> Path:
    """A phase executable in an SHC directory of any layout or file-name case."""
    found = profiles.find_phase_exe(sdk, module)
    if found is None:
        raise ValueError(f'{module.upper()}.EXE not found under {sdk}; pass --sdk the SHC directory')
    return found


def phase_profile(path: Path, explicit: Path | None = None) -> dict | None:
    """The profile pinning this phase executable's SHA-256 (or --profile FILE), if any."""
    sha = digest(path)
    if explicit is not None:
        profile = json.loads(explicit.read_text())
        profiles.validate(profile, allow_unverified=True)
        profile['_path'] = str(explicit)
        if sha not in {i['sha256'] for i in profile['phases'].values()}:
            raise ValueError(f'{explicit} does not pin {path} (SHA-256 {sha})')
        return profile
    found = profiles.for_sha256(sha)
    return found[0] if found else None


def legacy_recipe(sha: str, name: str) -> dict | None:
    """decisions.json (the original 5.1r08 recipe table) as a fallback map."""
    legacy = Path(__file__).with_name('decisions.json')
    if not legacy.is_file():
        return None
    recipe = json.loads(legacy.read_text())['recipes'].get(name)
    return recipe if recipe and recipe['sha256'] == sha else None


def profile_recipe(path: Path, phase: str, name: str, explicit: Path | None = None,
                   allow_unverified: bool = False) -> dict:
    """Select the recipe from the profile whose phase SHA-256 matches, or explain."""
    sha = digest(path)
    profile = phase_profile(path, explicit)
    if profile is None:
        legacy = legacy_recipe(sha, name)
        if legacy is not None:
            return legacy
        raise profiles.UnsupportedRelease(profiles.unsupported_message(phase, sha, path, name))
    pinned = next(ph for ph, i in profile['phases'].items() if i['sha256'] == sha)
    if pinned.upper() != phase.upper():
        raise ValueError(f'{path} is the {profile["release"]} {pinned}.EXE, not {phase}.EXE')
    recipe = profile['recipes'].get(name)
    if recipe is None or not (recipe['verified'] or allow_unverified):
        why = profile.get('unsupported', {}).get(name, 'not verified for this release')
        ok = sorted(n for n, r in profile['recipes'].items() if r['verified'])
        raise ValueError(f'Recipe {name!r} is not available for SHC {profile["release"]}: {why}\n'
                         f'Verified recipes for {profile["release"]}: {", ".join(ok) or "none"}\n'
                         'Manual --break/--trace/--dump still work on this release.')
    if recipe['phase'].upper() != phase.upper():
        raise ValueError(f"Recipe {name} runs in {recipe['phase']}, not --phase {phase}")
    return dict(recipe, sha256=sha, release=profile['release'])


def recipes(args) -> dict:
    if args.point:
        data = json.loads(args.map.read_text())
        entry = next((e for e in data['entries'] if e['name'] == args.point), None)
        if entry is None:
            raise ValueError('Unknown map point: ' + args.point)
        if entry['module'] != args.phase + '.EXE':
            raise ValueError('Map point phase differs from --phase')
        return {'phase': args.phase, 'sha256': data['modules'][entry['module']]['sha256'],
                'breaks': [entry['start']], 'dumps': [], 'description': entry['summary']}
    if not args.recipe:
        return {}
    if args.map is None:
        if args.recipe_phase_path is None:
            raise ValueError('Recipe needs the phase executable')
        recipe = profile_recipe(args.recipe_phase_path, args.phase, args.recipe,
                                args.profile, args.allow_unverified)
    else:
        data = json.loads(args.map.read_text())
        recipe = data['recipes'][args.recipe]
    if recipe['phase'].upper() != args.phase.upper():
        raise ValueError(f"Recipe {args.recipe} runs in {recipe['phase']}, not --phase {args.phase}")
    return recipe


def report(out: Path, manifest: dict, phase: dict, ev: list[dict], comparison: dict,
           explicit: Path | None = None, allow_unverified: bool = False) -> str:
    hits = [e for e in ev if e['event'] in ('break', 'instruction')]
    lines = [f"SHC debugger: {phase['module']}", '',
             f"Source SHA-256: {manifest['source_sha256']}",
             f"Full assembly SHA-256: {manifest['assembly_sha256']}",
             f"Replay: {comparison['status']}",
             f"Final assembly identical: {comparison.get('assembly_identical', 'not checked')}",
             f"Captured {len(hits)} breakpoint/instruction events.", '',
             'Exact guest command line:', phase['command_line'], '',
             'Events (guest x86 registers; SH-4 register IDs live in compiler data):']
    profile = phase_profile(Path(phase['path']), explicit)
    module = phase['module'].upper()
    if profile is not None:
        lines.insert(2, f"Profile: SHC {profile['release']} ({Path(profile['_path']).name})")
        lines.insert(3, '')
    else:
        lines.insert(2, 'Profile: none for this phase SHA-256 (raw events only; see --list-profiles)')
        lines.insert(3, '')
    usable = (lambda recipe: profile is not None and recipe in profile['recipes']
              and (profile['recipes'][recipe]['verified'] or allow_unverified))
    calls = allocator_calls(ev, profile) if module == 'SHCGEN.EXE' and usable('registers') else []
    if calls:
        (out / 'allocator.json').write_text(json.dumps(calls, indent=2) + '\n')
        lines += describe(calls, profile['release']) + ['']
    fprs = fpr_calls(ev, profile) if module == 'SHCGEN.EXE' and usable('fp-registers') else []
    if fprs:
        (out / 'fpr.json').write_text(json.dumps(fprs, indent=2) + '\n')
        lines += describe_fpr(fprs, profile['decoder']['fp-registers']['fr_base_id']) + ['']
    if module == 'SHCMDL.EXE' and usable('colouring'):
        groups = colouring_groups(ev, profile)
        if groups:
            (out / 'colouring.json').write_text(json.dumps(groups, indent=2) + '\n')
            lines += ['SHCMDL global colouring (sorted node priorities; colour commits):']
            for g in groups:
                lines.append(f"group {g['group']}: {g['node_count']} nodes, priorities "
                             + ' '.join(str(n.get('priority', '?')) for n in g['sorted']))
                lines += [f"    {c['bank']} colour {c['colour']} -> {c['register']}" for c in g['commits']]
            lines.append('')
    if module == 'SHCASM.EXE' and (usable('schedule') or usable('pools')):
        issues = schedule_issues(ev, profile) if usable('schedule') else []
        pools = pool_events(ev, profile) if usable('pools') else []
        if issues:
            (out / 'schedule.json').write_text(json.dumps(issues, indent=2) + '\n')
            lines += ['SH4 issue selections:'] + [str(x) for x in issues] + ['']
        if pools:
            (out / 'pools.json').write_text(json.dumps(pools, indent=2) + '\n')
            lines += ['Literal pool emission:'] + [str(x) for x in pools] + ['']
    if module == 'SHCPEP.EXE' and usable('delay-slot'):
        accepted = delay_acceptances(ev, profile)
        if accepted:
            (out / 'delays.json').write_text(json.dumps(accepted, indent=2) + '\n')
            lines += ['Delay-slot acceptance stores:'] + [str(x) for x in accepted] + ['']
    for e in hits[:200]:
        regs = ' '.join(f'{k}={v:08x}' for k, v in e['registers'].items() if k != 'eip')
        lines.append(f"{e['sequence']:5d} {e['event']:11s} VA {e['va']:08x} {regs}")
        for d in e['dumps']:
            lines.append(f"      [{d['address']:08x}] {d['hex']}"
                         + (' (unreadable tail)' if len(d['hex']) != d['requested'] * 2 else ''))
    if len(hits) > 200:
        lines.append(f'First 200 shown; all {len(hits)} events are in replay_events.jsonl.')
    lines += ['', f'Artifacts: {out}', '']
    return '\n'.join(lines)


def replay(args, out: Path, manifest: dict) -> None:
    check_inputs(manifest)
    index, phase = select_phase(manifest, args.phase)
    args.recipe_phase_path = Path(phase['path'])
    recipe = recipes(args)
    if recipe.get('sha256') and digest(Path(phase['path'])) != recipe['sha256']:
        raise ValueError('Recipe compiler hash does not match the loaded phase')
    work = restore(out, phase)
    (work / 'include').symlink_to(Path(manifest['source']).parent, target_is_directory=True)
    env = debug_env()
    env.update(phase['environment'])
    log = out / 'replay_events.jsonl'
    log.unlink(missing_ok=True)
    for stale in DECODED:
        (out / stale).unlink(missing_ok=True)
    env.update(WIBODBG_LOG=str(log), WIBODBG_MODULE=args.phase,
               WIBODBG_LIMIT=str(args.limit))
    breaks = args.breaks or recipe.get('breaks', [])
    dumps = args.dump or recipe.get('dumps', [])
    if breaks:
        env['WIBODBG_BREAK'] = ','.join(breaks)
    if dumps:
        env['WIBODBG_DUMP'] = ','.join(dumps)
    if args.trace:
        env['WIBODBG_TRACE'] = args.trace
    (out / 'debug_config.json').write_text(json.dumps({'phase': args.phase, 'recipe': args.recipe,
        'release': recipe.get('release'),
        'point': args.point, 'breaks': breaks, 'dumps': dumps, 'trace': args.trace,
        'limit': args.limit, 'description': recipe.get('description')}, indent=2) + '\n')
    command = [str(args.wibo), '--cmdline', phase['command_line'], phase['path']]
    call(command, work, env, out / 'replay.log', phase['exit_code'])
    ev = events(log)
    # The next phase starts after this phase has closed its output files.
    comparison = {'status': 'not checked: no next phase', 'files': {}}
    if index + 1 < len(manifest['phases']):
        after = Path(manifest['phases'][index + 1]['snapshot'])
        before = Path(phase['snapshot'])
        changed = {k: sha for k, sha in snapshot_hashes(after).items()
                   if snapshot_hashes(before).get(k) != sha and not k.endswith(('.cmn', '.til'))}
        mismatch = []
        for key, sha in changed.items():
            label, name = key.split('/', 1)
            dest = (work if label == 'cwd' else host(phase['environment']['SHC_TMP'])) / name
            actual = digest(dest) if dest.exists() else None
            comparison['files'][key] = {'expected': sha, 'actual': actual}
            if actual != sha:
                mismatch.append(key)
        comparison['status'] = ('byte-identical phase outputs' if changed else
                                'no changed output files available')
        if mismatch:
            comparison['status'] = 'DIFFERS: ' + ', '.join(mismatch)
    # Run the remaining phases on the replay's actual output, including its cmn.
    tail_env = debug_env()
    for next_phase in manifest['phases'][index + 1:]:
        # The driver creates helper control files (notably SHCTIL's .til).
        # Restore only absent files, preserving all newly replayed outputs.
        for label, dest in [('cwd', work), ('tmp', host(next_phase['environment']['SHC_TMP']))]:
            dest.mkdir(parents=True, exist_ok=True)
            for saved in (Path(next_phase['snapshot']) / label).iterdir():
                if not (dest / saved.name).exists():
                    shutil.copyfile(saved, dest / saved.name)
        tail_env.update(next_phase['environment'])
        call([str(args.wibo), '--cmdline', next_phase['command_line'], next_phase['path']],
             work, tail_env, out / ('tail_' + next_phase['module'] + '.log'),
             next_phase['exit_code'])
    if (work / 'output.s').exists():
        shutil.copyfile(work / 'output.s', out / 'replay.s')
        comparison['assembly_sha256'] = digest(out / 'replay.s')
        comparison['assembly_identical'] = comparison['assembly_sha256'] == manifest['assembly_sha256']
        if not comparison['assembly_identical']:
            comparison['status'] = 'DIFFERS: final assembly'
    (out / 'replay_comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
    text = report(out, manifest, phase, ev, comparison, args.profile, args.allow_unverified)
    (out / 'report.txt').write_text(text)
    print(text)
    if comparison['status'].startswith('DIFFERS'):
        raise RuntimeError('Replay output differs from the full driver run')
    if (breaks or args.trace) and not any(e['event'] in ('break', 'instruction') for e in ev):
        raise RuntimeError('No breakpoint hit; see armed/module events and verify instruction boundaries')
    check_inputs(manifest)


def run(args) -> None:
    src = args.source.resolve()
    data = src.read_bytes()
    header = args.unit_header
    if header is None and data.startswith(b'/* @unit'):
        header = data.decode().splitlines()[0]
    flags = effective_flags(unit_flags(header or ''), args.drop_flag)
    driver = compiler_exe(args.sdk, 'SHC')
    if args.recipe and args.map is None:
        # Refuse an unsupported release before spending a compile.
        profile_recipe(compiler_exe(args.sdk, args.phase), args.phase, args.recipe,
                       args.profile, args.allow_unverified)
    out = args.out.resolve() if args.out else DEFAULT_ROOT / 'runs' / datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    out.mkdir(parents=True, exist_ok=False)
    work = out / 'work'
    work.mkdir()
    (work / 'tmp').mkdir()
    (out / 'capture').mkdir()
    # Preserve the original basename for local include and source diagnostics.
    shutil.copyfile(src, work / src.name)
    env = debug_env()
    env.update(SHC_LIB=win(driver.parent), SHC_INC=win(driver.parent), SHC_TMP=win(work / 'tmp'),
               WIBODBG_LOG=str(out / 'capture_events.jsonl'), WIBODBG_CAPTURE=str(out / 'capture'))
    # Includes resolve from the input's source directory. Local files remain read-only inputs.
    (work / 'include').symlink_to(src.parent, target_is_directory=True)
    flags += ['-include=include']
    command = [str(args.wibo), str(driver), src.name,
               '-code=asm', '-object=output.s', *flags]
    with locked(out):
        compiler_sha = {str(p): digest(p) for p in sorted(driver.parent.iterdir())
                        if p.suffix.upper() == '.EXE' and p.is_file()}
        call(command, work, env, out / 'compile.log')
        assembly = work / 'output.s'
        if not assembly.is_file():
            raise RuntimeError('SHC did not emit output.s')
        shutil.copyfile(assembly, out / 'baseline.s')
        captured = events(out / 'capture_events.jsonl')
        phases = [e for e in captured if e['event'] == 'module']
        exits = {e['pid']: e['code'] for e in captured if e['event'] == 'phase_exit'}
        for phase in phases:
            phase['exit_code'] = exits[phase['pid']]
        manifest = {'format': 1, 'source': str(src), 'source_sha256': hashlib.sha256(data).hexdigest(),
                    'command': command, 'compiler_sha256': compiler_sha,
                    'wibo_sha256': digest(args.wibo), 'assembly_sha256': digest(assembly),
                    'phases': phases, 'snapshots': {p['snapshot']: snapshot_hashes(Path(p['snapshot'])) for p in phases}}
        (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        replay(args, out, manifest)
    if src.read_bytes() != data:
        raise RuntimeError('Source changed during compilation')


def list_profiles() -> str:
    lines = [f'shcdbg profiles ({profiles.PROFILE_DIR}):', '']
    for p in sorted(profiles.load_all(), key=lambda p: profiles.release_key(p['release'])):
        lines.append(f"SHC {p['release']}  {p['label']}")
        for phase, info in p['phases'].items():
            recipes_for = [n for n, r in p['recipes'].items() if r['phase'] == phase and r['verified']]
            lines.append(f"    {phase:7s} {info['sha256'][:16]}  {', '.join(recipes_for) or '-'}")
        for name, why in p.get('unsupported', {}).items():
            lines.append(f'    not available: {name} ({why})')
        lines.append('')
    lines += ['Raw run/replay with --break/--trace/--dump works on every SHC release without a profile.',
              f'Add a release: port_profile.py + {profiles.PORTING_DOC}.']
    return '\n'.join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--list-profiles', action='store_true',
                        help='list supported SHC releases, phase SHA-256 prefixes and verified recipes')
    sub = parser.add_subparsers(dest='action')
    for action in ('run', 'replay'):
        p = sub.add_parser(action)
        if action == 'run':
            p.add_argument('source', type=Path)
            p.add_argument('--unit-header')
            p.add_argument('--drop-flag', action='append', default=[], metavar='NAME',
                           help='omit a baseline option, e.g. --drop-flag fpu --drop-flag round for 5.0r10')
            p.add_argument('--out', type=Path, help='new retained artifact directory')
            p.add_argument('--sdk', type=Path, default=DEFAULT_SDK,
                           help='SHC directory (any layout; e.g. ~/sdk/shc-v5.0r26-dl)')
        else:
            p.add_argument('directory', type=Path)
        p.add_argument('--wibo', type=Path, default=DEFAULT_ROOT / 'bin/wibo-dbg')
        p.add_argument('--phase', type=str.upper, choices=PHASES,
                       help='phase to replay (default: the recipe\'s phase, else SHCGEN)')
        p.add_argument('--break', dest='breaks', action='append', default=[],
                       help='VA or +RVA; repeat or comma-separate')
        p.add_argument('--dump', action='append', default=[], help='eax+0x20:64, esp:128, or 0xADDRESS:SIZE')
        p.add_argument('--trace', help='VA:VA, exclusive end; stop stepping on leaving range')
        p.add_argument('--limit', type=int, default=10000)
        names = p.add_mutually_exclusive_group()
        names.add_argument('--recipe')
        names.add_argument('--point', help='entry name in an internals map supplied with --map')
        p.add_argument('--map', type=Path, help='recipes JSON or static internals map')
        p.add_argument('--profile', type=Path,
                       help='use this profile JSON (must pin the phase SHA-256) instead of profiles/')
        p.add_argument('--allow-unverified', action='store_true',
                       help='run/decode recipes marked "verified": false (porting only)')
    args = parser.parse_args(argv)
    if args.list_profiles:
        print(list_profiles())
        return 0
    if args.action is None:
        parser.error('choose run or replay (or --list-profiles)')
    try:
        if args.phase is None:
            args.phase = profiles.RECIPE_PHASE.get(args.recipe, 'SHCGEN')
        if args.limit < 1 or args.limit > 1000000:
            raise ValueError('--limit must be 1..1000000')
        args.wibo = args.wibo.resolve()
        if args.point and args.map is None:
            args.map = Path(__file__).with_name('internals.json')
        if args.action == 'run':
            args.sdk = args.sdk.resolve()
            run(args)
        else:
            out = args.directory.resolve()
            manifest = json.loads((out / 'manifest.json').read_text())
            with locked(out):
                replay(args, out, manifest)
    except profiles.UnsupportedRelease as e:
        print(f'shcdbg: {e}', file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as e:
        print(f'shcdbg: {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
