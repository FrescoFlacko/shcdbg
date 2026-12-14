"""Release profiles (profiles/*.json): schema, SHA-256 selection, decoder locations and
live end-to-end verification of every installed SHC release.

The live test looks for $SHC_SDK_ROOT/shc-v<release>-dl (default ~/sdk) and
$SHCDBG_ROOT/bin/wibo-dbg (default ~/.shcdbg); each missing release is skipped.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contextlib
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest

import decode
import port_profile
import profiles
import shcdbg

ROOT = Path(__file__).resolve().parents[1]
SDK_ROOT = Path(os.environ.get('SHC_SDK_ROOT', os.path.expanduser('~/sdk')))
WIBO = Path(os.environ.get('SHCDBG_ROOT', os.path.expanduser('~/.shcdbg'))) / 'bin/wibo-dbg'
CORE = {'5.0r26', '5.0r28', '5.1r01', '5.1r08', '5.1r11', '5.1r13'}


class ProfileSchemaTests(unittest.TestCase):
    def setUp(self):
        self.all = profiles.load_all()

    def test_every_profile_validates(self):
        for p in self.all:
            with self.subTest(release=p['release']):
                profiles.validate(p)
                self.assertEqual(Path(p['_path']).name, p['release'] + '.json')

    def test_core_releases_present_with_all_recipes_verified(self):
        found = {p['release']: p for p in self.all}
        self.assertLessEqual(CORE, set(found))
        for release in CORE:
            recipes = found[release]['recipes']
            self.assertEqual(set(recipes), set(profiles.RECIPE_PHASE), release)
            self.assertTrue(all(r['verified'] for r in recipes.values()), release)

    def test_release_names_and_phase_hashes_are_unique(self):
        releases = [p['release'] for p in self.all]
        self.assertEqual(len(releases), len(set(releases)))
        seen = {}
        for p in self.all:
            for phase, info in p['phases'].items():
                self.assertNotIn(info['sha256'], seen, f"{p['release']} {phase} duplicates {seen.get(info['sha256'])}")
                seen[info['sha256']] = (p['release'], phase)

    def test_verified_recipes_carry_live_evidence_for_every_breakpoint(self):
        for p in self.all:
            for name, r in p['recipes'].items():
                if not r['verified']:
                    continue
                with self.subTest(release=p['release'], recipe=name):
                    v = r['verification']
                    self.assertIs(v['assembly_identical'], True)
                    self.assertGreater(v['decoded'], 0)
                    self.assertEqual(set(v['breaks_hit']), set(r['breaks']))
                    self.assertTrue(all(n > 0 for n in v['breaks_hit'].values()))
                    for src, e in v['sources'].items():
                        self.assertTrue((ROOT / src).is_file(), src)
                        self.assertIs(e['assembly_identical'], True)

    def test_every_symbol_is_used_by_a_recipe(self):
        # No unproven address may sit in a profile: each symbol feeds a break or dump.
        for p in self.all:
            for phase, entries in p['symbols'].items():
                used = set()
                for r in p['recipes'].values():
                    if r['phase'] == phase:
                        for spec in r['breaks'] + r.get('dumps', []):
                            used.update(profiles.image_tokens(spec))
                for name, spec in entries.items():
                    with self.subTest(release=p['release'], symbol=name):
                        self.assertIn(int(spec['address'], 16), used)

    def test_validation_rejects_broken_profiles(self):
        good = json.loads(json.dumps(profiles.reference()))
        good.pop('_path', None)
        cases = {
            'unknown address': lambda p: p['recipes']['pools']['breaks'].append('0x401234'),
            'bad sha': lambda p: p['phases']['SHCGEN'].update(sha256='xyz'),
            'bad register': lambda p: p['decoder']['registers'].update(score_register='r9'),
            'bad stack slot': lambda p: p['decoder']['registers'].update(select_register='esp+0x90:2'),
            'missing parameter': lambda p: p['decoder']['schedule'].pop('record_stride'),
            'evidence missing': lambda p: p['recipes']['schedule'].pop('verification'),
            'data size': lambda p: p['symbols']['SHCASM']['output_offset'].pop('size'),
        }
        for label, breaks in cases.items():
            with self.subTest(case=label):
                p = json.loads(json.dumps(good))
                breaks(p)
                with self.assertRaises(ValueError):
                    profiles.validate(p)


def fake_exe(directory: Path, name: str, payload: bytes) -> Path:
    path = directory / name
    path.write_bytes(b'MZ' + payload)
    return path


class SelectionTests(unittest.TestCase):
    def test_known_hash_selects_its_release(self):
        for p in profiles.load_all():
            for phase, info in p['phases'].items():
                found, pinned = profiles.for_sha256(info['sha256'])
                self.assertEqual((found['release'], pinned), (p['release'], phase))
        self.assertIsNone(profiles.for_sha256('0' * 64))

    def test_selection_by_sha256_of_the_phase_executable(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            exe = fake_exe(d, 'shcgen.exe', b'synthetic SHCGEN')
            sha = hashlib.sha256(exe.read_bytes()).hexdigest()
            p = json.loads(json.dumps(profiles.reference()))
            p.pop('_path', None)
            p['release'] = '9.9r99'
            p['phases'] = {'SHCGEN': {'sha256': sha}}
            p['symbols'] = {'SHCGEN': p['symbols']['SHCGEN']}
            p['recipes'] = {k: v for k, v in p['recipes'].items() if v['phase'] == 'SHCGEN'}
            pdir = d / 'profiles'
            pdir.mkdir()
            (pdir / '9.9r99.json').write_text(json.dumps(p))
            found, phase = profiles.for_sha256(sha, pdir)
            self.assertEqual((found['release'], phase), ('9.9r99', 'SHCGEN'))
            recipe = shcdbg.profile_recipe(exe, 'SHCGEN', 'fp-registers', pdir / '9.9r99.json')
            self.assertEqual((recipe['release'], recipe['sha256']), ('9.9r99', sha))
            with self.assertRaisesRegex(ValueError, 'not SHCASM'):
                shcdbg.profile_recipe(exe, 'SHCASM', 'pools', pdir / '9.9r99.json')
            p['recipes']['registers']['verified'] = False
            (pdir / '9.9r99.json').write_text(json.dumps(p))
            with self.assertRaisesRegex(ValueError, 'not available for SHC 9.9r99'):
                shcdbg.profile_recipe(exe, 'SHCGEN', 'registers', pdir / '9.9r99.json')
            self.assertEqual(shcdbg.profile_recipe(exe, 'SHCGEN', 'registers', pdir / '9.9r99.json',
                                                   allow_unverified=True)['release'], '9.9r99')

    def test_unknown_hash_explains_what_to_do(self):
        with tempfile.TemporaryDirectory() as d:
            exe = fake_exe(Path(d), 'SHCGEN.EXE', b'some future release')
            sha = hashlib.sha256(exe.read_bytes()).hexdigest()
            with self.assertRaises(profiles.UnsupportedRelease) as cm:
                shcdbg.profile_recipe(exe, 'SHCGEN', 'registers')
        text = str(cm.exception)
        for needle in [sha, 'registers', '5.1r08', '5.0r26', '--break', '--trace', '--dump',
                       'port_profile.py', 'docs/porting-versions.md']:
            self.assertIn(needle, text)

    def test_unknown_release_rejected_before_compiling(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            fake_exe(d, 'shc.exe', b'driver')
            fake_exe(d, 'shcgen.exe', b'unmapped release')
            src = d / 'a.c'
            src.write_text('int f(void) { return 1; }\n')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = shcdbg.main(['run', str(src), '--sdk', str(d), '--recipe', 'registers',
                                  '--out', str(d / 'run'), '--wibo', str(d / 'no-wibo')])
            self.assertEqual(rc, 2)
            self.assertIn('No shcdbg profile matches', err.getvalue())
            self.assertFalse((d / 'run').exists())

    def test_legacy_decisions_json_still_selects_5_1r08(self):
        sha = profiles.reference()['phases']['SHCGEN']['sha256']
        self.assertEqual(shcdbg.legacy_recipe(sha, 'registers')['breaks'][0], '0x413f60')
        self.assertIsNone(shcdbg.legacy_recipe('0' * 64, 'registers'))

    def test_recipe_implies_phase_and_list_profiles(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(shcdbg.main(['--list-profiles']), 0)
        text = out.getvalue()
        for p in profiles.load_all():
            self.assertIn('SHC ' + p['release'], text)
            self.assertIn(p['phases']['SHCASM']['sha256'][:16], text)
        self.assertIn('works on every SHC release', text)

    def test_find_phase_exe_any_layout_and_case(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / 'bin').mkdir()
            exe = fake_exe(d / 'bin', 'ShcAsm.Exe', b'x')
            self.assertEqual(profiles.find_phase_exe(d, 'SHCASM'), exe)
            self.assertEqual(profiles.find_phase_exe(d / 'bin', 'shcasm.exe'), exe)
            self.assertIsNone(profiles.find_phase_exe(d, 'SHCGEN'))


class DecoderLocationTests(unittest.TestCase):
    """Profiles name guest values by register, sub-register or stack slot."""

    def event(self, va, registers=None, stack=b'', dumps=()):
        return {'event': 'break', 'va': va, 'sequence': 1, 'registers': registers or {},
                'stack': {'hex': stack.ljust(128, b'\0').hex()}, 'dumps': list(dumps)}

    def test_value_locations(self):
        stack = bytearray(128)
        struct.pack_into('<H', stack, 0x12, 0x1234)
        e = self.event(0, {'ebx': 0xaabbccdd, 'esp': 0}, bytes(stack))
        self.assertEqual(decode.value(e, 'ebx'), 0xaabbccdd)
        self.assertEqual(decode.value(e, 'bx'), 0xccdd)
        self.assertEqual(decode.value(e, 'bl'), 0xdd)
        self.assertEqual(decode.value(e, 'esp+0x12:2'), 0x1234)
        self.assertEqual(decode.value(e, 'esp+0x12:1'), 0x34)

    def test_5_1r01_style_profile_decodes_stack_winner_and_or_store(self):
        p = profiles.by_release('5.1r01')
        sym = {k: int(v['address'], 16) for k, v in p['symbols']['SHCGEN'].items()}
        entry = self.event(sym['alloc_entry'], stack=struct.pack('<4I', 0x40b8b7, 0x11, 0, 1),
                           dumps=[{'address': sym['last_register'], 'hex': '00'}])
        score = self.event(sym['alloc_score'], {'ebx': 0xffff0003, 'eax': 2})
        winner = bytearray(128)
        struct.pack_into('<H', winner, 0x12, 3)
        select = self.event(sym['alloc_select'], {'ebx': 0x7f00}, bytes(winner))
        call, = decode.allocator_calls([entry, score, select], p)
        self.assertEqual((call['candidates'], call['selected'], call['previous_register']),
                         ([{'register': 3, 'class': 2}], 3, 0))
        accept = int(p['symbols']['SHCPEP']['delay_accept']['address'], 16)
        e = self.event(accept, {'edi': 0x5000}, dumps=[{'address': 0x5000, 'hex': '2a02'}])
        row, = decode.delay_acceptances([e], p)
        self.assertEqual((row['flags_before'], row['flags_after']), (2, 0x42))

    def test_check_decoded_rejects_garbage(self):
        good = [{'call': 1, 'candidates': [{'register': 3, 'class': 2}], 'selected': 3,
                 'previous_register': 255, 'source_line': 1}]
        self.assertEqual(port_profile.check_decoded('registers', good, 'x\n', ''), [])
        bad = [dict(good[0], selected=0x6c14)]
        self.assertTrue(port_profile.check_decoded('registers', bad, 'x\n', ''))
        self.assertTrue(port_profile.check_decoded('schedule', [], '', ''))
        pool = [{'sequence': 1, 'kind': 'flush', 'offset': 8},
                {'sequence': 2, 'kind': 'constant', 'offset': 8, 'value': 0x3f000000, 'expression': 0, 'width': 4}]
        self.assertEqual(port_profile.check_decoded('pools', pool, '', ".DATA.L H'3F000000"), [])
        self.assertTrue(port_profile.check_decoded('pools', pool, '', ".DATA.L H'00000000"))

    def test_same_state_tolerates_pointers_only(self):
        self.assertTrue(port_profile.same_state('30171100' '02000000', 'c0171100' '02000000'))
        self.assertFalse(port_profile.same_state('30171100' '02000000', '30171100' '03000000'))


def installed_releases():
    found = []
    for p in sorted(profiles.load_all(), key=lambda p: profiles.release_key(p['release'])):
        sdk = SDK_ROOT / f"shc-v{p['release']}-dl"
        if sdk.is_dir():
            found.append((p, sdk))
    return found


@unittest.skipUnless(WIBO.is_file(), 'wibo-dbg not built (set SHCDBG_ROOT or run build_wibo.sh)')
class LiveReleaseTests(unittest.TestCase):
    """Every recipe of every profile, live on examples/demo.c + examples/coverage.c."""

    def test_every_installed_release(self):
        releases = installed_releases()
        if not releases:
            self.skipTest(f'no shc-v*-dl releases under {SDK_ROOT} (set SHC_SDK_ROOT)')
        for p, sdk in releases:
            with self.subTest(release=p['release']):
                for phase, info in p['phases'].items():
                    exe = profiles.find_phase_exe(sdk, phase)
                    self.assertIsNotNone(exe, f'{phase} missing in {sdk}')
                    self.assertEqual(profiles.sha256(exe), info['sha256'], f'{exe} is not SHC {p["release"]}')
                with tempfile.TemporaryDirectory(prefix='shcdbg-live-') as work:
                    evidence, report = port_profile.verify(Path(p['_path']), sdk.resolve(), WIBO, None,
                                                           Path(work))
                failed = {r: e['problems'] for r, e in evidence.items() if not e['passed']}
                self.assertEqual(failed, {}, '\n'.join(report))
                verified = {n for n, r in p['recipes'].items() if r['verified']}
                self.assertEqual(set(evidence), set(p['recipes']))
                self.assertLessEqual(verified, {r for r, e in evidence.items() if e['passed']})


if __name__ == '__main__':
    unittest.main()
