import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import shcdbg
from decode import allocator_calls, read_dump, schedule_issues, delay_acceptances


class WrapperTests(unittest.TestCase):
    def test_layout_annotations_do_not_reach_compiler(self):
        h = '/* @unit 0c00-0c10 @data 0d00-0d10 @fill ee:00 @poolalign 4 -align16 -extra=a=400 */'
        self.assertEqual(shcdbg.unit_flags(h), ['-align16', '-extra=a=400'])

    def test_output_override_rejected(self):
        for opt in ['-object=/sdk/bad', '-CODE=machine', '-subcommand=bad']:
            with self.subTest(opt=opt), self.assertRaises(ValueError):
                shcdbg.unit_flags(opt)

    def test_invalid_header_rejected(self):
        for h in ['@unit', '-size garbage', '@unknown x']:
            with self.subTest(h=h), self.assertRaises(ValueError):
                shcdbg.unit_flags(h)

    def test_flags_replace_baseline(self):
        flags = shcdbg.effective_flags(['-optimize=0', '-extra=a=400'])
        self.assertIn('-optimize=0', flags)
        self.assertNotIn('-optimize=1', flags)
        self.assertEqual(len([f for f in flags if f.startswith('-optimize')]), 1)

    def test_z_path_roundtrip(self):
        p = Path('/tmp/some path/tmp')
        self.assertEqual(shcdbg.host(shcdbg.win(p)), p)
        with self.assertRaises(ValueError):
            shcdbg.host('C:\\SDK')

    def test_environment_does_not_inherit_parent_breakpoints(self):
        with patch.dict(shcdbg.os.environ, {'WIBODBG_BREAK': '0x123', 'WIBODBG_CAPTURE': '/bad'}):
            self.assertFalse(set(shcdbg.DEBUG_KEYS) & set(shcdbg.debug_env()))

    def test_changed_saved_input_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'tmp').mkdir()
            f = root/'tmp/input'
            f.write_bytes(b'original')
            m = {'compiler_sha256': {}, 'snapshots': {str(root): shcdbg.snapshot_hashes(root)}}
            shcdbg.check_inputs(m)
            f.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'Saved phase input changed'):
                shcdbg.check_inputs(m)

    def test_restore_removes_stale_outputs_and_keeps_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            work = out/'work'
            work.mkdir()
            (work/'stale').write_bytes(b'stale')
            snapshot = out/'capture/SHCGEN_1'
            for label in ['cwd', 'tmp']:
                (snapshot/label).mkdir(parents=True)
            (snapshot/'cwd/a.c').write_bytes(b'c')
            (snapshot/'tmp/a.cmn').write_bytes(b'cmn')
            tmp = work/'tmp/SHC123'
            p = {'cwd': str(work), 'snapshot': str(snapshot), 'environment': {'SHC_TMP': shcdbg.win(tmp)}}
            shcdbg.restore(out, p)
            self.assertFalse((work/'stale').exists())
            self.assertEqual((tmp/'a.cmn').read_bytes(), b'cmn')
            self.assertEqual((snapshot/'tmp/a.cmn').read_bytes(), b'cmn')

    def test_restore_rejects_external_temp_before_deletion(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out/'work').mkdir()
            p = {'cwd': str(out/'work'), 'environment': {'SHC_TMP': 'Z:\\sdk'}}
            with self.assertRaisesRegex(ValueError, 'outside this run'):
                shcdbg.restore(out, p)
            self.assertTrue((out/'work').exists())

    def test_phase_selection_is_unambiguous(self):
        m = {'phases': [{'module': 'SHCGEN.EXE'}]}
        self.assertEqual(shcdbg.select_phase(m, 'shcgen')[0], 0)
        m['phases'] *= 2
        with self.assertRaises(ValueError):
            shcdbg.select_phase(m, 'SHCGEN')

    def test_decoder_distinguishes_guest_register_from_assigned_register(self):
        entry = {'event': 'break', 'va': 0x413f60, 'sequence': 1, 'registers': {},
                 'stack': {'hex': struct.pack('<4I', 0x40fac1, 0x70, 0, 0).hex()},
                 'dumps': [{'address': 0x468178, 'hex': '03'}]}
        score = {'event': 'break', 'va': 0x414061, 'sequence': 2,
                 'registers': {'esi': 2, 'eax': 2}}
        select = {'event': 'break', 'va': 0x41412a, 'sequence': 3,
                  'registers': {'ebx': 2}}
        node = bytearray(48)
        node[0] = 0x20
        struct.pack_into('<H', node, 10, 29)
        write = {'event': 'break', 'va': 0x40fad5, 'sequence': 4,
                 'registers': {'ebx': 2, 'eax': 0, 'ecx': 0x110000},
                 'dumps': [{}, {}, {'address': 0x113880, 'hex': node.hex()}]}
        c, = allocator_calls([entry, score, select, write])
        self.assertEqual(c['previous_register'], 3)
        self.assertEqual(c['selected'], 2)
        self.assertEqual(c['written_register'], 2)
        self.assertEqual(c['source_line'], 29)
        self.assertEqual(c['template_slot'], 0x110000)

    def test_dump_slices_can_span_adjacent_captures(self):
        e = {'dumps': [{'address': 0x1000, 'hex': '01020304'},
                       {'address': 0x1004, 'hex': '05060708'}]}
        self.assertEqual(read_dump(e, 0x1002, 4), bytes([3, 4, 5, 6]))
        self.assertIsNone(read_dump(e, 0x1006, 4))

    def test_scheduler_decodes_second_slot_index_from_guest_stack(self):
        stack = bytearray(128)
        struct.pack_into('<I', stack, 0x14, 7)
        stack[0x1c] = 3
        record = bytearray(0xe8)
        record[0x54] = 2
        record[0x55] = 1
        struct.pack_into('<I', record, 0x5c, 9)
        e = {'event': 'break', 'va': 0x41de0d, 'sequence': 5,
             'registers': {}, 'stack': {'hex': stack.hex()},
             'dumps': [{'address': 0x445d80+3*0xe8, 'hex': record.hex()}]}
        row, = schedule_issues([e])
        self.assertEqual((row['issue'], row['index'], row['cycle']), (2, 3, 7))
        self.assertEqual((row['latency'], row['priority']), (2, 9))

    def test_delay_acceptance_preserves_observed_flags(self):
        e = {'event': 'break', 'va': 0x4104c0, 'sequence': 6,
             'registers': {'esi': 0x1000, 'eax': 0x42},
             'dumps': [{'address': 0x1000, 'hex': '2a02'}]}
        row, = delay_acceptances([e])
        self.assertEqual((row['flags_before'], row['flags_after']), (2, 0x42))

    def test_failed_compiler_status_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            with self.assertRaisesRegex(RuntimeError, 'exited 3'):
                shcdbg.call(['/bin/sh', '-c', 'exit 3'], p, {}, p/'log', expected=1)

    def test_phase_success_one_accepted_only_when_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.assertEqual(shcdbg.call(['/bin/sh', '-c', 'exit 1'], p, {}, p/'log', expected=1), 1)


if __name__ == '__main__':
    unittest.main()
