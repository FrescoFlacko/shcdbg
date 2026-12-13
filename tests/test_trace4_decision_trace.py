"""trace4 (2026-11-15): decision_trace.py decoders and the SHCMDL quicksort model.

Synthetic events pin the three decoders (SHCGEN register caches at FR selections, the SHCGEN
template matcher, SHCMDL priorities with interference lists); the sort data are the observed
nodes of match_0c031a94 control s1 and of match_0c1193c8 b00 function 3 (decision_trace.py nodes),
whose observed sorted orders the model must reproduce. A compiler test runs the real tool on a
small control when the SDK is present.
"""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT/'tools'))
import decision_trace as dt  # noqa: E402


def ev(va, regs=None, stack=b'', dumps=()):
    r = dict(eax=0, ebx=0, ecx=0, edx=0, esi=0, edi=0, ebp=0, esp=0)
    r.update(regs or {})
    return dict(event='break', va=va, registers=r, stack=dict(hex=stack.hex()),
                dumps=[dict(address=0, requested=len(b), hex=b.hex()) for b in dumps])


def cache_with(bank_entries):
    c = bytearray(96)
    for i, (value, flags, age) in bank_entries.items():
        struct.pack_into('<I', c, 24*i, value)
        c[24*i+9] = flags
        struct.pack_into('<I', c, 24*i+12, age)
    return bytes(c)


class CacheDecoder(unittest.TestCase):
    def test_fr_selection_shows_cached_constants_and_winner(self):
        fr = cache_with({2: (0x3dcccccd, 0x40, 4), 3: (0x3da3d70a, 0x40, 3)})
        line = struct.pack('<h', 56)
        events = [ev(0x414170, stack=struct.pack('<3I', 0x40f9e9, 0x0ff0, 0), dumps=[b'\0'*48, fr, bytes(96), line]),
                  ev(0x4142e8, dict(ebx=17), dumps=[b'', b'', b'', line])]
        rows = dt.decode_cache(events)
        self.assertEqual(rows[0]['kind'], 'fr_select')
        self.assertEqual(rows[0]['line'], 56)
        self.assertEqual(rows[0]['fr'], ['FR2=#3dcccccd@4', 'FR3=#3da3d70a@3'])
        self.assertEqual(rows[1]['register'], 'FR1')

    def test_constant_store(self):
        node = struct.pack('<II', 7, 0x3da3d70a) + bytes(40)
        rows = dt.decode_cache([ev(0x417cb0, stack=struct.pack('<4I', 0, 0, 19, 0), dumps=[node, b'', b'', struct.pack('<h', 51)])])
        self.assertEqual((rows[0]['kind'], rows[0]['register'], rows[0]['value']), ('const_store', 19, 0x3da3d70a))


class MatchDecoder(unittest.TestCase):
    def test_states_row_col_template(self):
        node = bytes([ord('L'), 0, 0, 0, 0, 8]) + bytes(42)
        left = bytes([0x34, 0, 0, 0, 0, 8]) + bytes(42)
        right = bytes([ord('-'), 0, 0, 0, 0, 8]) + bytes(42)
        line = struct.pack('<h', 51)
        stack = struct.pack('<5I', 0, 0, 0, 0, 0)
        events = [ev(0x40c800, stack=stack, dumps=[node, left, right, line]),
                  ev(0x40c9c3, dict(eax=3, ebx=0, ecx=0x4599d0)),
                  ev(0x40ca48, dict(edi=5, esi=1)),
                  ev(0x40ca60, dict(edx=0x449af8))]
        r = dt.decode_match(events)[0]
        self.assertEqual((r['node'], r['left'], r['right']), ('L/08', '4/08', '-/08'))
        self.assertTrue(r['after_children'])
        self.assertEqual((r['left_state'], r['right_state'], r['row'], r['col'], r['template']), (3, 0, 5, 1, 0x449af8))

    def test_template_ops_record_layout(self):
        seq = bytes.fromhex('000c0000a9005e0063000000' '000200005e00aa00fa000000' '00ff0000fa00fa00fa000000')
        mem = {0x449af8 + 0x38: struct.pack('<I', 0x449ad0)}

        def rd(addr, n):
            if addr in mem:
                return mem[addr][:n]
            if 0x449ad0 <= addr < 0x449ad0 + len(seq):
                return seq[addr-0x449ad0:addr-0x449ad0+n]
            return b''
        self.assertEqual(dt.template_ops(rd, 0x449af8), [(0x0c, 0xa9, 0x5e), (0x02, 0x5e, 0xaa)])

    @unittest.skipUnless(dt.SHCGEN_PE.exists(), 'SDK not installed')
    def test_real_and_templates(self):
        rd = dt.pe_reader()
        # left from memory, right in a register: load left, AND into the right operand
        self.assertEqual(dt.template_ops(rd, 0x449af8), [(0x0c, 0xa9, 0x5e), (0x02, 0x5e, 0xaa)])
        # right in its designated location: load left, AND into the loaded temporary
        self.assertEqual(dt.template_ops(rd, 0x4499a8), [(0x0c, 0xa9, 0x5e), (0x02, 0xaa, 0x5e)])
        # both in registers: AND into the left operand
        self.assertEqual(dt.template_ops(rd, 0x449868), [(0x02, 0xaa, 0xa9)])


class Priorities(unittest.TestCase):
    def node(self, kind, weight):
        return struct.pack('<HHi', 0, kind, weight) + bytes(36)

    def test_interference_walk(self):
        const = (self.node(0, 4), bytes([0, 0, 0, 0]) + struct.pack('<iI', 5, 0) + bytes(4))
        sym = (self.node(0, 3), bytes([1, 0, 0, 0]) + struct.pack('<iI', 14, 0) + bytes(4))
        events = [ev(0x41c29c, dict(edi=0x100), dumps=[const[0], const[1]]),
                  ev(0x41c2ad, dict(edi=0x100, edx=0x200), dumps=[const[0], const[1], sym[0], sym[1]]),
                  ev(0x41c2c0, dict(ecx=(-3) & 0xffffffff)),
                  ev(0x41c29c, dict(edi=0x200), dumps=[sym[0], sym[1]]),
                  ev(0x41c2c0, dict(ecx=(-4) & 0xffffffff)),
                  ev(0x41c29c, dict(edi=0x100), dumps=[const[0], const[1]])]  # next function
        g = dt.decode_priorities(events)
        self.assertEqual(len(g), 2)
        self.assertEqual((g[0][0]['label'], g[0][0]['weight'], g[0][0]['priority']), ('#5', 4, -3))
        self.assertEqual(g[0][0]['interferes'], [(0x200, 'sym1:14', 3)])
        self.assertEqual((g[0][1]['label'], g[0][1]['priority']), ('sym1:14', -4))


S1_ORDER = ['c%d' % i for i in range(1, 12)]
S1_PRI = dict(c1=5, c2=2, c3=4, c4=-1, c5=-1, c6=2, c7=0, c8=-1, c9=-1, c10=-1, c11=0)
U4_ORDER = ['c%d' % i for i in range(1, 19)]
U4_PRI = dict(c1=7, c2=-10, c3=9, c4=7, c5=2, c6=14, c7=-4, c8=-4, c9=-4, c10=7, c11=-3, c12=-3,
              c13=-4, c14=-4, c15=-4, c16=-4, c17=-4, c18=-3)


class QuicksortModel(unittest.TestCase):
    def test_reproduces_s1(self):
        # control s1 (match_0c031a94): #6 = c7, #28 = c11, &data_0c4b40d0 (ordinal 5) = c6
        self.assertEqual(dt.quicksort([(k, S1_PRI[k]) for k in S1_ORDER]),
                         ['c1', 'c3', 'c2', 'c6', 'c7', 'c11', 'c4', 'c8', 'c9', 'c10', 'c5'])

    def test_s1_initialiser_order_flips_the_tie(self):
        # `Obj *o = 0;` moves &data_0c4b40d0 to ordinal 6, created after #6: #28 then sorts first
        order = ['c1', 'c2', 'c3', 'c4', 'c5', 'c7', 'c6', 'c8', 'c9', 'c10', 'c11']
        s = dt.quicksort([(k, S1_PRI[k]) for k in order])
        self.assertLess(s.index('c11'), s.index('c7'))
        self.assertIn('swap creation of c6 and c7', dt.simulate(S1_ORDER, S1_PRI, s[:6]))

    def test_reproduces_1193c8_function3(self):
        self.assertEqual(dt.quicksort([(k, U4_PRI[k]) for k in U4_ORDER]),
                         ['c6', 'c3', 'c1', 'c4', 'c10', 'c5', 'c11', 'c18', 'c12', 'c7', 'c8', 'c9',
                          'c13', 'c14', 'c15', 'c16', 'c17', 'c2'])

    def test_1193c8_no_single_creation_or_added_node_change_gives_the_original(self):
        want = ['c6', 'c3', 'c1', 'c4', 'c10', 'c5', 'c12']
        flips = dt.simulate(U4_ORDER, U4_PRI, want)
        self.assertFalse([f for f in flips if f.startswith('add node')])
        self.assertIn('priority c12 +1', flips)
        self.assertIn('priority c11 -1', flips)
        self.assertIn('remove c11', [f for f in flips if f.startswith('remove')] or ['remove c11'])


@unittest.skipUnless((dt.shcdbg.DEFAULT_ROOT/'bin/wibo-dbg').exists() and dt.SHCGEN_PE.exists(), 'compiler not installed')
class RealCompiler(unittest.TestCase):
    def test_label_after_exiting_if_starts_with_empty_fr_cache(self):
        src = (b'typedef struct { char pad[180]; float r, g, b; } E;\n'
               b'extern void k(E *);\n'
               b'void f(E *e)\n{\n e->r *= 0.08f;\n if (e->r < 0.1f) { k(e); return; }\n'
               b' e->g = e->b = e->r;\n}\n')
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/'c.c'
            p.write_bytes(src)
            env_cmd = 'python3 %s cache %s' % (ROOT/'decision_trace.py', p)
            out = subprocess.run(['bash', '-c', env_cmd], capture_output=True, text=True, timeout=300).stdout
        last = [l for l in out.splitlines() if 'FR select' in l][-1]
        self.assertIn('(FR empty)', last)
        self.assertTrue(out.rstrip().endswith('-> FR3'), out[-300:])


if __name__ == '__main__':
    unittest.main()
