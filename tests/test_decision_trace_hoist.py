"""next3_parked1 (2026-11-16): decision_trace.py hoist, SHCMDL's own tree dumps.

The dump parser is pinned on a synthetic dump in SHCMDL's print format; a compiler test runs
the real tool on two small controls when the SDK is present: a switch whose three arms index a
table with the same local (glbx_cnt hoists `level*4` and the table base into temporaries) and the
same selection written as a nested ?: (operands after the first are never registered, so nothing
is hoisted), plus a register-argument and a pushed-argument call that SHCMDL both marks tail.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT/'tools'))
import decision_trace as dt  # noqa: E402

DUMP = '''
----------------------TREE DUMP----------------------
           < after merge tree >
+func symx:54("f") nfiln=1 nline=7
   +block symx:55("") nfiln=1 nline=8
      +call tail : nfiln=1 nline=9 flag:0x0800
      |  +id type[func] symx:50("g") ms_leaf:2 nleaf:2 nfiln=1 nline=9

----------------------TREE DUMP----------------------
           < after glbx_cnt tree >
+func symx:54("f") nfiln=1 nline=7
   +block symx:55("") nfiln=1 nline=8
      +switch symx:1 nfiln=1 nline=11
      |  +comma type[int] flag:0x0020 flag2:0x0010
      |  |  +assign type[unsigned long]
      |  |  |  +id type[unsigned long] symx:-1("") nleaf:7 flag:0x0020 flag2:0x0020
      |  |  |  +mul type[unsigned long] nfiln=1 nline=12 pp=7 refcnt:3 flag:0x0020
      |  |  |     +cast type[unsigned long] nfiln=1 nline=12 pp=5 refcnt:3 flag:0x0020
      |  |  |     |  +id type[int] symx:57("level") ms_leaf:1 nleaf:1 nfiln=1 nline=12
      |  |  |     +const type[unsigned long] val[4] pp=6 refcnt:3
      |  |  +cast type[int] nfiln=1 nline=11
      |  +block symx:58("") nfiln=1 nline=11
      |     +clabel symx:1 nfiln=1 nline=12
      |     |  +id type[unsigned long] symx:-1("") nleaf:7 flag:0x0020 flag2:0x0020
      |     +clabel symx:2 nfiln=1 nline=13
      |     |  +id type[unsigned long] symx:-1("") nleaf:7 flag:0x0020 flag2:0x0020
'''

SWITCH = b'''typedef struct Level { short gap, threshold; } Level;
extern Level data_0c285748[3][4];
extern signed char mode;
extern int lvl;
extern short out;
void f(void)
{
    Level *t;
    int level = lvl;
    switch (mode) {
    case 1: t = &data_0c285748[1][level]; break;
    case 2: t = &data_0c285748[2][level]; break;
    default: t = &data_0c285748[0][level]; break;
    }
    out = t->gap;
}
'''
TERNARY = SWITCH.replace(
    b'''    switch (mode) {
    case 1: t = &data_0c285748[1][level]; break;
    case 2: t = &data_0c285748[2][level]; break;
    default: t = &data_0c285748[0][level]; break;
    }
''', b'    t = (mode == 1) ? &data_0c285748[1][level] : (mode == 2) ? &data_0c285748[2][level] : &data_0c285748[0][level];\n')
CALLS = (b'extern void k(unsigned long);\nextern void kv(unsigned long, ...);\n'
         b'void a(unsigned long d) { k(d); }\nvoid b(unsigned long d) { kv(d); }\n')


class DumpParser(unittest.TestCase):
    def test_temporaries_and_tail_calls(self):
        dumps = dt.split_dumps(DUMP)
        self.assertEqual([(f, s) for f, s, _ in dumps], [('f', 'after merge tree'), ('f', 'after glbx_cnt tree')])
        rows, tails = dt.hoist_summary(dumps)
        self.assertEqual(rows, [('f', 'tmp-1', 'mul(cast(level), 4)', '12', 2)])
        self.assertEqual(tails, [('f', '9')])


@unittest.skipUnless((dt.shcdbg.DEFAULT_ROOT/'bin/wibo-dbg').exists() and dt.SHCGEN_PE.exists(), 'compiler not installed')
class RealCompiler(unittest.TestCase):
    def hoist(self, src):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/'c.c'
            p.write_bytes(src)
            cmd = 'python3 %s hoist %s' % (ROOT/'decision_trace.py', p)
            return subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=300).stdout

    def test_switch_arms_hoist_scaled_index(self):
        out = self.hoist(SWITCH)
        self.assertIn('mul(cast(level), 4)', out)
        self.assertIn('data_0c285748', out)

    def test_conditional_operands_are_not_hoisted(self):
        out = self.hoist(TERNARY)
        self.assertNotIn('mul(cast(level), 4)', out)

    def test_pushed_argument_call_is_still_marked_tail(self):
        out = self.hoist(CALLS)
        self.assertIn('a:3', out)
        self.assertIn('b:4', out)


class OrderDecoder(unittest.TestCase):
    def test_hint_mask_and_line(self):
        import struct
        info = bytearray(48); info[1] = 2; struct.pack_into('<H', info, 0x12, 0x0010)
        e = dict(event='break', va=0x403c50, registers={}, dumps=[dict(address=0, requested=8, hex=bytes([ord('@'), 0, 0, 0, 0, 0x1c, 0, 0]).hex()),
                 dict(address=0, requested=48, hex=bytes(info).hex()), dict(address=0, requested=2, hex=struct.pack('<h', 70).hex())])
        rows = dt.decode_order([e])
        self.assertEqual((rows[0]['line'], rows[0]['op'], rows[0]['state'], dt.mask_regs(rows[0]['hint'])), (70, '@', 2, 'R4'))


@unittest.skipUnless((dt.shcdbg.DEFAULT_ROOT/'bin/wibo-dbg').exists() and dt.SHCGEN_PE.exists(), 'compiler not installed')
class RealOrder(unittest.TestCase):
    def test_both_operand_chains_get_the_assignment_hint(self):
        src = b'extern int a, b, c;\nint *p;\nvoid f(void)\n{\n    p = (int *)((a + b) * 4 + c);\n}\n'
        with tempfile.TemporaryDirectory() as t:
            q = Path(t)/'c.c'
            q.write_bytes(src)
            cmd = 'python3 %s order %s --line 5' % (ROOT/'decision_trace.py', q)
            out = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=300).stdout
        self.assertTrue(any(l.startswith('L5') for l in out.splitlines()), out[-400:])


if __name__ == '__main__':
    unittest.main()
