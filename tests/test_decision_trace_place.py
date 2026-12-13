"""next3_parked1b (2026-11-16): decision_trace.py place, where SHCMDL inserts coloured-node initial loads.

The parser is pinned on a synthetic register-allocation dump in SHCMDL's print format (debug word 0x2000000). A
compiler test runs the real tool on two controls when the SDK is present (the pair from match_0c0cf944's trace): two
`if` arms ending in the same call are cross-jumped by the merge pass, so the callee address node, which is live across
the merge label, is initialised at the function top; with different arguments nothing is merged and the init goes
into the comma of the `if` that starts its live range.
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

DUMP = '''===== TARGET FUNCTION NAME <t> =====

----------------------TREE DUMP----------------------
           < register allocation before tree >
+func symx:9("t") nfiln=1 nline=6
   +block symx:10("") nfiln=1 nline=7
      +if nfiln=1 nline=10
      |  +block blkflg=ON
      |  |  +goto symx:61("")
      |  |  +const type[int] val[0] nfiln=1 nline=10 pp=2 flag2:0x0001

----------------------TREE DUMP----------------------
           < register allocation after tree >
+func symx:9("t") nfiln=1 nline=6 flag:0x0400
   +block symx:10("") nfiln=1 nline=7
      +assign type[long] flag:0x0002
      |  +id type[int] symx:-2("") lreg:4 nleaf:7
      |  +id type[func] symx:3("g") ms_leaf:2 nleaf:2
      +if nfiln=1 nline=12
      |  +comma type[int] nfiln=1 nline=12 pp=40 flag:0x0222
      |  |  +assign type[int] flag:0x0002
      |  |  |  +id type[int] symx:-3("") lreg:5 nleaf:8
      |  |  |  +const type[int] val[14648]
      |  |  +eq type[int] nfiln=1 nline=12 pp=39
'''

MERGED = b'''extern signed char xa, xb;
extern void f(void);
extern int g(int);
extern int v[8];
void t(int k)
{
    int i;
    f();
    if (xa == 2) {
        g(k);
    } else if (xb != 0) {
        g(k);
    }
    f();
    for (i = 0; i < 4; i++) g(v[i] * 0x3938);
    for (i = 0; i < 4; i++) g(v[i] * 0x3938);
}
'''
UNMERGED = MERGED.replace(b'    } else if (xb != 0) {\n        g(k);\n', b'    } else if (xb != 0) {\n        g(k + 1);\n')


class Parser(unittest.TestCase):
    def test_inits_and_merges(self):
        inits, merges = dt.placement_summary(DUMP)
        self.assertEqual([(f, r, v, w) for f, r, v, w, _ in inits], [('t', 4, 'g', 'function top'), ('t', 5, '14648', 'if:12')])
        self.assertEqual(merges, [('t', '61', None)])


@unittest.skipUnless((dt.shcdbg.DEFAULT_ROOT/'bin/wibo-dbg').exists() and dt.SHCGEN_PE.exists(), 'compiler not installed')
class RealCompiler(unittest.TestCase):
    def place(self, src):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/'c.c'
            p.write_bytes(src)
            cmd = 'python3 %s place %s' % (ROOT/'decision_trace.py', p)
            return subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=300).stdout

    def test_cross_jump_moves_the_callee_init_to_the_top(self):
        out = self.place(MERGED)
        self.assertRegex(out, r'\n  t +lreg +\d+ +g +function top')
        self.assertRegex(out, r'\n  t +L\d+')

    def test_without_merge_the_init_starts_at_the_if(self):
        out = self.place(UNMERGED)
        self.assertRegex(out, r'\n  t +lreg +\d+ +g +if:9')
        self.assertIn('cross-jump gotos from the merge pass (function, label): none', out)


if __name__ == '__main__':
    unittest.main()
