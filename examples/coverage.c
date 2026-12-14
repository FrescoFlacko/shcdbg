/* Synthetic companion to demo.c: exercises the recipe breakpoints that demo.c
 * does not reach, so every profile address can be proven live.
 *   count_loop  integer global colouring commit (hoisted constants in a loop)
 *   pressure    FP register pressure: the second temporary_fpr_select attempt
 *   join_*      forward (join-successor) delay-slot filling
 */
extern int g(int);
int table[16];
int gv, hv;

int count_loop(int *p, int n, int k)
{
    int i, s = 0;
    for (i = 0; i < n; i++) {
        s += p[i] * 543 + 4;
        if (p[i] == 5)
            s ^= k;
        table[i & 15] += 543;
    }
    return s;
}

typedef struct { float m[16]; } Mat;

float pressure(Mat *a, Mat *b, float s)
{
    float r0 = a->m[0] * b->m[0], r1 = a->m[1] * b->m[1];
    float r2 = a->m[2] * b->m[2], r3 = a->m[3] * b->m[3];
    float r4 = a->m[4] * b->m[4], r5 = a->m[5] * b->m[5];
    float r6 = a->m[6] * b->m[6], r7 = a->m[7] * b->m[7];
    float r8 = a->m[8] * b->m[8], r9 = a->m[9] * b->m[9];
    float ra = a->m[10] * b->m[10], rb = a->m[11] * b->m[11];
    float rc = a->m[12] * s, rd = a->m[13] * s, re = a->m[14] * s, rf = a->m[15] * s;
    return (r0 + r1) * (r2 + r3) * (r4 + r5) * (r6 + r7) * (r8 + r9) * (ra + rb) * (rc + rd) * (re + rf)
         + (r0 - rf) * (r1 - re) * (r2 - rd) * (r3 - rc) * (r4 - rb) * (r5 - ra) * (r6 - r9) * (r7 - r8);
}

int join_index(int *p, int i, int a)
{
    int k = i;
    if (a > 3)
        a = 0;
    return p[k] + a;
}

void join_store(int *p, int a, int b)
{
    if (a > 2)
        p[0] = 1;
    p[1] = b;
}

void join_global(int a, int b, int c)
{
    if (a == 5)
        gv = c;
    hv = b;
}
