/* Synthetic example demonstrating SHC 5.1r08 register allocation,
 * FP register colouring, scheduling, delay-slot acceptance, and literal pools.
 */
typedef struct {
    float x;
    float y;
    float z;
    float scale;
    int flags;
    int state;
} Body;

float integrate_body(Body *b, float dt, float drag)
{
    float vx, vy, vz, mag;

    if (b->flags & 1) {
        vx = b->x * b->scale + dt * 0.5f;
        vy = b->y * b->scale - dt * 9.81f;
        vz = b->z * b->scale + drag;
        b->x = vx * drag;
        b->y = vy * drag;
        b->z = vz * drag;
        b->state += 1;
        mag = vx * vx + vy * vy + vz * vz;
        return mag;
    }

    if (b->state > 12) {
        b->state = 0;
        b->flags |= 2;
        return 1.0f;
    }

    b->scale *= 0.95f;
    return b->scale + dt;
}
