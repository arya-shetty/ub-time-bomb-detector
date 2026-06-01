/*
 * Case 01 - Signed integer overflow "time bomb"
 * ------------------------------------------------
 * Reference : CWE-190; classic GCC/Clang optimizer behavior (GCC PR30475).
 * Pattern   : an overflow guard written as `x + 1 > x`.
 *
 * At -O0 the addition wraps in two's complement, so when x == INT_MAX the
 * comparison is false and the guard "works". At -O2/-O3 the optimizer assumes
 * signed overflow is impossible and folds `x + 1 > x` to the constant `true`,
 * deleting the guard entirely.
 */
#include <stdio.h>
#include <limits.h>

/* Returns 1 if incrementing x stays larger than x. The optimizer folds the
 * whole comparison to a constant `true` at -O2. */
int can_increment(int x)
{
    return x + 1 > x;          /* UB time bomb: always-true after optimization */
}

int main(void)
{
    int v = INT_MAX;
    if (can_increment(v))
        printf("safe to increment %d\n", v);   /* wrongly taken at -O2 */
    else
        printf("overflow guard tripped\n");     /* only reached at -O0 */
    return 0;
}
