/*
 * Case 03 - Strict aliasing violation (type punning)
 * --------------------------------------------------
 * Reference : CWE-843; the famous Quake III "fast inverse square root", and a
 *             recurring class of bugs in glibc/OpenSSL when built at -O2.
 * Pattern   : reading a float's storage through a `long`/`int` pointer.
 *
 * At -O0 the bytes are reinterpreted as written. At -O2 Type-Based Alias
 * Analysis (TBAA) assumes a `float*` and a `long*` can never alias, so the
 * compiler may reorder or cache the loads/stores and read a stale value.
 */
#include <stdio.h>
#include <stdint.h>

float fast_rsqrt(float number)
{
    float x2 = number * 0.5f;
    float y = number;

    long i = *(long *)&y;                 /* strict-aliasing violation */
    i = 0x5f3759df - (i >> 1);
    y = *(float *)&i;                     /* and again on the way back */

    y = y * (1.5f - (x2 * y * y));        /* one Newton iteration */
    return y;
}

int main(void)
{
    printf("rsqrt(0.25) ~= %f\n", fast_rsqrt(0.25f));
    return 0;
}
