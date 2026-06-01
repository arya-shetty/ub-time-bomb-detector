/*
 * Case 05 - Shift amount overflow in a parser
 * -------------------------------------------
 * Reference : CWE-190 (shift); FFmpeg CVE-2016-10190 class of "shift by a
 *             header-controlled amount" bugs.
 * Pattern   : `value << shift` where `shift` can reach or exceed the bit width
 *             of the type.
 *
 * Shifting a 32-bit int by >= 32 (or a negative amount) is undefined. At -O0
 * the x86 hardware masks the shift amount and it "appears" to work; at -O2 the
 * result is `poison` and any guard that depends on it can be removed.
 *
 * Note: this category is detected from the SOURCE pattern, not from an IR diff
 * (a constant shift folds away and a variable shift emits a plain `shl`), and
 * the tool reports it as such.
 */
#include <stdio.h>
#include <stdint.h>

uint32_t decode_field(const uint8_t *header)
{
    uint32_t value = header[0];
    uint32_t shift = header[1];        /* attacker-controlled, can be >= 32 */

    return value << shift;             /* UB when shift >= 32 */
}

int main(void)
{
    uint8_t hdr[2] = { 0x01, 40 };     /* shift of 40 on a 32-bit value */
    printf("decoded = %u\n", decode_field(hdr));
    return 0;
}
