/*
 * Case 02 - Null check eliminated after dereference
 * --------------------------------------------------
 * Reference : CWE-476; Linux kernel CVE-2009-1897 / CVE-2011-1078 class,
 *             CERT C EXP34-C ("Do not dereference null pointers").
 * Pattern   : a pointer is dereferenced, THEN checked against NULL.
 *
 * At -O0 the null check still executes and can return early. At -O2 the
 * optimizer reasons "the earlier dereference would be UB if p were null, so p
 * must be non-null" and deletes the null check (and its guarded block) as dead
 * code (GVN + SimplifyCFG).
 */
#include <stdio.h>
#include <stdlib.h>

struct config {
    int timeout;
    int retries;
};

int read_timeout(struct config *cfg)
{
    int t = cfg->timeout;          /* dereference happens first */

    if (cfg == NULL)               /* null check the optimizer deletes at -O2 */
        return -1;

    return t + cfg->retries;
}

int main(void)
{
    struct config *cfg = NULL;
    printf("timeout = %d\n", read_timeout(cfg));   /* crashes at -O2, "returns -1" hope at -O0 */
    return 0;
}
