/*
 * Case 04 - Uninitialized variable used on a failure path
 * -------------------------------------------------------
 * Reference : CWE-457; CVE-2014-0977 class (uninitialized auth/result state).
 * Pattern   : a result variable is left uninitialized on one path and then
 *             returned/branched on.
 *
 * At -O0 the variable reads whatever happens to be on the stack (often, but
 * not always, zero). At -O2 the value becomes `undef`/`poison`, which the
 * optimizer may propagate through comparisons to fold branches, producing
 * deterministic-but-wrong behavior.
 */
#include <stdio.h>

/* Returns 1 when the user is authorized. `granted` is only assigned when a
 * matching rule is found; on the no-match path it is used uninitialized. */
int is_authorized(int user_role, int required_role)
{
    int granted;                       /* declared, not initialized */

    if (user_role >= required_role)
        granted = 1;

    return granted;                    /* uninitialized use on the else path */
}

int main(void)
{
    printf("authorized = %d\n", is_authorized(1, 5));
    return 0;
}
