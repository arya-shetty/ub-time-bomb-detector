export interface Sample { name: string; language: string; code: string; }

export const SAMPLES: Sample[] = [
  {
    name: "Worked example (x+1 > x)",
    language: "c",
    code: `int f(int x) {
    return x + 1 > x;   // always-true at -O2: signed overflow assumed impossible
}
`,
  },
  {
    name: "Signed overflow guard",
    language: "c",
    code: `#include <limits.h>

int can_increment(int x) {
    return x + 1 > x;   // overflow guard the optimizer folds to true
}

int main(void) {
    int v = INT_MAX;
    return can_increment(v) ? 0 : 1;
}
`,
  },
  {
    name: "Null check after dereference",
    language: "c",
    code: `struct config { int timeout; int retries; };

int read_timeout(struct config *cfg) {
    int t = cfg->timeout;     // dereference first
    if (cfg == 0) return -1;  // null check deleted at -O2
    return t + cfg->retries;
}
`,
  },
  {
    name: "Uninitialized auth result",
    language: "c",
    code: `int is_authorized(int user_role, int required_role) {
    int granted;                    // not initialized
    if (user_role >= required_role)
        granted = 1;                // only set on one path
    return granted;                 // uninitialized on the else path
}
`,
  },
];
