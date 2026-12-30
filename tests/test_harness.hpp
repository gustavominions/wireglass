#pragma once

#include <cstdio>
#include <cstdlib>
#include <string>

namespace wireglass::test {

inline int g_failures = 0;

inline void expect(bool cond, const char* expr, const char* file, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
        ++g_failures;
    }
}

inline int finish() {
    if (g_failures > 0) {
        std::fprintf(stderr, "%d assertion(s) failed\n", g_failures);
        return 1;
    }
    return 0;
}

}

#define WG_EXPECT(expr) ::wireglass::test::expect(static_cast<bool>(expr), #expr, __FILE__, __LINE__)
