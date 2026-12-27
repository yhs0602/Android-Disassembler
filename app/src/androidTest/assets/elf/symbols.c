/*
 * Source of libsymbols.so (arm64) and libsymbols-x86_64.so, fixtures with TLS and IFUNC symbols.
 *
 * for target in aarch64:libsymbols.so x86_64:libsymbols-x86_64.so; do
 *     ${target%%:*}-linux-android29-clang -O1 -shared -fPIC -fno-emulated-tls -s \
 *         symbols.c -o ${target#*:}
 * done
 */
#include <string.h>

__thread int tls_counter = 7;

int plain_function(const char *text) {
    return (int) strlen(text) + ++tls_counter;
}

static int ifunc_target(void) { return 1; }
static int (*resolve_ifunc(void))(void) { return ifunc_target; }
int ifunc_function(void) __attribute__((ifunc("resolve_ifunc")));
