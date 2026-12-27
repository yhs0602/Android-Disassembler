/*
 * Source of libsymbols.so, an arm64 fixture with TLS and IFUNC symbols.
 *
 * aarch64-linux-android29-clang -O1 -shared -fPIC -fno-emulated-tls -s \
 *     symbols.c -o libsymbols.so
 */
#include <string.h>

__thread int tls_counter = 7;

int plain_function(const char *text) {
    return (int) strlen(text) + ++tls_counter;
}

static int ifunc_target(void) { return 1; }
static int (*resolve_ifunc(void))(void) { return ifunc_target; }
int ifunc_function(void) __attribute__((ifunc("resolve_ifunc")));
