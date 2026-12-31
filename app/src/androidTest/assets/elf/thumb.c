/*
 * Source of libthumb.so, a stripped 32-bit ARM fixture that mixes Thumb and ARM functions.
 *
 * armv7a-linux-androideabi21-clang -O1 -mthumb -shared -fPIC -nostartfiles -s \
 *     thumb.c -o libthumb.so
 */
#include <string.h>

int thumb_first(int x) { return x * 3 + 1; }
__attribute__((target("arm"))) int arm_function(int x) { return x * 5 + 2; }
int thumb_calls_import(const char *text) { return (int) strlen(text) + 1; }
__attribute__((target("arm"))) int arm_calls_import(const char *text) { return (int) strlen(text) + 2; }
int thumb_last(int x) { return x * 7 + 3; }
