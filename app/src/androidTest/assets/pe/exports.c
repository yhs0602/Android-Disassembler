/*
 * Source of exports-x86_64.dll and exports-i386.dll, fixtures whose sections have RVAs that differ
 * from their file offsets. The second export has no name, and unused entries come before the first.
 *
 * Built with clang and lld-link of the Android NDK:
 *
 * for target in x86_64:x64 i386:x86; do
 *     cc="clang --target=${target%%:*}-pc-windows-msvc -O1 -c exports.c"
 *     link="lld-link /dll /noentry /nodefaultlib /Brepro /machine:${target#*:}"
 *     $cc -DIMPORTED -o imported.obj
 *     $cc -o exports.obj
 *     $link /out:imported.dll /implib:imported.lib \
 *         /export:import_one /export:import_two /export:import_ordinal,@7,NONAME imported.obj
 *     $link /out:exports-${target%%:*}.dll /export:first,@5 /export:second,@6,NONAME \
 *         /export:third,@7 /export:call_imports,@8 exports.obj imported.lib
 * done
 *
 * lld numbers ordinals from 0. The ordinal base in the export directories was then set to 1, as other
 * linkers do, which makes the exports ordinals 6 to 9.
 */
#ifdef IMPORTED
int import_one(int x) { return x; }
int import_two(int x) { return x; }
int import_ordinal(int x) { return x; }
#else
__declspec(dllimport) int import_one(int);
__declspec(dllimport) int import_two(int);
__declspec(dllimport) int import_ordinal(int);

int first(void) { return 0x11111111; }
int second(void) { return 0x22222222; }
int third(void) { return 0x33333333; }
int call_imports(int x) { return import_one(x) + import_two(x) + import_ordinal(x); }
#endif
