#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <execinfo.h>
#include <link.h>
#include <stdexcept>
#include <string>

struct Cleanup { int &count; ~Cleanup() { ++count; } };
__attribute__((noinline)) static void fail(int depth, int &count) {
  Cleanup cleanup{count};
  if (depth) fail(depth - 1, count);
  else throw std::out_of_range("deep");
}
extern "C" int check_throw() {
  int count = 0;
  try { fail(3, count); }
  catch (const std::logic_error &error) { return count == 4 && !strcmp(error.what(), "deep"); }
  return 0;
}
extern "C" int check_library_throw() {
  try { return std::string("a").at(5); } catch (const std::out_of_range &) { return 1; }
  return 0;
}
extern "C" int check_backtrace() {
  void *frames[16];
  int count = backtrace(frames, 16);
  char **symbols = backtrace_symbols(frames, count);
  Dl_info info;
  int found = count > 1 && symbols && *symbols[0] && dladdr(frames[0], &info);
  free(symbols);
  return found;
}
extern "C" int check_images() {
  int count = 0;
  dl_iterate_phdr([](dl_phdr_info *info, size_t, void *data) {
    for (int i = 0; i < info->dlpi_phnum; i++) *(int *)data += info->dlpi_phdr[i].p_type == PT_GNU_EH_FRAME;
    return 0; }, &count);
  return count > 1;
}
extern "C" int check_environment(const char *name, const char *value) {
  const char *found = getenv(name);
  return found && !strcmp(found, value) && !setenv("AOT_SET", "1", 1) && !strcmp(getenv("AOT_SET"), "1") &&
         !setenv("AOT_REMOVED", "1", 1) && !putenv(const_cast<char *>("AOT_REMOVED")) && !getenv("AOT_REMOVED");
}

// macOS reserves x18, so the converter rewrites every instruction that uses it.
extern "C" int check_x18() {
  alignas(16) long memory[4] = {11, 22, 33, 44};
  long out[14] = {};
  asm volatile(
      "mov x18, %[memory]\n"
      "movi v16.2d, #0\n movi v17.2d, #0\n movi v18.2d, #0\n movi v19.2d, #0\n"
      "ldr q16, [x18, #16]\n"
      "stp q16, q16, [%[out]]\n"
      "ldp d17, d18, [x18]\n"
      "str d18, [%[out], #16]\n"
      "ld1 {v19.2d}, [x18]\n"
      "str d19, [%[out], #24]\n"
      "mov x18, #7\n"
      "scvtf d16, x18\n fcvtzs x9, d16\n str x9, [%[out], #32]\n"
      "fmov d17, x18\n str d17, [%[out], #40]\n"
      "mov v18.d[1], x18\n mov x9, v18.d[1]\n str x9, [%[out], #48]\n"
      "dup v19.2d, x18\n mov x9, v19.d[1]\n str x9, [%[out], #56]\n"
      "mov x9, #5\n adds x18, x9, #3\n str x18, [%[out], #64]\n"
      "mov x10, sp\n mov x18, #0x2010\n sub sp, sp, #0x2, lsl #12\n sub sp, sp, #16\n"
      "mov x16, #16\n mov x17, #17\n"
      "add sp, sp, x18\n"
      "mov x9, sp\n sub x9, x9, x10\n stp x9, x16, [%[out], #72]\n str x17, [%[out], #88]\n"
      :
      : [memory] "r"(memory), [out] "r"(out)
      : "x9", "x10", "x16", "x17", "x18", "v16", "v17", "v18", "v19", "cc", "memory");
  const long expected[14] = {33, 44, 22, 11, 7, 7, 7, 7, 8, 0, 16, 17};
  return !memcmp(out, expected, sizeof(out));
}
