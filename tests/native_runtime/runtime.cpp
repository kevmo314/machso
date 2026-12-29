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
  return found && !strcmp(found, value) && !setenv("AOT_SET", "1", 1) && !strcmp(getenv("AOT_SET"), "1");
}
