// libFuzzer entry point trampoline for Rattle MIR fuzz targets.
// Tested only; no proof covers this C shim or the fuzzed target.

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

extern void mir2llvm_fuzz_entry(const uint8_t *data, size_t size);

// Rattle's `&[u8]` (`core::slice::RefSlice<u8>`) requires a non-null pointer even when `size == 0`.
static const uint8_t mir2llvm_fuzz_empty = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (data == NULL) {
    if (size != 0) abort();
    data = &mir2llvm_fuzz_empty;
  }
  mir2llvm_fuzz_entry(data, size);
  return 0;
}
