// Windows only. Where the coverage counters and PC tables begin and end, which
// libFuzzer needs (on Linux the linker provides these). Same as LLVM's
// compiler-rt/lib/sanitizer_common/sanitizer_coverage_win_sections.cpp, which
// clang links in with -fsanitize=fuzzer but Rust's libFuzzer build doesn't.
//
// The linker sorts sections named ".X$..." by what comes after the "$" and
// merges them: the instrumented code puts its counters in ".SCOV$CM", so a
// variable in ".SCOV$CA" comes just before them and one in ".SCOV$CZ" just
// after. LLVM adds 8 bytes to each __start_ symbol on Windows to skip it.
#include <stdint.h>

extern "C" {
#pragma section(".SCOV$CA", read, write)
__declspec(allocate(".SCOV$CA")) uint64_t __start___sancov_cntrs = 0;
// One byte, so the linker doesn't pad the end (counters are 1 byte each).
#pragma section(".SCOV$CZ", read, write)
__declspec(allocate(".SCOV$CZ")) __declspec(align(1)) uint8_t __stop___sancov_cntrs = 0;

#pragma section(".SCOV$GA", read, write)
__declspec(allocate(".SCOV$GA")) uint64_t __start___sancov_guards = 0;
#pragma section(".SCOV$GZ", read, write)
__declspec(allocate(".SCOV$GZ")) __declspec(align(1)) uint8_t __stop___sancov_guards = 0;

#pragma comment(linker, "/MERGE:.SCOV=.data")

#pragma section(".SCOVP$A", read)
__declspec(allocate(".SCOVP$A")) uint64_t __start___sancov_pcs = 0;
#pragma section(".SCOVP$Z", read)
__declspec(allocate(".SCOVP$Z")) __declspec(align(1)) uint8_t __stop___sancov_pcs = 0;

#pragma comment(linker, "/MERGE:.SCOVP=.rdata")
}
