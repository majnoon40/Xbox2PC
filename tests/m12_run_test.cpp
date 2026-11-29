// tests/m12_run_test.cpp — M12 P0 `xbox2pc run`: the report and --unimplemented.
//
// The run path writes a JSON report on every outcome (a failed load used to
// print one line and exit 1) and names every import with its status. Under
// --unimplemented=trap|zero an import without an implementation is bound so
// the image loads; what a call to it does is decided by the engines.
//
// Fixtures are built in memory with the project's PeBuilder. The
// deterministic backend cannot follow a `call [iat]` from code: the
// interpreter validates call targets as executable guest memory and the
// synthetic binding range lies below the managed address space
// (docs/m12-what-broke.md, entry 8). So the end-to-end trap/zero cases run
// on the native backend, where the thunk page makes the call land; the
// deterministic engine's handling is covered at the engine level in
// execution_test.cpp.

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "xbox2pc/api_compat.hpp"
#include "xbox2pc/pe_builder.hpp"
#include "xbox2pc/run_cli.hpp"

namespace {

using xbox2pc::test::PeBuildSpec;
using xbox2pc::test::PeBuilder;
using Policy = xbox2pc::rt::api::UnimplementedPolicy;
using xbox2pc::cli::run_file;

// An import nothing in this repository documents or implements.
constexpr const char* kMissingDll = "kernel32";
constexpr const char* kMissingName = "Xbox2pcP0NoSuchImport";

// Parse the first descriptor's IAT RVA out of a built image (mirrors the
// samples generator: the builder appends import machinery after the
// payloads, so the displacement must be learned from a full-layout probe).
std::uint32_t FirstIatRva(const std::vector<std::uint8_t>& image) {
    std::uint32_t pe = 0;
    std::memcpy(&pe, image.data() + 0x3C, 4);
    std::uint32_t import_rva = 0;
    std::memcpy(&import_rva, image.data() + pe + 24 + 120, 4);
    const std::uint32_t off =
        import_rva >= 0x1000 ? import_rva - 0x1000 + 0x400 : import_rva;
    std::uint32_t iat_rva = 0;
    std::memcpy(&iat_rva, image.data() + off + 16, 4);
    return iat_rva;
}

// The 13 kernel32 imports of samples/m11/freestanding.c, the set the run
// path must be able to load (before M12 P0 two of them had no implementation
// in its service world). The entry only returns 42.
std::vector<std::uint8_t> MakeM11ImportSetImage() {
    PeBuildSpec s;
    s.imports = {{"kernel32.dll",
                  {{"GetCurrentProcessId", 0}, {"GetCurrentThreadId", 0},
                   {"VirtualAlloc", 0}, {"VirtualQuery", 0}, {"VirtualProtect", 0},
                   {"VirtualFree", 0}, {"CreateEventW", 0}, {"SetEvent", 0},
                   {"WaitForSingleObject", 0}, {"CloseHandle", 0},
                   {"SetLastError", 0}, {"GetLastError", 0}, {"ExitProcess", 0}}}};
    s.reloc_blocks = {{0x2000, {{10, 0x2000, 0}}}};
    s.text_payloads.push_back(
        {0x1000, {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}});   // mov eax,42; ret
    return PeBuilder(s).build();
}

// entry: mov eax,42; call [rip+disp] -> the missing import; add eax,7; ret.
// A zero-returning stub leaves RAX at 0, so the program returns 7 (an
// untouched RAX would give 49); a trapping stub never reaches the add.
std::vector<std::uint8_t> MakeStubCallImage() {
    PeBuildSpec s;
    s.imports = {{kMissingDll, {{kMissingName, 0}}}};
    s.reloc_blocks = {{0x2000, {{10, 0x2000, 0}}}};
    // Full-layout probe at the FINAL code size.
    std::vector<std::uint8_t> probe(15, 0xC3);
    s.text_payloads.push_back({0x1000, probe});
    const std::uint32_t iat = FirstIatRva(PeBuilder(s).build());
    const std::int64_t disp = static_cast<std::int64_t>(iat) -
                              static_cast<std::int64_t>(0x1000 + 5 + 6);
    std::vector<std::uint8_t> code{0xB8, 0x2A, 0x00, 0x00, 0x00,   // mov eax,42
                                   0xFF, 0x15};                     // call [rip+disp32]
    for (int b = 0; b < 4; ++b)
        code.push_back(static_cast<std::uint8_t>((disp >> (8 * b)) & 0xFF));
    code.insert(code.end(), {0x83, 0xC0, 0x07,                     // add eax,7
                             0xC3});                               // ret
    s.text_payloads.clear();
    s.text_payloads.push_back({0x1000, code});
    return PeBuilder(s).build();
}

// entry: mov ecx,<code>; call [rip+disp] -> ExitProcess; ret (never reached).
// `dll` is spelled the way a real import table spells it.
[[maybe_unused]] std::vector<std::uint8_t> MakeExitProcessImage(const char* dll, std::uint8_t exit_code) {
    PeBuildSpec s;
    s.imports = {{dll, {{"ExitProcess", 0}}}};
    s.reloc_blocks = {{0x2000, {{10, 0x2000, 0}}}};
    std::vector<std::uint8_t> probe(12, 0xC3);   // full-layout probe
    s.text_payloads.push_back({0x1000, probe});
    const std::uint32_t iat = FirstIatRva(PeBuilder(s).build());
    const std::int64_t disp = static_cast<std::int64_t>(iat) -
                              static_cast<std::int64_t>(0x1000 + 5 + 6);
    std::vector<std::uint8_t> code{0xB9, exit_code, 0x00, 0x00, 0x00,   // mov ecx,<code>
                                   0xFF, 0x15};                          // call [rip+disp32]
    for (int b = 0; b < 4; ++b)
        code.push_back(static_cast<std::uint8_t>((disp >> (8 * b)) & 0xFF));
    code.push_back(0xC3);
    s.text_payloads.clear();
    s.text_payloads.push_back({0x1000, code});
    return PeBuilder(s).build();
}

// entry: VirtualAlloc a page, then VirtualQuery it with the 48-byte
// MEMORY_BASIC_INFORMATION ON THE GUEST STACK, verify the return value
// and three written fields at their documented x64 offsets, and exit
// with the failing step's code (42 = every step passed). The out-struct
// pointer is a stack local the CHILD computes in host form (it executes
// the image through the load bias), so this program regresses the
// native parent's pointer-argument rebase (what-broke entry 12). The
// check chain overwrites the exit code per step, so a rejected
// VirtualQuery reports the last check's code (56); only 42 proves the
// call dispatched, returned 48, and wrote the documented fields.
[[maybe_unused]] std::vector<std::uint8_t> MakeVirtualQueryImage() {
    PeBuildSpec s;
    s.imports = {{"kernel32.dll",
                  {{"VirtualAlloc", 0}, {"VirtualQuery", 0}, {"ExitProcess", 0}}}};
    s.reloc_blocks = {{0x2000, {{10, 0x2000, 0}}}};
    auto emit = [&](std::uint32_t iat) {
        std::vector<std::uint8_t> code;
        auto bytes = [&](std::initializer_list<std::uint8_t> bs) {
            code.insert(code.end(), bs);
        };
        auto imm32 = [&](std::uint32_t v) {
            for (int b = 0; b < 4; ++b)
                code.push_back(static_cast<std::uint8_t>(v >> (8 * b)));
        };
        auto rip_call = [&](std::uint32_t slot) {
            // call [rip+disp32]; disp = slot VA - RIP past the call.
            const std::uint64_t next = 0x1000 + code.size() + 6;
            const auto disp = static_cast<std::int32_t>(
                static_cast<std::int64_t>(iat + 8ull * slot) -
                static_cast<std::int64_t>(next));
            code.push_back(0xFF);
            code.push_back(0x15);
            for (int b = 0; b < 4; ++b)
                code.push_back(static_cast<std::uint8_t>(disp >> (8 * b)));
        };
        bytes({0x53});                        // push rbx
        bytes({0x48, 0x83, 0xEC, 0x58});       // sub rsp, 0x58 (shadow space + MBI at [rsp+0x20])
        bytes({0x31, 0xC9});                  // xor ecx, ecx            (lpAddress = NULL)
        bytes({0xBA}); imm32(0x1000);          // mov edx, 0x1000         (dwSize)
        bytes({0x41, 0xB8}); imm32(0x3000);    // mov r8d, MEM_RESERVE|MEM_COMMIT
        bytes({0x41, 0xB9}); imm32(0x04);      // mov r9d, PAGE_READWRITE
        rip_call(0);                           // call VirtualAlloc       -> rax = allocation
        bytes({0x48, 0x89, 0xC3});             // mov rbx, rax
        bytes({0x41, 0xBC}); imm32(42);        // mov r12d, 42            (exit code so far)
        bytes({0x48, 0x85, 0xC0});             // test rax, rax
        bytes({0x41, 0xBD}); imm32(52);       // mov r13d, 52
        bytes({0x45, 0x0F, 0x44, 0xE5});       // cmove r12d, r13d        (allocation was NULL)
        bytes({0x48, 0x89, 0xD9});             // mov rcx, rbx            (lpAddress = allocation)
        bytes({0x48, 0x8D, 0x54, 0x24, 0x20}); // lea rdx, [rsp+0x20]      (lpBuffer = stack local)
        bytes({0x41, 0xB8}); imm32(48);        // mov r8d, 48              (dwLength = sizeof MBI)
        rip_call(1);                           // call VirtualQuery       -> rax = bytes written
        bytes({0x48, 0x83, 0xF8, 0x30});       // cmp rax, 48
        bytes({0x41, 0xBD}); imm32(53);        // mov r13d, 53
        bytes({0x45, 0x0F, 0x45, 0xE5});       // cmovne r12d, r13d        (wrong size returned)
        bytes({0x8B, 0x44, 0x24, 0x40});       // mov eax, [rsp+0x40]      State (offset 32)
        bytes({0x3D}); imm32(0x1000);          // cmp eax, MEM_COMMIT
        bytes({0x41, 0xBD}); imm32(54);
        bytes({0x45, 0x0F, 0x45, 0xE5});       // cmovne r12d, r13d
        bytes({0x8B, 0x44, 0x24, 0x44});       // mov eax, [rsp+0x44]      Protect (offset 36)
        bytes({0x3D}); imm32(0x04);            // cmp eax, PAGE_READWRITE
        bytes({0x41, 0xBD}); imm32(55);
        bytes({0x45, 0x0F, 0x45, 0xE5});       // cmovne r12d, r13d
        bytes({0x8B, 0x44, 0x24, 0x38});       // mov eax, [rsp+0x38]      RegionSize (offset 24)
        bytes({0x3D}); imm32(0x1000);          // cmp eax, 0x1000
        bytes({0x41, 0xBD}); imm32(56);
        bytes({0x45, 0x0F, 0x45, 0xE5});       // cmovne r12d, r13d
        bytes({0x44, 0x89, 0xE1});             // mov ecx, r12d
        rip_call(2);                           // call ExitProcess
        bytes({0x0F, 0x0B});                   // ud2 (never reached)
        return code;
    };
    // Full-layout probe: the IAT RVA depends on the payload length, which
    // is constant (fixed disp32 widths), so probe with a zero-IAT emit.
    PeBuildSpec probe = s;
    probe.text_payloads.push_back({0x1000, emit(0)});
    const std::uint32_t iat = FirstIatRva(PeBuilder(probe).build());
    s.text_payloads.push_back({0x1000, emit(iat)});
    return PeBuilder(s).build();
}

std::filesystem::path Scratch(const char* tag) {
    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = std::filesystem::temp_directory_path() /
        ("xbox2pc-m12-" + std::string(tag) + "-" + std::to_string(nonce));
    std::filesystem::create_directories(dir);
    return dir;
}

std::filesystem::path WriteBytes(const std::filesystem::path& dir, const char* name,
                                 const std::vector<std::uint8_t>& bytes) {
    const auto path = dir / name;
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    out.close();
    return path;
}

struct RunResult {
    int rc = -1;
    std::string json;
    bool has(std::string_view fragment) const {
        return json.find(fragment) != std::string::npos;
    }
};

RunResult RunFixture(const std::filesystem::path& exe, const std::filesystem::path& dir,
              const char* tag, const char* backend, Policy policy) {
    RunResult r;
    const auto json = dir / (std::string(tag) + ".json");
    r.rc = run_file(exe.string(), json.string(), backend, policy);
    std::ifstream in(json, std::ios::binary);
    r.json.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return r;
}

// ADR-0010 (M12 P1 item 3): a compute-busy guest — no imports, just
// `jmp $`. With a healthy runtime thread this guest is NEVER killed by
// the watchdog (its runtime keeps beating); with the runtime wedged
// (XBOX2PC_TEST_WEDGE_RUNTIME) the watchdog's kill is the only thing
// that ends the run.
[[maybe_unused]] std::vector<std::uint8_t> MakeBusyLoopImage() {
    PeBuildSpec s;   // no imports: strict policy has nothing to refuse
    // One relocation like every other movable fixture: the run space
    // sits below the default PE base, so a no-reloc image cannot load.
    s.reloc_blocks = {{0x2000, {{10, 0x2000, 0}}}};
    s.text_payloads.push_back({0x1000, {0xEB, 0xFE}});   // jmp $
    return PeBuilder(s).build();
}

// Count this process's open descriptors (the termination-routes leak
// check below); the directory's own fd is excluded.
[[maybe_unused]] std::size_t OpenFdCount() {
    DIR* dir = ::opendir("/proc/self/fd");
    if (dir == nullptr) return static_cast<std::size_t>(-1);
    std::size_t count = 0;
    const int dir_fd = ::dirfd(dir);
    while (const dirent* entry = ::readdir(dir)) {
        if (entry->d_name[0] == '.') continue;
        char* end = nullptr;
        const long fd = std::strtol(entry->d_name, &end, 10);
        if (end == nullptr || *end != '\0' || fd == dir_fd) continue;
        ++count;
    }
    ::closedir(dir);
    return count;
}

}  // namespace

TEST(M12Run, StrictPolicyRefusesToLoadAndReportsEveryMissingImport) {
    const auto dir = Scratch("strict");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto r = RunFixture(exe, dir, "strict", "deterministic", Policy::Strict);
    EXPECT_EQ(r.rc, 1);
    EXPECT_TRUE(r.has("\"outcome\": \"load_failed\"")) << r.json;
    EXPECT_TRUE(r.has("\"stage\": \"load\"")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": \"strict\"")) << r.json;
    EXPECT_TRUE(r.has("\"ran\": false")) << r.json;
    EXPECT_TRUE(r.has("\"total\": 1")) << r.json;
    EXPECT_TRUE(r.has("\"resolved\": 0")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": 0")) << r.json;
    EXPECT_TRUE(r.has("\"name\": \"Xbox2pcP0NoSuchImport\"")) << r.json;
    EXPECT_TRUE(r.has("\"status\": \"unresolved\"")) << r.json;
    EXPECT_TRUE(r.has("\"error\": \"imports not fully resolved")) << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12Run, TheImportSetOfTheM11SampleLoads) {
    const auto dir = Scratch("m11-imports");
    const auto exe = WriteBytes(dir, "m11-imports.exe", MakeM11ImportSetImage());
    const auto r = RunFixture(exe, dir, "m11", "deterministic", Policy::Strict);
    EXPECT_EQ(r.rc, 0) << r.json;
    EXPECT_TRUE(r.has("\"outcome\": \"returned\"")) << r.json;
    EXPECT_TRUE(r.has("\"return_value\": 42")) << r.json;
    EXPECT_TRUE(r.has("\"exit_code\": 42")) << r.json;
    EXPECT_TRUE(r.has("\"total\": 13")) << r.json;
    EXPECT_TRUE(r.has("\"resolved\": 13")) << r.json;
    EXPECT_TRUE(r.has("\"unresolved\": 0")) << r.json;
    EXPECT_TRUE(r.has("\"missing\": []")) << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12Run, ReportIsWrittenWhenTheFileIsNotAPE) {
    const auto dir = Scratch("not-pe");
    const std::vector<std::uint8_t> text{'n', 'o', 't', ' ', 'a', ' ', 'P', 'E'};
    const auto exe = WriteBytes(dir, "text.exe", text);
    const auto r = RunFixture(exe, dir, "not-pe", "deterministic", Policy::Strict);
    EXPECT_EQ(r.rc, 2);
    EXPECT_TRUE(r.has("\"outcome\": \"not_pe\"")) << r.json;
    EXPECT_TRUE(r.has("\"stage\": \"parse\"")) << r.json;
    EXPECT_TRUE(r.has("\"ran\": false")) << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12Run, ReportIsWrittenWhenTheFileCannotBeOpened) {
    const auto dir = Scratch("missing");
    const auto r = RunFixture(dir / "does-not-exist.exe", dir, "missing", "deterministic",
                       Policy::Strict);
    EXPECT_EQ(r.rc, 2);
    EXPECT_TRUE(r.has("\"outcome\": \"cannot_open\"")) << r.json;
    EXPECT_TRUE(r.has("\"stage\": \"read\"")) << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12Run, UnknownBackendIsAUsageErrorWithoutAReport) {
    const auto dir = Scratch("backend");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto json = dir / "never.json";
    EXPECT_EQ(run_file(exe.string(), json.string(), "quantum", Policy::Strict), 2);
    EXPECT_FALSE(std::filesystem::exists(json));
    std::filesystem::remove_all(dir);
}

TEST(M12Run, PolicyNamesRoundTrip) {
    using xbox2pc::rt::api::UnimplementedPolicy;
    Policy parsed = UnimplementedPolicy::Strict;
    EXPECT_TRUE(xbox2pc::rt::api::unimplemented_policy_from_name("trap", parsed));
    EXPECT_EQ(parsed, UnimplementedPolicy::Trap);
    EXPECT_TRUE(xbox2pc::rt::api::unimplemented_policy_from_name("zero", parsed));
    EXPECT_EQ(parsed, UnimplementedPolicy::Zero);
    EXPECT_TRUE(xbox2pc::rt::api::unimplemented_policy_from_name("strict", parsed));
    EXPECT_EQ(parsed, UnimplementedPolicy::Strict);
    EXPECT_FALSE(xbox2pc::rt::api::unimplemented_policy_from_name("ignore", parsed));
    EXPECT_STREQ(xbox2pc::rt::api::unimplemented_policy_to_name(UnimplementedPolicy::Trap),
                 "trap");
}

// ── native backend: a real `call [iat]` reaches the stub ──────────────────

#if XBOX2PC_NATIVE_EXECUTION_ENABLED

TEST(M12NativeRun, TrapStopsAtTheUnimplementedImportAndNamesIt) {
    const auto dir = Scratch("native-trap");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto r = RunFixture(exe, dir, "trap", "native", Policy::Trap);
    EXPECT_EQ(r.rc, 1);
    EXPECT_TRUE(r.has("\"backend\": \"native-run\"")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": \"trap\"")) << r.json;
    EXPECT_TRUE(r.has("\"outcome\": \"faulted\"")) << r.json;
    EXPECT_TRUE(r.has("\"ran\": true")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": 1")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented_calls\": 1")) << r.json;
    EXPECT_TRUE(r.has("\"first_unimplemented\": \"kernel32!Xbox2pcP0NoSuchImport\""))
        << r.json;
    EXPECT_TRUE(r.has("\"fault\": \"unimplemented-api\"") || r.has("unimplemented-api"))
        << r.json;
    EXPECT_TRUE(r.has("unimplemented import called: kernel32!Xbox2pcP0NoSuchImport"))
        << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12NativeRun, ZeroReturnsZeroAndTheGuestContinues) {
    const auto dir = Scratch("native-zero");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto r = RunFixture(exe, dir, "zero", "native", Policy::Zero);
    EXPECT_EQ(r.rc, 0) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": \"zero\"")) << r.json;
    EXPECT_TRUE(r.has("\"outcome\": \"returned\"")) << r.json;
    EXPECT_TRUE(r.has("\"return_value\": 7")) << r.json;   // 0 from the stub, then add 7
    EXPECT_TRUE(r.has("\"exit_code\": 7")) << r.json;
    EXPECT_TRUE(r.has("\"api_calls\": 1")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented_calls\": 1")) << r.json;
    std::filesystem::remove_all(dir);
}

// A real import table spells the module "kernel32.dll" (any case); the
// hand-built images above spell it "kernel32". Until M12 P0 the native
// parent compared the bytes, missed ExitProcess, answered it as an ordinary
// call, and the child resumed into the guest's `for (;;) {}` until the
// watchdog fired (docs/m12-what-broke.md, entry 10).
TEST(M12NativeRun, ExitProcessIsRecognizedFromARealDllName) {
    for (const char* dll : {"kernel32.dll", "KERNEL32.DLL"}) {
        const auto dir = Scratch("native-exit-dll");
        const auto exe = WriteBytes(dir, "exit-dll.exe", MakeExitProcessImage(dll, 43));
        const auto r = RunFixture(exe, dir, "exit-dll", "native", Policy::Strict);
        EXPECT_EQ(r.rc, 0) << dll << ": " << r.json;
        EXPECT_TRUE(r.has("\"outcome\": \"returned\"")) << dll << ": " << r.json;
        EXPECT_TRUE(r.has("\"exit_code\": 43")) << dll << ": " << r.json;
        EXPECT_TRUE(r.has("\"return_value\": 43")) << dll << ": " << r.json;
        EXPECT_TRUE(r.has("\"api_calls\": 1")) << dll << ": " << r.json;
        std::filesystem::remove_all(dir);
    }
}

// The child computes guest-stack pointers in host form (it executes the
// image through the load bias). Until the native parent translated
// pointer arguments back to guest VAs, VirtualQuery's 48-byte out
// structure on the guest stack was rejected at the bridge's pointer
// validation and every call answered 0 (what-broke entry 12); the
// program exits with the first failing step, 42 when every step passes.
TEST(M12NativeRun, VirtualQueryReceivesGuestStackPointers) {
    const auto dir = Scratch("native-vq");
    const auto exe = WriteBytes(dir, "vq.exe", MakeVirtualQueryImage());
    const auto r = RunFixture(exe, dir, "vq", "native", Policy::Strict);
    EXPECT_EQ(r.rc, 0) << r.json;
    EXPECT_TRUE(r.has("\"outcome\": \"returned\"")) << r.json;
    EXPECT_TRUE(r.has("\"exit_code\": 42")) << r.json;
    EXPECT_TRUE(r.has("\"return_value\": 42")) << r.json;
    EXPECT_TRUE(r.has("\"api_calls\": 3")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented_calls\": 0")) << r.json;
    std::filesystem::remove_all(dir);
}

TEST(M12NativeRun, StrictStillRefusesToLoadOnTheNativeBackend) {
    const auto dir = Scratch("native-strict");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto r = RunFixture(exe, dir, "strict", "native", Policy::Strict);
    EXPECT_EQ(r.rc, 1);
    EXPECT_TRUE(r.has("\"outcome\": \"load_failed\"")) << r.json;
    EXPECT_TRUE(r.has("\"unimplemented\": \"strict\"")) << r.json;
    std::filesystem::remove_all(dir);
}

// Byte-identical reports over 100 consecutive runs (the plan's determinism
// test, applied to the run report). Only the per-run file path is removed.
TEST(M12NativeRun, HundredConsecutiveRunsProduceByteIdenticalReports) {
    const auto dir = Scratch("native-det");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    std::string first;
    for (int i = 0; i < 100; ++i) {
        const auto r = RunFixture(exe, dir, "det", "native", Policy::Trap);
        ASSERT_EQ(r.rc, 1) << "run " << i << " failed: " << r.json;
        const auto file_pos = r.json.find("\"file\":");
        ASSERT_NE(file_pos, std::string::npos) << r.json;
        const auto behavior = r.json.substr(0, file_pos) +
            r.json.substr(r.json.find(',', file_pos) + 1);
        if (i == 0) {
            first = behavior;
        } else {
            ASSERT_EQ(behavior, first) << "run " << i << " diverged from run 0";
        }
    }
    std::filesystem::remove_all(dir);
}

// ADR-0010 (M12 P1 item 3): every way `xbox2pc run` can end — the guest
// returns through ExitProcess (the explicit-termination wire), the
// trap policy kills the worker at an unimplemented import, and the
// watchdog kills a worker whose runtime stopped beating — goes through
// ONE teardown, so each route must leave this process with exactly as
// many open descriptors as it found, and the watchdog route must report
// the typed budget-exceeded fault naming the missed heartbeats.
TEST(M12NativeRun, EveryTerminationRouteLeavesNoFileDescriptorsBehind) {
    const auto dir = Scratch("native-termination-fds");
    const auto exit_exe = WriteBytes(dir, "exit.exe",
                                     MakeExitProcessImage("kernel32.dll", 44));
    const auto trap_exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto busy_exe = WriteBytes(dir, "busy.exe", MakeBusyLoopImage());
    const std::size_t before = OpenFdCount();

    {   // Explicit guest termination: ExitProcess(44).
        const auto r = RunFixture(exit_exe, dir, "term-exit", "native", Policy::Strict);
        EXPECT_EQ(r.rc, 0) << r.json;
        EXPECT_TRUE(r.has("\"outcome\": \"returned\"")) << r.json;
        EXPECT_TRUE(r.has("\"exit_code\": 44")) << r.json;
        EXPECT_TRUE(r.has("\"api_calls\": 1")) << r.json;
    }
    {   // The trap policy's kill at an unimplemented import.
        const auto r = RunFixture(trap_exe, dir, "term-trap", "native", Policy::Trap);
        EXPECT_EQ(r.rc, 1) << r.json;
        EXPECT_TRUE(r.has("\"outcome\": \"faulted\"")) << r.json;
        EXPECT_TRUE(r.has("\"unimplemented_calls\": 1")) << r.json;
    }
    {   // The watchdog's kill of a wedged runtime under a busy guest.
        ASSERT_EQ(::setenv("XBOX2PC_TEST_WEDGE_RUNTIME", "1", 1), 0);
        const auto r = RunFixture(busy_exe, dir, "term-watchdog", "native",
                                  Policy::Strict);
        (void)::unsetenv("XBOX2PC_TEST_WEDGE_RUNTIME");
        EXPECT_EQ(r.rc, 1) << r.json;
        EXPECT_TRUE(r.has("\"outcome\": \"faulted\"")) << r.json;
        EXPECT_TRUE(r.has("missed 4 heartbeats")) << r.json;
        EXPECT_TRUE(r.has("budget-exceeded")) << r.json;
    }
    EXPECT_EQ(OpenFdCount(), before)
        << "a termination route leaked descriptors through the run path";
    std::filesystem::remove_all(dir);
}

// ── ADR-0009 follow-up: the preferred-base load path ─────────────────────

#if defined(__linux__) && defined(__x86_64__)
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

// entry: mov eax,0; call [rip+disp] -> GetCurrentProcessId; add eax,41; ret.
// NO relocation blocks: this image can only load at its preferred base
// (0x140000000, the PE default) — the exact shape of what-broke entry 13's
// runtime limit. GetCurrentProcessId answers the process id (1 in the run
// world), so the program returns 42 and proves one full import call through
// the identity-mapped child.
std::vector<std::uint8_t> MakeNoRelocPreferredBaseImage() {
    PeBuildSpec s;   // reloc_blocks stays empty: the image cannot move
    s.imports = {{"kernel32.dll", {{"GetCurrentProcessId", 0}}}};
    std::vector<std::uint8_t> probe(15, 0xC3);   // full-layout probe
    s.text_payloads.push_back({0x1000, probe});
    const std::uint32_t iat = FirstIatRva(PeBuilder(s).build());
    // disp = iat VA - RIP after the call; RIP = 0x1000 + 5 (mov) + 6 (call).
    const std::int64_t disp = static_cast<std::int64_t>(iat) -
                              static_cast<std::int64_t>(0x1000 + 5 + 6);
    std::vector<std::uint8_t> code{0xB8, 0x00, 0x00, 0x00, 0x00,   // mov eax,0
                                    0xFF, 0x15};                    // call [rip+disp32]
    for (int b = 0; b < 4; ++b)
        code.push_back(static_cast<std::uint8_t>(disp >> (8 * b)));
    code.push_back(0x83); code.push_back(0xC0); code.push_back(0x29);  // add eax,41
    code.push_back(0xC3);                                              // ret
    s.text_payloads.clear();
    s.text_payloads.push_back({0x1000, code});
    return PeBuilder(s).build();
}

// Can a forked child map [0x140000000, 0x140000000 + 64 MiB) in THIS
// build? ASan's shadow owns everything above 2 GiB, so the sanitizer legs
// cannot (ADR-0009 entry 13 revisited); plain and TSan builds can. The
// probe mirrors what the native run's child does with MAP_FIXED_NOREPLACE.
bool PreferredBaseIdentityMappableInThisBuild() {
#if defined(__linux__) && defined(__x86_64__)
    const pid_t child = ::fork();
    if (child < 0) return false;
    if (child == 0) {
        void* probe = ::mmap(reinterpret_cast<void*>(0x140000000ull), 64ull << 20,
                             PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS |
                                 MAP_FIXED_NOREPLACE, -1, 0);
        ::_exit(probe == MAP_FAILED ? 1 : 0);
    }
    int status = 0;
    if (::waitpid(child, &status, 0) != child) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
#else
    return false;
#endif
}

TEST(M12NativeRun, PreferredBaseSpaceLoadsTheNoRelocImageAtItsPreferredBase) {
    if (!PreferredBaseIdentityMappableInThisBuild()) {
        GTEST_SKIP()
            << "0x140000000 is not mappable in a child of this build (an ASan "
               "shadow owns the range); the sanitizer legs keep using "
               "relocated images, and the non-ASan preferred-base CI job "
               "covers this path end to end";
    }
    const auto dir = Scratch("native-preferred");
    const auto exe = WriteBytes(dir, "noreloc.exe", MakeNoRelocPreferredBaseImage());

    // Control: under the DEFAULT space (pid 1 -> base 0x20000000) the
    // preferred base is out of bounds and the image has no relocations,
    // so the load must fail with entry 13's typed error — proving it is
    // --space-base that exercises the preferred-base path here.
    {
        const auto json = dir / "control.json";
        EXPECT_EQ(run_file(exe.string(), json.string(), "native", Policy::Strict), 1);
        std::ifstream in(json, std::ios::binary);
        std::string report((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
        EXPECT_TRUE(report.find("\"outcome\": \"load_failed\"") != std::string::npos)
            << report;
        EXPECT_TRUE(report.find(
            "preferred image base unavailable and the image has no relocations") !=
            std::string::npos) << report;
    }

    // The preferred-base leg: the space sits at 0x140000000, the image
    // loads AT its preferred base with no relocation applied, and one
    // import call round-trips through the identity-mapped child.
    {
        const auto json = dir / "preferred.json";
        EXPECT_EQ(run_file(exe.string(), json.string(), "native", Policy::Strict,
                           0x140000000ull), 0)
            << "preferred-base run failed";
        std::ifstream in(json, std::ios::binary);
        std::string report((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
        EXPECT_TRUE(report.find("\"ran\": true") != std::string::npos) << report;
        EXPECT_TRUE(report.find("\"outcome\": \"returned\"") != std::string::npos)
            << report;
        EXPECT_TRUE(report.find("\"exit_code\": 42") != std::string::npos) << report;
        EXPECT_TRUE(report.find("\"api_calls\": 1") != std::string::npos) << report;
        EXPECT_TRUE(report.find("\"image_relocated\": false") != std::string::npos)
            << report;
        EXPECT_TRUE(report.find("\"image_preferred_base\": 5368709120") !=
                    std::string::npos) << report;   // 0x140000000
        EXPECT_TRUE(report.find("\"image_actual_base\": 5368709120") !=
                    std::string::npos) << report;   // 0x140000000
        EXPECT_TRUE(report.find("\"space_base\": 5368709120") != std::string::npos)
            << report;
    }
    std::filesystem::remove_all(dir);
}

TEST(M12NativeRun, SpaceBaseUsageErrorsAreRejected) {
    const auto dir = Scratch("space-base-usage");
    const auto exe = WriteBytes(dir, "stub.exe", MakeStubCallImage());
    const auto json = dir / "never.json";
    // not page-aligned
    EXPECT_EQ(run_file(exe.string(), json.string(), "native", Policy::Strict,
                       0x140000001ull), 2);
    // the 64 MiB space must fit below the 47-bit user VA ceiling
    EXPECT_EQ(run_file(exe.string(), json.string(), "native", Policy::Strict,
                       (1ull << 47) - (16ull << 20)), 2);
    EXPECT_EQ(run_file(exe.string(), json.string(), "native", Policy::Strict,
                       1ull << 47), 2);
    EXPECT_FALSE(std::filesystem::exists(json));
    std::filesystem::remove_all(dir);
}

#endif  // XBOX2PC_NATIVE_EXECUTION_ENABLED

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
