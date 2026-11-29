// native_execution.cpp — M11 Phase 5 native-host execution with imports.
//
// Slices:
//   M11.5 (first):  forked child, fault-contained, no imports/GS/stack.
//   M11 Phase 5:    shared-memory import ring (ADR-0001), guest TEB via
//                   ARCH_SET_GS, thunk page + child IAT rewrite, SIGTRAP
//                   dispatch, structured fault classification, ExitProcess.
//
// The parent never shares function pointers with the child: every import
// call travels the ring and dispatches through the M7 ApiRegistry on the
// parent side, exactly like the deterministic backend's bridge.
#include "xbox2pc/execution_engine.hpp"
#include "xbox2pc/guest_environment.hpp"
#include "xbox2pc/telemetry.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__) && defined(__x86_64__)
#include <csignal>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "xbox2pc/native_child.hpp"
#include "xbox2pc/native_ipc.hpp"
#include "xbox2pc/pe_parser.hpp"
#endif

namespace xbox2pc::rt::exec {
namespace {
// Unwind-search diagnostics sink (bounded: warnings only; never
// propagated to the guest record).
diag::Diagnostics unwind_diags_;
}  // namespace
}  // namespace xbox2pc::rt::exec


namespace xbox2pc::rt::exec {

namespace {
std::string hex32(std::uint32_t v) {
    static const char* d = "0123456789ABCDEF";
    std::string s = "00000000";
    for (int i = 7; i >= 0; --i) {
        s[static_cast<std::size_t>(i)] = d[v & 0xF];
        v >>= 4;
    }
    return s;
}

// Acquire-load of the ring's published request sequence.
std::uint64_t ring_req_seq(native::ImportRing* ring) {
    return __atomic_load_n(const_cast<const std::uint64_t*>(&ring->page()->req_seq),
                           __ATOMIC_ACQUIRE);
}
}  // namespace

NativeExecutionBackend::NativeExecutionBackend(api::ApiRegistry& registry)
    : registry_(registry) {}

Result<void> NativeExecutionBackend::bind_execution_context(
    std::uint64_t process_id, std::uint64_t thread_id, AddressSpace& space) {
    return bind_execution_context(process_id, thread_id, space, nullptr);
}

Result<void> NativeExecutionBackend::bind_execution_context(
    std::uint64_t process_id, std::uint64_t thread_id, AddressSpace& space,
    GuestThreadEnvironment* thread_environment) {
    if (process_id == 0 || thread_id == 0)
        return Result<void>(RuntimeErrc::InvalidArgument,
                            "native guest process and thread identities must be nonzero");
    space_ = &space;
    pid_ = process_id;
    tid_ = thread_id;
    thread_environment_ = thread_environment;
    return Result<void>::ok_result();
}

ExecutionResult NativeExecutionBackend::run(
    const ExecutionRequest& req, cpu::CpuState& io_cpu,
    const std::atomic<bool>& interrupted) {
    ExecutionResult result;
    result.cpu.state = io_cpu;
    result.final_rip = io_cpu.rip;
    auto fail = [&](GuestFault fault, const std::string& detail,
                   Recoverability rec = Recoverability::Fatal) {
        result.outcome = Outcome::Faulted;
        GuestException exception;
        exception.fault = fault;
        exception.rip = req.entry_va;
        exception.access = AccessType::Execute;
        exception.fault_address = 0;
        exception.process_id = pid_;
        exception.thread_id = tid_;
        exception.recoverability = rec;
        exception.detail = detail;
        result.exception = std::move(exception);
        result.cpu.state = io_cpu;
        return result;
    };
    if (space_ == nullptr || pid_ == 0 || tid_ == 0)
        return fail(GuestFault::InvalidState, "native execution context is not bound");
    if (req.entry_va == 0)
        return fail(GuestFault::InvalidState, "native entry VA is null");
    if (req.entry_args.size() > 4 ||
        req.entry_args.size() != req.entry_spec.args.size() ||
        req.entry_spec.varargs ||
        (req.entry_spec.ret != abi::CallSpec::ReturnKind::Void &&
         req.entry_spec.ret != abi::CallSpec::ReturnKind::Int))
        return fail(GuestFault::UnsupportedInstruction,
                    "native slice accepts at most four integer-like register arguments and integer/void returns");
    for (std::size_t i = 0; i < req.entry_args.size(); ++i) {
        const auto kind = req.entry_spec.args[i].kind;
        if (kind != req.entry_args[i].kind ||
            (kind != abi::ArgKind::Int && kind != abi::ArgKind::Struct) ||
            (kind == abi::ArgKind::Struct &&
             req.entry_spec.args[i].struct_size != 1 &&
             req.entry_spec.args[i].struct_size != 2 &&
             req.entry_spec.args[i].struct_size != 4 &&
             req.entry_spec.args[i].struct_size != 8))
            return fail(GuestFault::UnsupportedInstruction,
                        "native slice rejects pointer, floating-point, and unsupported aggregate arguments");
    }
    if (req.control != nullptr)
        return fail(GuestFault::UnsupportedInstruction,
                    "native slice does not support cooperative execution control");
    // Phase 5: the entry runs on the GUEST stack (mapped host memory).
    if (req.stack_top_va != 0 && req.stack_size != 0 &&
        (req.stack_top_va < req.stack_size || (req.stack_top_va & 0xF) != 0))
        return fail(GuestFault::InvalidState,
                    "native guest stack top is misaligned or below its size");
    if (interrupted.load(std::memory_order_acquire)) {
        result.outcome = Outcome::Interrupted;
        return result;
    }
    // Import table consistency: IAT VAs (when present) must be 1:1 with
    // the binding identities.
    if (!req.api_iat_vas.empty() &&
        req.api_iat_vas.size() != req.api_bindings.size())
        return fail(GuestFault::InvalidState,
                    "native import IAT vector does not match the binding vector");
#if defined(__linux__) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    guest::GuestMemory memory(*space_);
    if (req.stack_top_va != 0 && req.stack_size != 0) {
        const std::uint64_t floor = req.stack_top_va - req.stack_size;
        // The context places the usable top 64 bytes below the committed
        // region's high end but reports the full region size, so `floor` can
        // lie up to 64 bytes below the region. Validate the part of the range
        // inside the region that holds the top: that is the stack the child
        // pushes on. (Until M12 P0 the whole range was validated, which passed
        // only when the region below the stack happened to be writable; for a
        // compiler-built image it is a read-only section.)
        const auto region = space_->find_containing(req.stack_top_va - 8);
        if (!region.ok())
            return fail(GuestFault::InvalidAccess,
                        "native guest stack top is not inside a mapped region");
        const std::uint64_t region_base = region.value().xbox_va;
        const std::uint64_t start = floor > region_base ? floor : region_base;
        if (!memory.validate(start, req.stack_top_va - start, true, false).ok())
            return fail(GuestFault::InvalidAccess,
                        "native guest stack is not a committed writable region");
    }
    if (!memory.validate_exec(req.entry_va).ok())
        return fail(GuestFault::PermissionExec, "native entry is not executable guest memory");
    auto host_entry = space_->translate(req.entry_va);
    if (!host_entry.ok())
        return fail(GuestFault::InvalidAccess,
                    "native entry has no committed host backing: " + host_entry.error_string());

    // ── Phase 5: imports are supported through the ring ────────────────
    const bool has_imports = !req.api_bindings.empty();
    // Pre-fork validation of every IAT VA (child stores must be safe).
    if (has_imports) {
        for (std::size_t i = 0; i < req.api_bindings.size(); ++i) {
            const auto& binding = req.api_bindings[i];
            if (binding.value == 0) continue;
            const std::uint64_t iat_va =
                i < req.api_iat_vas.size() ? req.api_iat_vas[i] : 0;
            if (iat_va == 0) continue;
            // The slot must be readable guest memory (the parent patches it
            // pre-fork; the child only reads).
            if (!memory.validate(iat_va, 8, false, false).ok())
                return fail(GuestFault::InvalidAccess,
                            "native import IAT slot is not readable guest memory");
            // M12 P0: a binding for an unimplemented import has no descriptor
            // by definition; the ring answers it without a plan (trap or
            // zero), so the descriptor checks below do not apply.
            if (binding.unimplemented) continue;
            // And the bound descriptor must exist parent-side (the ring
            // dispatch needs a plan).
            const auto* descriptor = binding.by_ordinal
                ? registry_.find_ordinal(binding.library, binding.ordinal)
                : registry_.find(binding.library, binding.export_name);
            if (descriptor == nullptr)
                return fail(GuestFault::MarshalFailure,
                            "native import has no verified descriptor: " +
                                binding.library + "!" + binding.export_name);
            auto plan = plan_for_descriptor(*descriptor);
            if (!plan.ok())
                return fail(GuestFault::MarshalFailure,
                            "native import marshalling plan unavailable: " +
                                plan.error_string());
        }
    }

    // TEB (ADR-0009): the child identity-maps the space, so the guest TEB
    // VA is a host address in the child; GS is installed at the GUEST VA
    // and the TEB contents (the TLS chain included) stay in guest form —
    // what-broke entry 15's translate/restore layer is deleted with the
    // identity model.
    std::uint64_t teb_guest = 0;
    if (req.guest_teb_va != 0) {
        if (!memory.validate(req.guest_teb_va, 8, false, false).ok())
            return fail(GuestFault::InvalidAccess,
                        "native TEB is not readable guest memory");
        teb_guest = req.guest_teb_va;
    }

    // Thunk page: mapped at the fixed synthetic binding VA so guest
    // call-through-IAT lands on thunks. Parent maps it before the fork;
    // the child inherits the mapping.
    void* thunk_host = nullptr;
    if (has_imports) {
        thunk_host = ::mmap(reinterpret_cast<void*>(native::kThunkPageBase), 4096,
                            PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (thunk_host == MAP_FAILED)
            return fail(GuestFault::Internal,
                        std::string("native thunk page mapping failed: ") +
                            std::strerror(errno));
    }

    // The ring (freed by scope exit on the parent side; the child only
    // touches the raw page + fds).
    std::unique_ptr<native::ImportRing> ring(native::ImportRing::create());
    if (ring == nullptr) {
        if (thunk_host != nullptr) ::munmap(thunk_host, 4096);
        return fail(GuestFault::Internal, "native import ring allocation failed");
    }

    // Import thunk table (inherited by the child as plain data).
    auto imports = std::make_unique<native::ImportThunkTable>();
    if (has_imports) {
        imports->count = static_cast<std::uint32_t>(req.api_bindings.size());
        for (std::size_t i = 0; i < req.api_bindings.size() &&
                               i < native::kMaxThunkImports; ++i) {
            imports->iat_vas[i] =
                i < req.api_iat_vas.size() ? req.api_iat_vas[i] : 0;
            imports->iat_values[i] = req.api_bindings[i].value;
        }
    }

    native::ChildRunState child_state;
    child_state.ring = ring.get();
    child_state.imports = imports.get();
    child_state.teb_host = teb_guest;

    // ADR-0009: serialize the child's identity-mapping plan as plain data
    // (read COW after the fork). Committed regions carry their protections;
    // the whole range maps PROT_NONE first — the same reservation model the
    // parent's window uses. A space with more committed regions than the
    // plan holds fails the run before any fork (typed, honest).
    native::GuestIdentityMap identity{};
    identity.space_base = space_->base();
    identity.space_size = space_->capacity();
    identity.fd = space_->backing_fd();
    if (identity.fd < 0)
        return fail(GuestFault::Internal,
                    "native guest space has no shared backing (ADR-0009)");
    if (identity.space_base == 0 || identity.space_size == 0 ||
        (identity.space_base & 0xFFFull) != 0 ||
        identity.space_size > (std::uint64_t{1} << 47))
        return fail(GuestFault::InvalidState,
                    "native guest space geometry is not identity-mappable");
    for (const auto& region : space_->list_regions()) {
        if (region.state != RegionState::Committed) continue;
        if (identity.region_count >= native::GuestIdentityMap::kMaxRegions)
            return fail(GuestFault::InvalidState,
                        "guest space exceeds the child identity plan's region budget");
        auto& slot = identity.regions[identity.region_count++];
        slot.offset = region.xbox_va - identity.space_base;
        slot.size = region.size;
        switch (region.protection) {
            case MemProtect::NoAccess:  slot.prot = PROT_NONE; break;
            case MemProtect::ReadOnly:  slot.prot = PROT_READ; break;
            case MemProtect::ReadWrite:
                slot.prot = PROT_READ | PROT_WRITE; break;
            case MemProtect::ReadExecute:
                slot.prot = PROT_READ | PROT_EXEC; break;
            case MemProtect::Full:
                slot.prot = PROT_READ | PROT_WRITE | PROT_EXEC; break;
        }
    }
    child_state.identity = &identity;
    // ADR-0010: the runtime-thread control, published to the child as
    // plain data before the fork. The heartbeat beats the ring page's
    // counter. The wedge injection is TEST-ONLY (XBOX2PC_TEST_WEDGE_
    // RUNTIME): it makes the runtime thread park right after its first
    // beat so the watchdog's detection + SIGKILL + reap budget can be
    // measured end to end.
    child_state.hb_seq = &ring->page()->hb_seq;
    child_state.parent_pid = static_cast<std::uint64_t>(::getpid());
    child_state.wedge_runtime_for_test =
        std::getenv("XBOX2PC_TEST_WEDGE_RUNTIME") != nullptr;

    // Parent-side IAT patch: point every bound import's slot at its
    // thunk (page at the synthetic binding base). Done here so the child
    // never needs write access: .text keeps its loader protection.
    if (has_imports) {
        for (std::size_t i = 0; i < req.api_bindings.size() &&
                               i < native::kMaxThunkImports; ++i) {
            const std::uint64_t iat_va =
                i < req.api_iat_vas.size() ? req.api_iat_vas[i] : 0;
            if (iat_va == 0) continue;
            const std::uint64_t thunk_va =
                native::kThunkPageBase + static_cast<std::uint64_t>(i) * native::kThunkStride;
            const std::uint64_t page = iat_va & ~0xFFFull;
            const auto before = space_->find_containing(iat_va);
            if (!before.ok())
                return fail(GuestFault::InvalidAccess,
                            "native import IAT slot has no containing region");
            const MemProtect original = before.value().protection;
            const bool needs_flip = original != MemProtect::ReadWrite &&
                                    original != MemProtect::Full;
            if (needs_flip) {
                auto flipped = space_->protect_region(page, MemProtect::ReadWrite);
                if (!flipped.ok())
                    return fail(GuestFault::InvalidAccess,
                                "native import IAT page flip failed: " +
                                    flipped.error_string());
            }
            auto slot = space_->translate(iat_va);
            bool written = slot.ok();
            if (written) {
                std::memcpy(slot.value(), &thunk_va, sizeof(thunk_va));
            }
            if (needs_flip) {
                auto restored = space_->protect_region(page, original);
                if (!restored.ok())
                    return fail(GuestFault::Internal,
                                "native import IAT page restore failed: " +
                                    restored.error_string());
            }
            if (!written)
                return fail(GuestFault::InvalidAccess,
                            "native import IAT slot translate failed: " +
                                slot.error_string());
        }
    }

    // Result pipe: the child's final RAX travels as 8 bytes (the ring
    // carries import-call replies; the entry return value has its own
    // documented channel, unchanged from M11.5).
    int result_pipe[2] = {-1, -1};
    if (::pipe(result_pipe) != 0) {
        if (thunk_host != nullptr) ::munmap(thunk_host, 4096);
        return fail(GuestFault::Internal,
                    std::string("native result pipe creation failed: ") + std::strerror(errno));
    }
    const pid_t child = ::fork();
    if (child < 0) {
        const int saved_errno = errno;
        ::close(result_pipe[0]); ::close(result_pipe[1]);
        if (thunk_host != nullptr) ::munmap(thunk_host, 4096);
        return fail(GuestFault::Internal,
                    std::string("native child creation failed: ") + std::strerror(saved_errno));
    }
    if (child == 0) {
        // ── child: everything after here must be async-signal-safe ──
        // ADR-0010: die with the parent (SIGKILL) — armed FIRST, before
        // anything can block, and race-checked against the parent's pid.
        if (!native::child_set_pdeathsig(child_state.parent_pid)) ::_exit(127);
        native::child_install_traps(&child_state);
        // ADR-0009: identity first — the space's memfd at the guest VAs,
        // so guest VA == host VA from here on. MAP_FIXED_NOREPLACE fails
        // the run honestly on any collision (sanitizer shadow, a library).
        if (!native::child_map_guest_identity(*child_state.identity))
            ::_exit(120);
        // ADR-0010: the dedicated runtime thread (the heartbeat; never a
        // guest thread) starts BEFORE the guest entry, so the worker is
        // watchdog-covered for the whole run — including a compute-busy
        // guest that never calls an import again.
        if (!native::child_start_runtime_thread(child_state)) ::_exit(128);
        if (thunk_host != nullptr &&
            !native::child_write_thunks(thunk_host, imports->count))
            ::_exit(122);
        if (teb_guest != 0 && !native::child_install_gs(teb_guest))
            ::_exit(121);
        // IAT slots are already patched parent-side; the child only
        // reads them (and lands on the thunk page's int3).
        std::array<std::uint64_t, 4> arguments{};
        const std::array<cpu::Gpr, 4> argument_registers = {
            cpu::Gpr::Rcx, cpu::Gpr::Rdx, cpu::Gpr::R8, cpu::Gpr::R9};
        for (std::size_t i = 0; i < req.entry_args.size(); ++i)
            arguments[i] = io_cpu.reg(argument_registers[i]);
        // ADR-0009: the entry VA and the guest stack top ARE host
        // addresses in the child (identity) — passed unchanged.
        const std::uint64_t value = native::child_invoke_entry(
            reinterpret_cast<void*>(req.entry_va), req.stack_top_va,
            req.completion_va,
            arguments[0], arguments[1], arguments[2], arguments[3]);
        ::close(result_pipe[0]);
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(&value);
        std::size_t written = 0;
        while (written < sizeof(value)) {
            const auto count = ::write(result_pipe[1], bytes + written, sizeof(value) - written);
            if (count < 0) { if (errno == EINTR) continue; ::_exit(126); }
            if (count == 0) ::_exit(126);
            written += static_cast<std::size_t>(count);
        }
        ::_exit(0);
    }

    ::close(result_pipe[1]);

    // ── parent: serve the ring until the worker exits ────────────────
    // Close the child's view of the parent-side fds? Both sides share the
    // same descriptors after fork — the parent keeps both doorbells open
    // and the child's exit is detected through waitpid, not EPIPE.
    std::uint64_t served = 0;
    bool child_exited = false;
    telemetry::WatchLog watch(req.watch_rvas);
    int status = 0;
    bool was_interrupted = false, hung_runtime = false;

    // ADR-0010: ONE teardown path for every way this run can end — the
    // guest returns, ExitProcess, a fatal fault, an unimplemented trap,
    // external interruption, or the watchdog below. The guard closes the
    // result pipe and unmaps the thunk page exactly once each (until
    // item 3 the interrupted and deadline paths closed the pipe a second
    // time — a blind EBADF close that would have killed a recycled fd;
    // what-broke entry 19), and the ring — eventfds included — dies with
    // its unique_ptr at scope exit.
    struct WorkerTeardown {
        int pipe_fd = -1;
        void* thunk = nullptr;
        std::size_t thunk_bytes = 0;
        ~WorkerTeardown() {
            if (pipe_fd >= 0) ::close(pipe_fd);
            if (thunk != nullptr) ::munmap(thunk, thunk_bytes);
        }
    } teardown;
    teardown.pipe_fd = result_pipe[0];
    teardown.thunk = thunk_host;
    teardown.thunk_bytes = 4096;
    thunk_host = nullptr;

    const auto kill_and_reap = [&]() {
        (void)::kill(child, SIGKILL);
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        child_exited = true;
    };

    // ADR-0010: the heartbeat watchdog — the M11 wall-clock deadline
    // machinery reborn. The worker's DEDICATED runtime thread (never a
    // guest thread) beats the ring page's hb_seq counter every 200 ms;
    // four missed beats (no increase for > 800 ms) mean the RUNTIME is
    // wedged, and the run ends in a SIGKILL + reap. A compute-busy guest
    // is not a hang: its runtime thread keeps beating, so the guest runs
    // until it exits or the host interrupts — the wall-clock deadline
    // that killed busy guests is deleted.
    constexpr auto kBeatPeriod = std::chrono::milliseconds(200);
    constexpr int kMissedBeatsToHung = 4;
    std::uint64_t last_beat = ring->heartbeat_seq();
    auto last_beat_at = std::chrono::steady_clock::now();

    while (!child_exited && !was_interrupted) {
        // Non-blocking reap first (avoids classifying a just-returned
        // child as hung).
        const pid_t waited = ::waitpid(child, &status, WNOHANG);
        if (waited == child) {
            child_exited = true;
            break;
        }
        if (waited < 0 && errno != EINTR) {
            const int wait_errno = errno;
            kill_and_reap();
            return fail(GuestFault::Internal,
                        std::string("native child wait failed: ") +
                            std::strerror(wait_errno));
        }

        // Serve pending ring requests (poll without blocking: the
        // watchdog below must keep checking beats between bursts).
        bool served_any = false;
        while (served < ring_req_seq(ring.get())) {
            native::RequestSlot request{};
            if (!ring->parent_wait_request(&served, request)) break;
            ++result.api_calls;
            native::ReplySlot reply{};
            if (request.call_class ==
                static_cast<std::uint32_t>(native::CallClass::ExitProcess)) {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Ok);
                reply.exit_code = static_cast<std::uint32_t>(request.args[0]);
                ring->parent_reply(served - 1, reply);
                // The child _exits right after the reply; fall through to
                // the reap loop.
                served_any = true;
                break;
            }
            // API_CALL: resolve the binding, plan, dispatch.
            if (request.api_index >= req.api_bindings.size()) {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::UnknownApi);
                ring->parent_reply(served - 1, reply);
                served_any = true;
                continue;
            }
            const auto& binding = req.api_bindings[request.api_index];
            // M12 P0.4 telemetry: the API trace and the watched u32s, at
            // every imported-API call boundary (parent side).
            telemetry::record_api_call(result, binding_identity(binding));
            watch.sample(memory, req.unwind.image_base, result.api_trace.size());
            // M12 P0: --unimplemented=trap|zero. Zero answers 0 and the child
            // continues past the thunk's ret; Trap ends the run with the same
            // typed fault the deterministic backend raises, naming the import.
            if (binding.unimplemented) {
                if (binding.unimplemented_returns_zero) {
                    ++result.unimplemented_calls;
                    if (result.first_unimplemented.empty())
                        result.first_unimplemented = binding_identity(binding);
                    reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Ok);
                    reply.rax = 0;
                    ring->parent_reply(served - 1, reply);
                    served_any = true;
                    continue;
                }
                ring->parent_reply(served - 1,
                                   {static_cast<std::uint32_t>(native::ReplyStatus::Fatal),
                                    0, 0, {0, 0, 0, 0}});
                served_any = true;
                kill_and_reap();
                result.unimplemented_calls = 1;
                result.first_unimplemented = binding_identity(binding);
                return fail(GuestFault::UnimplementedApi,
                            "unimplemented import called: " + result.first_unimplemented);
            }
            // ExitProcess rides the ordinary ApiCall wire; the parent
            // recognizes it by identity and answers with the
            // terminate-after-reply contract instead of dispatching.
            // A real import table spells the module "kernel32.dll" (byte-exact,
            // any case); compare the registry's normalized module name, not
            // the bytes. Until M12 P0 the bytes were compared, ExitProcess
            // from a compiler-built image was dispatched as an ordinary call,
            // and the child resumed into the guest's `for (;;) {}`.
            if (registry::normalize_module_name(binding.library) == "kernel32" &&
                binding.export_name == "ExitProcess") {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Ok);
                reply.exit_code = static_cast<std::uint32_t>(request.args[0]);
                reply.aux[0] = 1;   // terminate-after-reply contract
                ring->parent_reply(served - 1, reply);
                served_any = true;
                continue;
            }
            const auto* descriptor = binding.by_ordinal
                ? registry_.find_ordinal(binding.library, binding.ordinal)
                : registry_.find(binding.library, binding.export_name);
            if (descriptor == nullptr) {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::UnknownApi);
                ring->parent_reply(served - 1, reply);
                served_any = true;
                continue;
            }
            auto plan = plan_for_descriptor(*descriptor);
            if (!plan.ok()) {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Rejected);
                ring->parent_reply(served - 1, reply);
                served_any = true;
                continue;
            }
            // Build a scratch CPU state with the wire args in the ABI
            // register slots and marshal through the SAME bridge used by
            // the deterministic engine (validation + dispatch + return).
            //
            // ADR-0009: the wire args are the child's raw register
            // values, and the child identity-maps the space — a pointer
            // the guest computed (a stack local, a callback address) is
            // already a GUEST VA, and so is a value a runtime API
            // produced. The args pass through unchanged; what-broke
            // entry 12's load-bias translation is deleted with the
            // identity model (its regression test,
            // M12NativeRun.VirtualQueryReceivesGuestStackPointers, now
            // proves identity: the child sends guest VAs or the bridge
            // rejects them).
            std::array<std::uint64_t, 4> call_args = {
                request.args[0], request.args[1], request.args[2], request.args[3]};
            cpu::CpuState call_cpu;
            call_cpu.reset();
            // A valid guest RSP (the request's stack) so return-value
            // marshalling's frame accounting cannot overflow.
            if (req.stack_top_va != 0)
                call_cpu.set_reg(cpu::Gpr::Sp, req.stack_top_va - 0x100);
            call_cpu.set_reg(cpu::Gpr::Rcx, call_args[0]);
            call_cpu.set_reg(cpu::Gpr::Rdx, call_args[1]);
            call_cpu.set_reg(cpu::Gpr::R8, call_args[2]);
            call_cpu.set_reg(cpu::Gpr::R9, call_args[3]);
            const auto dispatched = marshal_and_dispatch(
                call_cpu, memory, registry_, plan.value(), pid_, 0, 64, tid_,
                {}, thread_environment_, {});
            if (!dispatched.ok()) {
                reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Rejected);
                ring->parent_reply(served - 1, reply);
                served_any = true;
                continue;
            }
            const auto& api_res = dispatched.value().api_result;
            if (api_res.raise_guest_exception) {
                // Phase-1 unwind dispatch (same contract as the
                // deterministic backend): search the request's unwind
                // context for a language handler; a hit transfers child
                // control to the handler at the establisher frame.
                if (req.unwind.unwind_image.empty()) {
                    ring->parent_reply(served - 1,
                                       {static_cast<std::uint32_t>(native::ReplyStatus::Fatal),
                                        0, 0, {0, 0, 0, 0}});
                    served_any = true;
                    kill_and_reap();
                    return fail(GuestFault::MarshalFailure,
                                "unhandled guest exception 0x" +
                                    hex32(api_res.exception_code) +
                                    " (no unwind data bound to the request)");
                }
                pe::PeImage unwind_img;
                try {
                    diag::Diagnostics quiet;
                    unwind_img = pe::parse(req.unwind.unwind_image.data(),
                                           req.unwind.unwind_image.size(),
                                           "native-unwind", quiet);
                } catch (const pe::ParseError&) {
                    ring->parent_reply(served - 1,
                                       {static_cast<std::uint32_t>(native::ReplyStatus::Fatal),
                                        0, 0, {0, 0, 0, 0}});
                    served_any = true;
                    kill_and_reap();
                    return fail(GuestFault::MarshalFailure,
                                "unhandled guest exception 0x" +
                                    hex32(api_res.exception_code) +
                                    " (bound unwind image is not parseable)");
                }
                // The faulting RIP for the search: the return address of
                // the RaiseException call site, recovered from the GUEST
                // STACK. ADR-0009: the child's RSP and the return address
                // it reads from the stack ARE guest VAs (identity) — the
                // wire aux words need no rebasing. aux[1] is the import
                // call's return address (the search's faulting RIP),
                // aux[0] is RSP (with the return address already popped
                // by the thunk's pending ret).
                const std::uint64_t guest_rsp_at_call = request.aux[0];
                const std::uint64_t return_va = request.aux[1];
                auto read_stack = [&memory](std::uint64_t va) {
                    auto v = memory.read_u64(va);
                    if (!v.ok()) return std::optional<std::uint64_t>();
                    return std::optional<std::uint64_t>(v.value());
                };
                // The faulting RIP for the search is the RaiseException
                // call site's RETURN address (the guest call pushed it at
                // [RSP] before landing on the thunk); the walked RSP is
                // one slot above it.
                // The .pdata range is end-exclusive; the import call's
                // return address is one PAST the call instruction, so
                // search from the call's last byte (ret_va - 1) to stay
                // inside the covering function.
                auto search = pe::find_exception_handler(
                    unwind_img, req.unwind.unwind_image.data(),
                    req.unwind.unwind_image.size(), req.unwind.image_base,
                    return_va - 1, guest_rsp_at_call, read_stack,
                    unwind_diags_);
                if (!search.has_value() || !search->found) {
                    ring->parent_reply(served - 1,
                                       {static_cast<std::uint32_t>(native::ReplyStatus::Fatal),
                                        0, 0, {0, 0, 0, 0}});
                    served_any = true;
                    kill_and_reap();
                    return fail(GuestFault::MarshalFailure,
                                "unhandled guest exception 0x" +
                                    hex32(api_res.exception_code) +
                                    " (no language handler found)");
                }
                // Handler located: resume the child there. ADR-0009:
                // guest VAs are host addresses in the child (identity) —
                // no bias on the transfer words.
                const std::uint64_t handler_guest_va =
                    req.unwind.image_base + search->handler_rva;
                native::ReplySlot seh{};
                seh.status = static_cast<std::uint32_t>(native::ReplyStatus::GotoHandler);
                seh.aux[1] = handler_guest_va;
                // The handler's RET must land in the establisher frame's
                // CALLER: set RSP past the frame's saved return address
                // so the pop returns to the caller, not back into the
                // excepting function.
                seh.aux[2] = search->establisher_frame + 8;
                ring->parent_reply(served - 1, seh);
                served_any = true;
                continue;
            }
            reply.status = static_cast<std::uint32_t>(native::ReplyStatus::Ok);
            reply.rax = call_cpu.reg(cpu::Gpr::Rax);
            // ADR-0009: no out payload on the wire. The bridge's out
            // writes went through the parent's MAP_SHARED window of the
            // memfd the child identity-maps — the child already sees
            // every byte (what-broke entry 16's reply-slot payload and
            // its 200-byte cap are deleted with the identity model).
            ring->parent_reply(served - 1, reply);
            served_any = true;
        }

        if (child_exited) break;
        if (interrupted.load(std::memory_order_acquire)) {
            // Explicit host-side termination (the interrupted flag is the
            // run path's TerminateProcess): same kill-and-reap path as the
            // watchdog, teardown below.
            was_interrupted = true;
            (void)::kill(child, SIGKILL);
            continue;
        }
        // Heartbeat watchdog (ADR-0010): any hb_seq increase is a beat;
        // none for four beat periods means the worker's runtime is wedged.
        {
            const auto beat = ring->heartbeat_seq();
            const auto now = std::chrono::steady_clock::now();
            if (beat != last_beat) {
                last_beat = beat;
                last_beat_at = now;
            } else if (now - last_beat_at > kBeatPeriod * kMissedBeatsToHung) {
                hung_runtime = true;
                kill_and_reap();
                break;
            }
        }
        if (!served_any) {
            // Nothing pending: wait for a doorbell token or worker exit
            // with a small sleep so the reap path stays live.
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    if (!child_exited) {
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    ring->parent_drain();
    // Read the worker's final RAX (best effort: a killed or crashed worker
    // leaves none — the callers classify by exit status below).
    std::uint64_t return_value = 0;
    bool have_return = false;
    {
        std::uint8_t buf[8];
        std::size_t got = 0;
        while (got < sizeof(buf)) {
            const auto n = ::read(teardown.pipe_fd, buf + got, sizeof(buf) - got);
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (n == 0) break;
            got += static_cast<std::size_t>(n);
        }
        if (got == sizeof(buf)) {
            std::memcpy(&return_value, buf, sizeof(buf));
            have_return = true;
        }
    }

    if (was_interrupted) {
        result.outcome = Outcome::Interrupted;
        return result;
    }
    if (hung_runtime) {
        // The watchdog spent its four-beat grace, then SIGKILLed and
        // reaped the worker — detection plus kill plus reap is asserted
        // under one second by NativeExecutionTest.WatchdogKillsAWedged-
        // RuntimeThreadWithinBudget.
        return fail(GuestFault::BudgetExceeded,
                    "the worker runtime missed 4 heartbeats (200 ms beat period); "
                    "the watchdog killed and reaped the worker");
    }
    // ── classify the worker's exit ───────────────────────────────────────
    if (WIFEXITED(status)) {
        const int code = WEXITSTATUS(status);
        if (code == 0) {
            // Normal return: RAX traveled the result pipe.
            const std::uint64_t value =
                have_return && req.entry_spec.ret != abi::CallSpec::ReturnKind::Void
                    ? return_value : 0;
            io_cpu.set_reg(cpu::Gpr::Rax, value);
            io_cpu.rip = req.completion_va != 0 ? req.completion_va : req.entry_va;
            result.outcome = Outcome::Returned;
            result.return_value = value;
            result.final_rip = io_cpu.rip;
            result.cpu.state = io_cpu;
            return result;
        }
        // ExitProcess path: the exit code is the guest's process code.
        // The ring already observed the ExitProcess call (api_calls>0).
        io_cpu.set_reg(cpu::Gpr::Rax, static_cast<std::uint64_t>(code));
        io_cpu.rip = req.completion_va != 0 ? req.completion_va : req.entry_va;
        result.outcome = Outcome::Returned;
        result.return_value = static_cast<std::uint64_t>(code);
        result.final_rip = io_cpu.rip;
        result.cpu.state = io_cpu;
        return result;
    }
    if (WIFSIGNALED(status)) {
        const int signal = WTERMSIG(status);
        GuestFault fault = GuestFault::Internal;
        if (signal == SIGSEGV || signal == SIGBUS) fault = GuestFault::InvalidAccess;
        else if (signal == SIGILL) fault = GuestFault::InvalidInstruction;
        else if (signal == SIGFPE) fault = GuestFault::DivideError;
        else if (signal == SIGKILL) fault = GuestFault::GuestTerminated;
        return fail(fault, "native guest child terminated by host signal " +
                              std::to_string(signal) +
                              " (host fault address is not a guest VA)");
    }
    return fail(GuestFault::Internal, "native guest child exited in an unclassifiable state");
#else
    return fail(GuestFault::UnsupportedInstruction,
                "native-host execution is currently implemented only for x86-64 Linux GCC/Clang");
#endif
}

Result<std::uint64_t> NativeExecutionBackend::single_step(
    cpu::CpuState& io_cpu, const ExecutionRequest& req) {
    (void)io_cpu; (void)req;
    return Result<std::uint64_t>(RuntimeErrc::PlatformUnsupported,
                                 "native-host execution does not support single-step");
}
}  // namespace xbox2pc::rt::exec
