# ADR-0010: the persistent worker lifecycle (heartbeat watchdog, PDEATHSIG, one teardown)

- Status: Accepted (implemented in P1 item 3; the tests and numbers are on this branch)
- Date: 2026-11-29
- Context: M12 plan §4.1 (P1 item 3); ADR-0001 (import ring), ADR-0009 (identity
  mapping), ADR-0002/0003 (worker-model decisions, which deferred the worker
  process itself to this ADR); the M11 run path (fork per run, single guest
  thread on the child's main thread, wall-clock deadline)
- Deciders: xbox2pc runtime work

## Context

Until item 3 the forked child was fire-and-forget: the parent served the
ring until waitpid returned, with one safety net — a wall-clock deadline
(the M11 timeout machinery, 5 s in the CLI, 1 s default, 50 ms in the
engine test) that killed the child when the serve loop went quiet. That
deadline killed **compute-busy guests** (a `jmp $` guest was killed at
its deadline; `EnforcesChildExecutionDeadline` asserted exactly that). If
the parent died first, the child was orphaned and spun forever. And the
run's teardown was written out six times over the error paths, with two
of those paths closing the result pipe a second time after the
read-block had already closed it — a blind EBADF close that would have
killed a recycled descriptor (what-broke entry 19).

The plan's §4.1 asks for the child to become a long-lived worker: the
parent stays the sole owner of the API registry, VFS, process model and
handles; the M11 timeout machinery becomes the watchdog.

## Decision

1. **The child is a managed worker with a DEDICATED runtime thread.**
   The worker's runtime thread is created inside the child after the
   identity map and BEFORE the guest entry, with a raw
   `clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|
   CLONE_SYSVSEM)` syscall on a private 64 KiB `mmap`ed stack outside the
   guest space. Not `pthread_create`: the fork may happen in a
   multithreaded parent (the interrupted-run test does exactly that), and
   `pthread_create` after such a fork can deadlock on libc state another
   parent thread held at fork time. The thread body runs nothing libc or
   the sanitizers need (raw `clock_nanosleep`/`pause`/`_exit` syscalls
   and `__atomic` builtins only, and the entry is stripped of sanitizer
   instrumentation with `no_sanitize("address","undefined","thread")` —
   the sanitizers' per-thread state does not exist on a thread they were
   never told about). This thread is the seed of ADR-0002's worker
   runtime; guest threads are item 4.

2. **Heartbeat: 200 ms beats, hung after 4 missed.** The runtime thread
   release-increments the ring page's `hb_seq` counter every 200 ms (the
   first beat immediately at thread start). The parent's serve loop —
   already a ~1 ms poll loop — acquire-loads `hb_seq` on every iteration
   and declares the worker hung when no increase is observed for more
   than 800 ms (four missed beats), then SIGKILLs and reaps it. The kill
   policy is **runtime liveness, never guest progress**: a compute-busy
   guest is not a hang, because its runtime thread keeps beating.

3. **The M11 wall-clock deadline is deleted.** The timeout machinery
   becomes the watchdog; the engine's timeout parameter is gone. A busy
   guest with a healthy runtime runs until it exits or the host
   interrupts it (`interrupted` is the run path's explicit termination
   today). A hung runtime reports the typed
   `GuestFault::BudgetExceeded` with the detail "the worker runtime
   missed 4 heartbeats (200 ms beat period); the watchdog killed and
   reaped the worker" — machine-readable, and free of timestamps so the
   run report stays byte-deterministic.

4. **The kill budget: under one second, measured.** Detection is 800 ms
   by construction; SIGKILL and the blocking reap follow immediately.
   Measured on this branch's test machine (2 vCPU sandbox, kernel 5.10):
   **801, 801, 804 ms** (Release) and **806 ms** (ASan+UBSan) from
   `run()` entry to the reaped worker;
   `NativeExecutionTest.WatchdogKillsAWedgedRuntimeThreadWithinBudget`
   asserts the measured value under 1000 ms (and at least 800 ms, so
   nothing may fire early), recording it in the `watchdog_ms` test
   property. GitHub CI asserts the same budget on every leg.

5. **PR_SET_PDEATHSIG: the worker dies with its parent.** Armed first in
   the child (before anything can block), with SIGKILL — a wedged
   runtime cannot be expected to service a catchable terminate — and
   race-checked: if the parent died between fork and `prctl`, the child
   `_exit`s instead of running guest code. PDEATHSIG fires when the
   parent **thread** that forked dies; every caller forks from a thread
   that lives as long as the run (the CLI's main thread; a test's
   `run()` thread), and `_exit`/`exit_group` in the parent kills all of
   its threads — which is the interruption path too. A Ctrl+C on
   `xbox2pc run` now leaves no orphaned worker behind.

6. **ONE teardown path.** A scope guard owns the result pipe's read end
   and the thunk-page mapping (each closed exactly once — fixing entry
   19's double close), the ring — eventfds included — dies with its
   `unique_ptr`, and one `kill_and_reap` helper serves every way a run
   can end: guest return, ExitProcess (the explicit guest termination
   wire), a fatal fault, an unimplemented-import trap kill, external
   interruption (the host's explicit termination), and the watchdog.
   `TerminateProcess` is not a registered import yet (the registry has
   `ExitProcess` only), so the host-side explicit termination is the
   interrupted flag today; both explicit routes and the watchdog route
   are held to the same fd-parity bar by
   `NativeExecutionTest.WorkerTerminationRoutesLeaveNoFileDescriptorsBehind`
   (engine level, ASan legs run it with `detect_leaks=1`) and
   `M12NativeRun.EveryTerminationRouteLeavesNoFileDescriptorsBehind`
   (CLI level, including the process model entry and the space teardown
   of the full run path).

7. **Test-only wedge injection.** `XBOX2PC_TEST_WEDGE_RUNTIME` (read
   parent-side, carried to the child as plain data) makes the runtime
   thread park forever right after its first beat — exactly a wedged
   runtime under a compute-busy guest, the state the watchdog exists
   for. It is a fault-injection hook in the style of `XBOX2PC_WATCH`
   and is never set by production code; the seccomp design page records
   the runtime thread's syscall needs (`clone`, `clock_nanosleep`, plus
   `pause` only under the injection) for item 7's allowlist.

## Evidence

On this branch (2 vCPU sandbox, Linux 5.10, gcc 14.2.0):

- `NativeExecutionTest.BusyGuestWithAHealthyRuntimeIsNotKilled` — a
  `jmp $` guest survives 1.2 s (past the 800 ms grace) and ends only at
  the host's interruption, with the fork deliberately taken from a
  multithreaded parent.
- `NativeExecutionTest.WatchdogKillsAWedgedRuntimeThreadWithinBudget` —
  the wedged runtime is declared hung after the four-beat grace and
  killed + reaped in the measured 801–806 ms (both bounds asserted).
- `NativeExecutionTest.WorkerDiesWithItsParentPdeathsig` — the helper
  process runs a busy-guest worker from a thread, exits `exit_group`,
  and the worker (published by pid) is verified dead; a worker that
  survived would spin forever and fail the bounded poll.
- Both fd-parity tests above; `M12NativeRun.HundredConsecutiveRuns
  ProduceByteIdenticalReports` still passes — the report gains no
  timing data.
- Local matrix on the final tree: six gcc configurations (Release,
  ASan+UBSan, TSan × native flag OFF/ON), 33 of 33 tests, 0 warnings,
  0 sanitizer reports each. CI runs the same legs plus clang and the
  sample/rung jobs, read back per push head.

## What is NOT decided here

- Worker reuse across runs (one worker per run remains the model; item
  4's guest threads arrive on this worker's runtime).
- Guest threads, per-thread ring slots, `CreateThread` (ADR-0002's
  implementation, item 4) and the shim tier (item 5).
- The seccomp filter itself (item 7); this ADR only records the runtime
  thread's syscall needs for its allowlist.
- Protection servicing in the child (the ADR-0009 documented limit
  stands until the worker model grows it).
