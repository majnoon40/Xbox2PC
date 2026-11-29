# M12 — status

Branch `feature/m12`, based on `main` at `1ce36e0`. Draft pull request:
<https://github.com/majnoon40/Xbox2PC/pull/18> (every commit of the branch is
pushed; nothing is local-only).

Rules for this page: nothing is "done" without an automated test that
passes; "verified in CI" means the job ran on GitHub for the pushed commit
and the result was read back; stubs and partials are labeled as such.

## Where this branch stands

**P0's stop point arrived (tag `m12-p0` on `8cf14b3`), and P1 item 1 is
done.** The plan's week-3 checkpoint — rungs B to G merged with tests,
plus the `census` and `report` commands — is met on this branch, and the
run path was finished in P0: the VirtualQuery layer of entry 12 (entries
15 and 16 with it), so the compiler-built M11 sample runs all thirteen
of its imports and returns 42, asserted in CI. What the checkpoint does
not say, and what is honest to add, is that every rung is still
**blocked**, not passing: the runtime lacks the APIs they call. P1 item
1 (ADR-0009) landed after it: the managed address space is one memfd
mapped MAP_SHARED, the native child identity-maps it at the guest VAs
(guest VA == child host VA), and the three workaround layers that the
load bias forced — the pointer-arg translation (entry 12), the TLS
chain adapt/restore (entry 15), the out-buffer reply payload with its
200-byte cap (entry 16) — are deleted, tests kept. The deterministic
`call [iat]` limit of entry 8 stays open, deliberately left for the P1
benchmark and ADR-0002/0003.

The review of that checkpoint added four ADR-0009 follow-ups, all done
and tested on this branch: guest argument buffers are treated as racing
memory (one validated copy into parent-private memory, used only from the
copy; out buffers written once at the end — the element-wise
handle-array fetch that could observe a torn snapshot is gone, entry
17); the child CLOSES its inherited memfd copy after the identity map;
the memfd is sealed `F_SEAL_SEAL|SHRINK|GROW` — the set
`scripts/memfd_seal_check.c` proves compatible with decommit
hole-punching on this kernel family (`F_SEAL_WRITE` cannot even be
applied beside the parent's writable shared window, EBUSY); and the
preferred-base load path stays exercised in one non-ASan CI job
(`xbox2pc run --space-base 0x140000000` with a no-relocation build of
the M11 sample: 13 imports, exit 42, no relocation applied) while the
sanitizer legs keep using relocated images (entry 13 is a shadow limit,
not a loader limit). The seccomp design page (item 7 seed) records that
`memfd_create`, `ftruncate` and `fallocate` are denied for the child.

Item 2 followed: `scripts/ipc_bench.c` gained the producer axis
(1/2/4/8/16/32 producers, park-only versus spin-then-park reported
separately) and the frame-shaped workload (30,000 small calls per frame
from 4/8 threads, ring versus in-process on identical call patterns,
~2,300× apart), and the machine's core count is printed with every
table. ADR-0002 (one host thread per guest thread, own stack, TEB and
ring slot) and ADR-0003 (two-tier routing; spin-then-park kept, chosen
from the numbers) are written from those measurements — decisions
only, no runtime code in that slice. The first multi-producer ring
draft shared slots and deadlocked above ~30k calls; entry 18 records
it and the per-thread-slot fix that ADR-0002/0003 rest on.

Item 3 followed (ADR-0010, tag `m12-p1-worker`): the forked child is a
managed worker. A DEDICATED runtime thread — never a guest thread,
created with a raw `clone(CLONE_THREAD)` on a private stack outside
the guest space — beats the ring page's heartbeat every 200 ms, and
the parent's serve loop declares the worker hung after four missed
beats and SIGKILLs + reaps it; the measured budget is 801–806 ms on
the test machine, asserted under one second in the test. The kill
policy is runtime liveness, never guest progress: the M11 wall-clock
deadline (which killed compute-busy guests) is deleted, so a busy
guest with a healthy runtime runs until it exits or the host
interrupts it. `PR_SET_PDEATHSIG` makes the worker die with its parent
(no more orphaned spinner after a Ctrl+C), and every way a run can
end — return, ExitProcess, fault, trap kill, interruption, watchdog —
goes through ONE teardown with fd-parity tests on both routes of
explicit termination (entry 19 records the double-close that teardown
unification found and fixed).

## Status per pillar

| Pillar | State | Notes |
| --- | --- | --- |
| P0.1 input policy, asset-policy checker, pre-commit hook | done | asset-policy job green on GitHub |
| P0.1 committed binaries removed | done | tip only; history not rewritten |
| P0.1 third-party register, ADR-0008 | done | project license left to the maintainer |
| CI sanitizers, native flag OFF and ON | done | all four legs green on GitHub for the latest commit |
| Warning-clean | done | 0 warnings in all six gcc configurations and with clang 18.1.8 (Release, native flag ON) on the final tree; 33 of 33 tests in every build |
| P0.4 `xbox2pc run` JSON report on every outcome | done | `tests/m12_run_test.cpp` |
| P0.4 `--unimplemented=strict\|trap\|zero` | done | native backend end to end; deterministic backend at engine level (entry 8) |
| P0.4 `xbox2pc run` on the M11 sample | done | returns 42 on the native backend: 13 of 13 imports resolved and called; `m11-pe-fixtures` job asserts it (entries 12, 15, 16) |
| P0.4 crash telemetry (`crashes.log`, `XBOX2PC_WATCH`, `XBOX2PC_CRASH_SAVE`, `XBOX2PC_STACKS`) | done, bounded | API-boundary sampling; no `.pdata` frame walk yet; one guest thread |
| P0.4 `xbox2pc report` | done | faults by site, unimplemented calls, API histogram |
| P0.2 rung fixtures B–G, `cxxthrow` | done as fixtures; all six **blocked** | built from source and executed in CI against goldens |
| P0.3 `xbox2pc census` | done | first-reach ranking from run reports; weekly triage |
| Byte-identical determinism test | done for run reports | 100 native trap runs identical; rung goldens are deterministic traces |
| README honesty table | done | the M12 table in README.md |
| P1.1 guest memory: ADR-0009, memfd MAP_SHARED, child VA identity | done | prototype measured under plain/ASan/TSan; the three bias-era workaround layers deleted with tests kept |
| P1.1 review follow-ups: copied argument buffers, sealed memfd, child fd close, preferred-base CI leg | done | entry 17 fixed (one validated copy, torn-snapshot window deleted); `scripts/memfd_seal_check.c` proves the seal set; `BridgeTest.HandleArraySurvivesAMutatingSecondThreadDuringCalls`, `GuestSpaceMemfdIsSealedAndDecommitStillPunches`, `IdentityMapChildClosesItsMemfdCopy`; the non-ASan `preferred-base` CI job runs a no-reloc image at 0x140000000 |
| P1.2 ADR-0002/0003 + ipc_bench producer axis and frame workload | done (decisions, no runtime code) | 6-producer × 2-strategy table with park and spin separate; frame workload: ring ~199 ms per 30k-call frame versus in-process ~86 µs (~2,300×); spin-then-park kept (ADR-0003); entry 18 (shared-slot deadlock) fixed in the bench by per-thread slots |
| P1.3 persistent worker (ADR-0010): heartbeat, watchdog, PDEATHSIG, one teardown | done | 200 ms beats from a dedicated runtime thread (raw clone, never a guest thread); hung after 4 missed beats, kill + reap measured 801–806 ms and asserted < 1 s; busy guest NOT killed (the wall-clock deadline is deleted); the worker dies with its parent; fd parity across every termination route |
| P1 items 4–7: per-thread ring slots + async waits, shim tier, unwinding/loader, seccomp | not started | next: item 4 (per-thread ring slots, CreateThread, rung E) on the worker |
| ADR-0002 … ADR-0007 | ADR-0002 and ADR-0003 accepted (design, measured); 0004–0007 not started | |
| P2 descriptor factory, waves 1–5 | not started | |
| P3 graphics providers | not started | no window, no triangle, no GPU run |
| P4 shader translation | not started | |
| P5 x86-64 conformance, proxy title | not started | |
| "What broke" report | in progress | `docs/m12-what-broke.md`, sixteen entries |
| M13 proposal | not started | |

No API and no feature is marked supported by this branch beyond what the
registry already documented before M12.

## Verified on GitHub

Workflow runs exist for every push head of the branch. Read back:

| Commit | Jobs | Result |
| --- | --- | --- |
| `569529c` (first seven commits) | 22 | all green |
| `3f7f96d` (run path) | 22 | 21 green; `Debug · gcc` failed in the pull-request run (`ProcessResumePreservesPreexistingManualSuspension`), passed in the push run: the race of entry 11 |
| `f256b69` (race, ExitProcess, process start) | 22 | all green |
| `a45758b` (rung fixtures) | 24 | all green, including the new `M12 rung fixtures B-G` job |
| `852a4db` (census), `2b20414` (telemetry), `f7eb166` (clang-clean), `0f52eb9`, `b29d153` | 24 | all green |
| `c9a9b6e` (final docs update) | 24 | all green |
| `4299e0d` → `ba86689` (VirtualQuery fix + honest numbers; pushed together, so the workflow ran on the head `ba86689` only) | 24 (push run) + 24 (pull-request run) | all green; the tightened `m11-pe-fixtures` step ran and printed `returned exit 42 \| 13 API calls` |
| `8cf14b3` (m12-p0 tag point) | 24 | all green |
| `005f579` (ADR-0009 + prototype; no runtime code) | 24 | all green |
| `ccda389` (the ADR-0009 migration) | 24 (push) + 24 (pull-request) | all green; the `m11-pe-fixtures` job printed `returned exit 42 \| 13 API calls` through the identity mapping |
| `741626e` (the item-1 pages; tag `m12-p1-memory`) | 24 | all green |
| `aa164b6`/`9b13807` → `08add6d` (the review follow-ups; pushed together, so the workflow ran on the head `08add6d` only) | 26 (push) + 26 (pull-request) | all green with the new `preferred-base` job (13 jobs per run); it printed `loaded AT its preferred base 0x140000000: no relocation applied, 13 API calls, exit 42` |
| `ee6bdc5` (ADR-0002/0003; tag `m12-p1-adr-bench`) | 26 (push) + 26 (pull-request) | all green; workflow runs 565/566 read back from the Actions pages, completed success (13 jobs per run, no `continue-on-error` in the workflow) |
| `099495b` (the commit-count fix on this page; docs only) | 26 (push) + 26 (pull-request) | all green; workflow runs 567/568 read back from the Actions pages, completed success (13 jobs per run) |
| `db2df37` (the item-2 CI read-back record; docs only) | 26 (push) + 26 (pull-request) | all green; workflow runs 569/570 read back through the API, completed success |
| `98e957b` (the managed worker, ADR-0010) | 26 (push) + 26 (pull-request) | all green; workflow runs 571/572 read back through the API, completed success — including the new watchdog/busy/PDEATHSIG/fd-parity tests on every leg that runs native tests |

## Verified locally

gcc 14.2.0 and clang 18.1.8, cmake 3.31.10, Linux x86-64, 2 vCPU;
sanitizer flags as in `.github/workflows/ci.yml`. Clean builds of the
final tree, after the last code change.

| Configuration | Native flag | Tests | Warnings | Sanitizer reports |
| --- | --- | --- | --- | --- |
| Release (gcc) | OFF | 33 of 33 | 0 | not applicable |
| ASan + UBSan (gcc) | OFF | 33 of 33 | 0 | 0 |
| ASan + UBSan (gcc) | ON | 33 of 33 | 0 | 0 |
| TSan (gcc) | OFF | 33 of 33 | 0 | 0 |
| TSan (gcc) | ON | 33 of 33 | 0 | 0 |
| Release (gcc) | ON | 33 of 33 | 0 | not applicable |
| Release (clang 18.1.8) | ON | 33 of 33 | 0 | not applicable |

The M11 freestanding sample returns 42 through the `xbox2pc` binary of
every native-flag-ON build above (gcc and clang), and five consecutive
native runs were checked individually on the final tree (all 42,
byte-identical reports). The clang build needed the conda
toolchain pointed at the host (system sysroot, GNU linker, GCC builtin
headers); with those flags it is warning-clean, and it found two
long-standing unused private fields (`api_reg_`, `space_`) that gcc's
`-Wunused-private-field` does not have; both now carry `[[maybe_unused]]`
and the gcc builds were re-run green on the final tree.

After the ADR-0009 migration the same matrix was re-run on the final
tree: six gcc configurations and clang, 33 of 33 tests, 0 warnings, 0
sanitizer reports each; the sample returns 42 (13 API calls) through
both the gcc- and clang-built binaries; five consecutive native runs
byte-identical. The identity mapping is exercised by every native test
under all four sanitizer legs (the run-path guest range is proven
mappable under plain, ASan and TSan by `scripts/memfd_bench.c`).

After the review follow-ups (copied argument buffers, sealed memfd,
child fd close, --space-base) the same matrix was run again on the final
tree: six gcc configurations and clang 18.1.8 (pointed at the host —
system sysroot, GNU linker, GCC builtin headers), 33 of 33 tests,
0 warnings, 0 sanitizer reports each. The preferred-base path runs
end to end through the gcc-built binary (no-reloc fixture at
0x140000000: returned, exit 42, 13 API calls, no relocation applied);
the M11 freestanding sample still returns 42 through both toolchains.
`scripts/memfd_seal_check.c` was run on the machine and its output is
recorded in ADR-0009 (seals SHRINK|GROW|SEAL keep the decommit punch
green; F_SEAL_WRITE is EBUSY beside the writable window).

After item 3 (the managed worker, ADR-0010) the matrix was run again
on the final tree, on a fresh sandbox whose toolchain is gcc 14.2.0
only (no clang available this time — the CI clang legs cover it, and
they are green): six gcc configurations (Release, ASan+UBSan, TSan ×
native flag OFF/ON), 33 of 33 tests, 0 warnings, 0 sanitizer reports
each. The watchdog's measured budget on this machine: 801, 801, 804 ms
(Release) and 806 ms (ASan+UBSan) from `run()` entry to the reaped
worker, with the four-beat grace asserted on the low end; the
100-run report determinism test is green in every native build. The
compiler-built M11 sample was not re-run locally (no mingw on this
sandbox); its end-to-end assertion runs in CI's `m11-pe-fixtures` job,
which is green on the pushed head.

## Not verified

- **No real-GPU result of any kind.**
- **Rungs pass nowhere**: all six are blocked at a named import.
- **The deterministic backend cannot follow `call [iat]`** (entry 8): every
  compiler-built program runs on the native backend only.
- **Post-fork protection changes are parent-window-only** (ADR-0009,
  documented limit): a ring-served `VirtualProtect` flips the parent's
  window, not the child's identity mapping — the same semantics the
  inherited window had before the migration. Protection servicing in
  the child belongs to the worker model (ADR-0002/0003).
- **A no-reloc image at the default PE base still cannot load under
  ASan** (entry 13, now measured at both ends): the shadow owns
  everything above 2 GiB, so the sanitizer legs keep using relocated
  images; the loader path itself stays green through the non-ASan
  `preferred-base` job and the probe-guarded unit test (which runs
  wherever the build can host 0x140000000 and skips with a stated
  reason under ASan).
- **A torn guest-buffer snapshot is still possible by design** (ADR-0009
  follow-up 1): the marshalling guarantee is one-fetch-per-call into
  parent-private memory, not atomicity — an untrusted child can always
  present bytes that never existed atomically. A true second-GUEST-thread
  test comes with the ADR-0002 host-thread model.

## What remains before the P0 stop point, in order

1. ~~Diagnose `VirtualQuery` in the run path (entry 12) so the sample
   returns 42; tighten the CI step of entry 4.~~ Done: the sample
   returns 42 (entries 12, 15, 16); the `m11-pe-fixtures` step now
   asserts `outcome == returned`, `exit_code == 42`, 13 API calls.
2. Entry 8 (deterministic `call [iat]`) stays documented, not decided;
   the decision belongs to the P1 benchmark and ADR-0002/0003.
3. Rungs: each becomes passing only as its pillar lands (window P2 wave 4,
   files P2 wave 3, threads P1, graphics P3/P4). The goldens move with
   them, one deliberate `--update` at a time.
4. ~~Local sanitizer runs on the final tree; the clang build with the
   project's warning flags.~~ Done (see "Verified locally").
5. The P0 stop-point report: written into the pull request after the
   final push is green on GitHub.

## Commits on this branch

Pushed, in pull request #18:

| Commit | Subject |
| --- | --- |
| `1d941e0` | M12.P0: input policy, asset-policy checker and pre-commit hook |
| `3aae2c7` | M12.P0: remove committed binaries from the tree |
| `72adeb7` | M12.P0: enforce the asset policy in CI |
| `724deee` | M12.P0: third-party register and ADR-0008 |
| `4de257f` | M12.P0: sanitize with the native flag on and off |
| `9328a73` | M12.P0: warning-clean and a handshake for the blocked-dispatch tests |
| `569529c` | M12.P0: M12 status and the what-broke log |
| `25103ee` | M12.P0: `xbox2pc run` reports every outcome, loads the M11 sample, `--unimplemented` |
| `3f7f96d` | M12.P0: status and what-broke after the run path |
| `f256b69` | M12.P0: ExitProcess from a real import table, a started run process, a suspension race |
| `a45758b` | M12.P0: rung fixtures B to G, built from source and executed in CI |
| `852a4db` | M12.P0: `xbox2pc census` with first-reach ranking, and a JSON reader |
| `2b20414` | M12.P0: crash telemetry, `XBOX2PC_WATCH`, `xbox2pc report` |
| `f7eb166` | M12.P0: warning-clean with clang |
| `0f52eb9` | M12.P0: README honesty table, status and what-broke after the third session |
| `b29d153` | M12.P0: correct the commit count on this page |
| `c9a9b6e` | M12.P0: record the final CI outcome |
| `4299e0d` | M12.P0: VirtualQuery through the native run path (pointer args, TLS chain, out buffers across the ring) |
| `ba86689` | M12.P0: honest numbers for the final tree in the README table; real hashes in this page |
| `8cf14b3` | M12.P0: the CI table records how the last two commits were actually verified (tag `m12-p0`) |
| `005f579` | M12.P1: guest-memory ADR-0009 and the memfd identity prototype |
| `ccda389` | M12.P1: guest memory on one memfd, identity-mapped in the child (ADR-0009) |
| `741626e` | M12.P1: the P1 item-1 state on the pages that report it (tag `m12-p1-memory`) |
| `aa164b6` | M12.P1: copied argument buffers, a sealed memfd, and a closed child fd |
| `9b13807` | M12.P1: the preferred-base load path stays tested (one non-ASan CI job) |
| `08add6d` | M12.P1: the review follow-ups on the pages that report them |
| `ee6bdc5` | M12.P1: ADR-0002/0003 from the extended ipc_bench numbers (tag `m12-p1-adr-bench`) |
| `099495b` | M12.P1: correct the commit count on this page |
| `db2df37` | M12.P1: the status page records the item-2 CI read-back |
| `98e957b` | M12.P1: the child becomes a managed worker (ADR-0010) |
| (this commit) | M12.P1: the item-3 pages (tag `m12-p1-worker`) |

Twenty-seven commits through the `m12-p1-adr-bench` tag (`ee6bdc5`),
thirty-one on the branch with the worker and this page fix; the plan asks
for under forty per pull request.
