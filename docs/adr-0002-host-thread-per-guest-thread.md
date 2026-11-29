# ADR-0002: one host thread per guest thread, each with its own stack and TEB

- Status: Accepted (design; the implementation is P1 item 3/4 — not started)
- Date: 2026-11-28
- Context: M12 P1 item 2; ADR-0001 (import ring), ADR-0009 (identity
  mapping); the M11 single-guest-thread run path
- Deciders: xbox2pc runtime work

## Context

The native backend executes a guest image in a forked child on ONE host
thread: the run path allocates one guest stack region in the managed
space, installs one TEB through `ARCH_SET_GS`, and the thunk page traps
import calls onto the ring. ADR-0009 made the child identity-map the
guest space (guest VA == child host VA) and deleted the TLS-chain
adapt/restore — the TEB and its chain stay in **guest form** on both
sides. Everything downstream of the run path is therefore written for
exactly one guest thread: rung E (`samples/rungs/threads.c`) is blocked
at `CreateThread`, and a frame-shaped workload — the motivating shape for
this milestone — issues its calls from several threads.

## Decision

1. **One host thread per guest thread.** A guest thread is a host
   `pthread` inside the (persistent, item-3) worker process — not a
   green thread, not a coroutine. The host scheduler is the scheduler:
   blocking guest calls park the host thread on that thread's reply
   doorbell, exactly as the single-thread run path parks today.
2. **Each guest thread owns its own stack region** inside the managed
   space: reserved and committed through the same AddressSpace
   discipline as the run path's stack, sized by the documented default,
   identity-mapped, so the thread's guest stack addresses work as host
   addresses inside the worker — no translation layer, ever (ADR-0009's
   rule).
3. **Each guest thread owns its own TEB and TLS chain, in guest form.**
   The TEB lives in the guest space, its chain points at guest-form
   TLS slots, and the thread's `ARCH_SET_GS` base is its own TEB. The
   M11 per-thread state (last error, TLS index resolution) is per TEB,
   so per-thread TEBs give correct per-thread behavior with no new
   translation layer.
4. **Each guest thread owns one ring slot and one reply doorbell** —
   the per-thread slot model. This is not a preference: the first
   multi-producer ring draft shared slots between producers and
   deadlocked (what-broke entry 18, measured above ~30k calls) because
   a per-slot reply flag carries no claim identity, so a slow thread's
   reply can be consumed by the next claim that lands on the same slot.
   One slot per thread deletes the claim-generation problem (a thread
   issues its next call only after consuming its previous reply, so its
   slot has at most one request in flight), and it is the shape the
   extended `scripts/ipc_bench.c` measures.
5. Entries, traps and faults stay per-thread: every thread enters
   through the same thunk page (the import index is encoded in the
   trap), each thread's SIGTRAP handler serves that thread's slot, and
   crash telemetry records the faulting thread's registers.

## Evidence

`scripts/ipc_bench.c` (M12 P1 extension, this slice) runs 1/2/4/8/16/32
producer threads — each in the per-thread-slot shape of this ADR —
against the parent's single-threaded serve loop, 200,000 calls per
cell, checksum-verified end to end, on 2 online cores (the full table
is in ADR-0003 and the commit message): the protocol carries
16 and 32 oversubscribed producers to completion where the shared-slot
draft deadlocked, and the scaling/wait-strategy numbers for the serve
loop are in ADR-0003.

## What is NOT decided here

- The persistent worker process, its heartbeat and watchdog (P1 item 3).
- `CreateThread`/thread-creation semantics and rung E's golden (items
  3/4 own the tests; rung E unblocks then, not before).
- Which APIs a thread may serve without crossing the ring (ADR-0003's
  tier-1 table and the shim tier, item 5).
- Deterministic-backend guest threads (the interpreter stays
  single-guest-thread; entry 8's `call [iat]` limit is untouched).
