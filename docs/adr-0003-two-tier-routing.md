# ADR-0003: two-tier call routing, with the wait strategy chosen from the numbers

- Status: Accepted (design; the implementation is P1 items 3–5 — not
  started)
- Date: 2026-11-28
- Context: M12 P1 item 2; ADR-0001 (ring transport, ~143K calls/s on
  the M11 machine), ADR-0002 (host thread per guest thread, per-thread
  ring slots), ADR-0009 (identity mapping)
- Deciders: xbox2pc runtime work

## Context

Today every imported call crosses the ring: the guest traps the thunk,
the request rides a ring slot to the parent, the parent marshals,
dispatches through the M7 registry, and replies. That is the correct
shape for everything the parent owns authoritatively — memory
management, handles, sync objects, process state — but a frame-shaped
guest issues tens of thousands of small calls per frame from several
threads. Whether that volume can ride the ring at all, and what the
parent's serve loop should do while waiting, are measured questions,
and this ADR answers them from the extended `scripts/ipc_bench.c` only
(no number below is a guess or a carry-over from another machine).

## Measurements

`gcc -O2 -pthread scripts/ipc_bench.c`, 2 online cores, Linux 5.10.134,
200,000 calls per scaling cell, checksum-verified; frame cells are
30,000 small calls per frame from N threads across 20 frames. The
multi-producer transport is the per-thread-slot protocol of ADR-0002
(one slot and one reply doorbell per thread, single parent serve
thread). The producer threads are pthreads in a forked child — the
worker shape.

**1. Producer scaling, park-only versus spin-then-park reported
separately** (calls/s; the two strategies are the parent serve loop's
wait discipline and differ in nothing else):

| producers | park-only | spin-then-park |
| --- | --- | --- |
| 1 | 73,815 | 463,901 |
| 2 | 433,058 | 1,175,453 |
| 4 | 504,250 | 725,033 |
| 8 | 361,760 | 190,858 |
| 16 | 179,773 | 175,963 |
| 32 | 171,688 | 177,715 |

Reading: up to producer counts near the core count (1–4 on 2 cores),
spin-then-park is 1.4–6.3× park-only, peaking where back-to-back calls
avoid the doorbell entirely. Under heavy oversubscription (8–32
producers on 2 cores) the two converge to ~170–360K calls/s — spinning
burns the cores the producers need — and park-only briefly wins at 8.

**2. Frame-shaped workload, ring versus in-process on identical call
patterns** (microseconds per frame; the identical 64-byte request and
reply bytes, one small computation per call; in-process is a plain
function call in the calling thread):

| threads | ring, park (µs/frame) | ring, spin (µs/frame) | in-process (µs/frame) |
| --- | --- | --- | --- |
| 4 | 199,003 | 175,731 | 86.3 |
| 8 | 191,008 | 189,405 | 78.3 |

Reading: a ring call costs ~6.6 µs while the identical in-process call
costs ~2.9 ns — a factor of ~2,300–2,400. A 30,000-call frame through
the ring costs ~200 ms: twelve 16.6 ms frame budgets. Through the ring,
a 60 fps frame can afford roughly 2,500 calls; frame-shaped volumes of
small calls cannot ride the ring, period.

## Decision (from the numbers above only)

1. **Two tiers.** Tier 2 — today's ring to the parent, on per-thread
   slots (ADR-0002) — stays the route for every stateful or
   authoritative call: memory management, handles, sync, process and
   thread lifecycle, everything the parent owns. Tier 1 — in-process
   dispatch inside the worker, through the shim tier (P1 item 5) — is
   created for the hot stateless leaf subset: last-error, TLS slot
   get/set, pure getters, and leaves the hotness census ranks there
   (`xbox2pc census` first-reach ranking; the tier-1 table is populated
   from that census when the shim lands, not guessed now).
   The 2,300× ratio is not a tuning matter; it is the transport cost,
   and the frame workload is the shape the milestone exists to serve.
2. **The serve loop keeps spin-then-park** (the bounded ~3,000-iteration
   window ADR-0001 already uses, ~tens of microseconds): it wins or
   ties park-only everywhere that matters — 1.4–6.3× up to the core
   count, a tie under oversubscription, and it wins the frame shape at
   both 4 threads (175.7 vs 199.0 ms/frame) and 8 (189.4 vs 191.0).
   Park-only's one win (8 scaling producers) is inside the region where
   the two converge and the frame shape disagrees with the scaling cell.
   This is the park strategy choice the M12 plan reserved for this
   benchmark.
3. **No per-tier duplication of semantics.** A tier-1 implementation
   must produce the same observable result as the tier-2 dispatch of
   the same API; where that cannot be guaranteed statelessly, the API
   stays tier 2 regardless of hotness.

## Honest limits

- Every number above is from one 2-core machine; the absolute values
  will not transfer, and the decision's margin at 1–4 producers comes
  from exactly this machine. The frame-vs-in-process ratio (~2,300×)
  is dominated by doorbell crossings and context switches and should
  transfer in order of magnitude, but the census re-run on the target
  hardware will re-rank the tier-1 table.
- The in-process baseline pays no validation; tier-1 implementations
  still validate their arguments. The measured ratio is the transport
  cost, not the total cost of a real API.
- The producer threads are cooperative (one request in flight each);
  a guest that floods async waits (item 4's async-wait work) changes
  the concurrency shape and will be re-measured then.

## What is NOT decided here

- The shim tier's ABI mechanics and its API table (P1 item 5).
- The persistent worker, heartbeat and watchdog (item 3).
- Per-thread slot sizing and async wait completion (item 4).
