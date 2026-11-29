# Seccomp sandbox for the native child — design notes (P1 item 7, not started)

Status: **design seed**. The filter itself is P1 item 7 of the M12 plan and
is not implemented on this branch; nothing in this page is shipped code.
What this page records now are the decisions that later P1 slices have
already committed to (ADR-0009's memfd model and the M12 P1 review), so
item 7 lands against a fixed target instead of re-litigating them.

## Threat model

The native child executes guest code natively on the host CPU. It is
**untrusted**: a malicious or corrupted title runs arbitrary instructions
inside it. The child therefore runs under a seccomp filter whose default
is deny — the guest may fault the child (contained), but must not be able
to name host resources it was not given.

What the child legitimately needs (the current run path):

- its share of the guest address space (the identity-mapped memfd window
  at the guest VAs; `mmap`/`mprotect` are applied by the runtime before
  the guest starts, and the guest's own `VirtualAlloc`-class calls are
  served by the PARENT through the ring, never by the child itself),
- the import-call ring (shared pages + two eventfd doorbells) and the
  result pipe,
- crash telemetry paths (`write`, `sigaction`, `sigaltstack`),
- `_exit` and the completion sentinel,
- the worker's DEDICATED runtime thread (ADR-0010, P1 item 3): created
  with a raw `clone(CLONE_THREAD)` after the identity map, on a private
  `mmap`ed stack outside the guest space; the thread beats the ring
  page's heartbeat with `clock_nanosleep` between beats. The filter's
  allowlist must therefore admit `clone` (runtime thread creation only —
  the thread is started before guest entry and guest code never gets a
  clone of its own through the filter) and `clock_nanosleep` for the
  runtime thread, plus `pause` while the wedge fault injection is armed
  in tests (`XBOX2PC_TEST_WEDGE_RUNTIME`, never in production runs).

## Syscalls denied for the child — recorded decisions

1. **`memfd_create` is denied.** The child has no business creating
   anonymous shared-memory objects; nothing in the guest-visible API
   surface creates one, and a child-created memfd would be shared with
   nobody but could be used to park payload outside the address space
   the parent validates.
2. **`ftruncate` is denied.** The child holds **no descriptor to the
   guest memory after `child_map_guest_identity`** (ADR-0009 follow-up,
   M12 P1 review: the child closes its inherited memfd copy once the
   identity mapping exists — `mmap` keeps its own reference to the
   object, so the mapping survives, but the child cannot name the object
   anymore). `ftruncate` is therefore unreachable-by-design for the
   guest space; denying it outright closes the same door for any other
   descriptor the child might somehow hold.
3. **`fallocate` is denied.** Same reasoning, plus: the guest space's
   decommit path is `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` on the
   memfd (ADR-0009 measurement 5), and that path is **parent-only** —
   a guest-driven hole-punch could free another guest thread's memory
   under it. The memfd is sealed `F_SEAL_SEAL | F_SEAL_SHRINK |
   F_SEAL_GROW` (the decommit-compatible set proven by
   `scripts/memfd_seal_check.c`), which locks the object's size; the
   seccomp denial removes the syscall path entirely.

Denying these three is defense in depth: the fd-close (item 1 above)
already makes them unnameable for the guest space; the filter makes the
syscall shape fail closed even for a future fd leak.

## Open questions for item 7 (deliberately undecided here)

- The exact BPF program shape (a static allowlist compiled at build time
  vs. libseccomp), and how it is installed in the child (after the
  identity map, before guest entry).
- Whether `mmap`/`mprotect` are denied outright (the child never needs
  them once the identity map exists — the current run path applies all
  protections before guest entry) or narrowed to `PROT_NONE`/wx changes
  within the guest range for the ADR-0002/0003 worker model.
- Doorbell (`eventfd`) read/write shapes under a size-restricted filter.
- The escape tests: the filter's own test must attempt each denied
  syscall from inside the child and assert the typed failure.

## What this page is not

Not an implementation, not a claim of containment. Until item 7 lands
with its filter and escape tests, the child runs unsandboxed and every
honest status page in this repository says so.
