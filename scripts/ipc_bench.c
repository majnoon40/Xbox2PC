// ipc_bench.c — M11 Phase 5 prerequisite: measure import-call round trips.
// Extended in M12 P1 item 2 (ADR-0002/0003 inputs) with three more
// questions, see the "M12 P1" sections further down:
//   a) producer scaling of the ring at 1..32 producers (guest threads
//      become host threads in the worker model, so each guest thread is
//      a producer on the ring),
//   b) the parent serve loop's wait strategy — park-only versus
//      spin-then-park — reported SEPARATELY at every producer count,
//   c) a frame-shaped workload (tens of thousands of small calls per
//      frame from several threads) on the ring versus an in-process
//      dispatch of the identical call pattern, with the machine's core
//      count recorded in the header (every number only means something
//      against that count).
//
// Two candidate designs for guest->host API dispatch in the native
// execution backend:
//   A) pipe pair: child writes a request, blocks reading the reply;
//      parent reads, dispatches, writes the reply.
//   B) shared-memory ring + eventfd doorbells: child writes a request
//      slot into an mmap'd ring and bumps an eventfd; parent wakes,
//      reads the slot, dispatches, writes the reply slot and bumps the
//      reply eventfd.
//
// The benchmark measures ROUND TRIPS PER SECOND for both, with the same
// 64-byte request/reply payloads both ways, single-threaded ping-pong
// (the exact pattern of a guest import call: block, wake, return).
//
// Build: gcc -O2 -pthread -o ipc_bench scripts/ipc_bench.c
// Run:   ./ipc_bench [rounds]  (default 200000 per design; the M12 P1
//        sections take their own call budgets from the same argument)
// Env:   PRODUCERS="1 2 4 8 16 32"  producer axis override
//        FRAME_PRODUCERS="4 8"      frame-workload thread counts

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQ_SIZE 64
#define RING_SLOTS 64

// ── shared state layout (design B) ────────────────────────────────────────
struct Ring {
    volatile uint64_t req_seq;    // parent publishes consumed seq via reply
    volatile uint64_t rpl_seq;
    uint8_t req[RING_SLOTS][REQ_SIZE];
    uint8_t rpl[RING_SLOTS][REQ_SIZE];
};

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static long cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? n : 1;
}

// eventfd helpers (SYS_eventfd2 for portability inside seccomp-less children)
static int evfd_create(void) {
    return (int)syscall(SYS_eventfd2, 0, 02000000 /* EFD_CLOEXEC */);
}
static void evfd_bump(int fd) {
    uint64_t one = 1;
    ssize_t r = write(fd, &one, sizeof one);
    (void)r;
}
static void evfd_wait(int fd) {
    uint64_t v;
    ssize_t r = read(fd, &v, sizeof v);
    (void)r;
}

// ── design A: pipe ping-pong ──────────────────────────────────────────────
static double bench_pipe(long rounds, long *out_rounds) {
    int req_pipe[2], rpl_pipe[2];
    if (pipe(req_pipe) != 0 || pipe(rpl_pipe) != 0) {
        perror("pipe");
        return -1.0;
    }
    const double t0 = now_sec();
    const pid_t pid = fork();
    if (pid == 0) {
        // child: send request, block for reply
        close(req_pipe[0]);
        close(rpl_pipe[1]);
        uint8_t req[REQ_SIZE], rpl[REQ_SIZE];
        memset(req, 0xAB, sizeof req);
        for (long i = 0; i < rounds; ++i) {
            if (write(req_pipe[1], req, sizeof req) != (ssize_t)sizeof req) _exit(1);
            if (read(rpl_pipe[0], rpl, sizeof rpl) != (ssize_t)sizeof rpl) _exit(1);
        }
        _exit(0);
    }
    close(req_pipe[1]);
    close(rpl_pipe[0]);
    uint8_t req[REQ_SIZE], rpl[REQ_SIZE];
    memset(rpl, 0xCD, sizeof rpl);
    for (long i = 0; i < rounds; ++i) {
        if (read(req_pipe[0], req, sizeof req) != (ssize_t)sizeof req) break;
        if (write(rpl_pipe[1], rpl, sizeof rpl) != (ssize_t)sizeof rpl) break;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    const double t1 = now_sec();
    *out_rounds = rounds;
    (void)status;
    return t1 - t0;
}

// ── design B: shared-memory ring + eventfd doorbells ─────────────────────
static double bench_ring(long rounds, long *out_rounds) {
    struct Ring* ring = mmap(NULL, sizeof(struct Ring),
                             PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ring == MAP_FAILED) {
        perror("mmap");
        return -1.0;
    }
    ring->req_seq = 0;
    ring->rpl_seq = 0;
    int ev_req = evfd_create();
    int ev_rpl = evfd_create();
    if (ev_req < 0 || ev_rpl < 0) {
        perror("eventfd");
        return -1.0;
    }
    const double t0 = now_sec();
    const pid_t pid = fork();
    if (pid == 0) {
        // child: write request slot, bump doorbell, wait for reply
        uint64_t seq = 0;
        uint8_t req[REQ_SIZE];
        memset(req, 0xAB, sizeof req);
        for (long i = 0; i < rounds; ++i) {
            const uint32_t slot = (uint32_t)(seq % RING_SLOTS);
            memcpy((void*)ring->req[slot], req, REQ_SIZE);
            __atomic_store_n(&ring->req_seq, seq + 1, __ATOMIC_RELEASE);
            evfd_bump(ev_req);
            for (;;) {
                const uint64_t done = __atomic_load_n(&ring->rpl_seq, __ATOMIC_ACQUIRE);
                if (done > seq) break;
                evfd_wait(ev_rpl);
            }
            ++seq;
        }
        _exit(0);
    }
    // parent: consume requests, dispatch, publish replies
    uint8_t rpl[REQ_SIZE];
    memset(rpl, 0xCD, sizeof rpl);
    uint64_t handled = 0;
    for (;;) {
        const uint64_t want = handled + 1;
        for (;;) {
            const uint64_t avail = __atomic_load_n(&ring->req_seq, __ATOMIC_ACQUIRE);
            if (avail >= want) break;
            evfd_wait(ev_req);
        }
        if (handled >= (uint64_t)rounds) break;
        const uint32_t slot = (uint32_t)(handled % RING_SLOTS);
        // (dispatch would read ring->req[slot] here)
        memcpy((void*)ring->rpl[slot], rpl, REQ_SIZE);
        ++handled;
        __atomic_store_n(&ring->rpl_seq, handled, __ATOMIC_RELEASE);
        evfd_bump(ev_rpl);
        if (handled >= (uint64_t)rounds) break;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    const double t1 = now_sec();
    *out_rounds = (long)handled;
    (void)status;
    munmap(ring, sizeof(struct Ring));
    close(ev_req);
    close(ev_rpl);
    return t1 - t0;
}

// ── design C: shared-memory ring + eventfd with host-side spin-then-park ──
// Same ring, but the PARENT busy-polls the sequence for a short window
// before parking on the doorbell; the CHILD parks only on the doorbell
// (guest code must block — it cannot spin on the host's scheduler).
static double bench_ring_spin(long rounds, long* out_rounds) {
    struct Ring* ring = mmap(NULL, sizeof(struct Ring),
                             PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ring == MAP_FAILED) {
        perror("mmap");
        return -1.0;
    }
    ring->req_seq = 0;
    ring->rpl_seq = 0;
    int ev_req = evfd_create();
    int ev_rpl = evfd_create();
    if (ev_req < 0 || ev_rpl < 0) {
        perror("eventfd");
        return -1.0;
    }
    const double t0 = now_sec();
    const pid_t pid = fork();
    if (pid == 0) {
        uint64_t seq = 0;
        uint8_t req[REQ_SIZE];
        memset(req, 0xAB, sizeof req);
        for (long i = 0; i < rounds; ++i) {
            const uint32_t slot = (uint32_t)(seq % RING_SLOTS);
            memcpy((void*)ring->req[slot], req, REQ_SIZE);
            __atomic_store_n(&ring->req_seq, seq + 1, __ATOMIC_RELEASE);
            evfd_bump(ev_req);
            for (;;) {
                const uint64_t done = __atomic_load_n(&ring->rpl_seq, __ATOMIC_ACQUIRE);
                if (done > seq) break;
                evfd_wait(ev_rpl);
            }
            ++seq;
        }
        _exit(0);
    }
    uint8_t rpl[REQ_SIZE];
    memset(rpl, 0xCD, sizeof rpl);
    uint64_t handled = 0;
    for (;;) {
        const uint64_t want = handled + 1;
        // Spin-then-park: burn ~20us of CPU before blocking.
        int spins = 0;
        for (;;) {
            const uint64_t avail = __atomic_load_n(&ring->req_seq, __ATOMIC_ACQUIRE);
            if (avail >= want) break;
            if (++spins < 3000) continue;  // ~tens of microseconds
            evfd_wait(ev_req);
            spins = 0;
        }
        if (handled >= (uint64_t)rounds) break;
        const uint32_t slot = (uint32_t)(handled % RING_SLOTS);
        memcpy((void*)ring->rpl[slot], rpl, REQ_SIZE);
        ++handled;
        __atomic_store_n(&ring->rpl_seq, handled, __ATOMIC_RELEASE);
        evfd_bump(ev_rpl);
        if (handled >= (uint64_t)rounds) break;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    const double t1 = now_sec();
    *out_rounds = (long)handled;
    (void)status;
    munmap(ring, sizeof(struct Ring));
    close(ev_req);
    close(ev_rpl);
    return t1 - t0;
}

// ── M12 P1 (ADR-0002/0003): the multi-producer transport and the frame shape ──
//
// Protocol — PER-THREAD SLOTS. Each producer thread owns exactly one
// slot: it writes its request, publishes req_ready[my_slot] (release),
// bumps the (single-reader) request doorbell, and parks on its own reply
// doorbell until rpl_ready[my_slot] turns 1, which it then clears. The
// server scans slots and serves any ready request; when none is ready it
// parks on the request doorbell (single reader, so a token is never
// stolen). A producer never publishes its next request before consuming
// its previous reply, so a slot has at most ONE request in flight and no
// slot is ever shared between producers.
//
// Why per-thread slots and not 64 shared slots with a shared claim
// cursor: the first draft of this benchmark did share the slots, and it
// deadlocked — reproducibly above ~30k calls — because a reply flag is
// per-SLOT, not per-claim: a producer that had not yet been scheduled to
// consume its reply could be raced by the next claim that landed on the
// same slot, whose wait loop consumed the stale flag (and with it the
// reply), leaving the rightful owner asleep forever. A per-claim
// sequence word on the reply would close the steal but the reply BYTES
// can still be overwritten by the slot's next generation before the slow
// owner wakes. One slot per producer deletes the whole generation
// problem, and it is also the shape P1 item 4 (per-thread ring slots)
// proposes for the runtime — so the numbers below measure the design
// that would actually ship.

struct MultiRing {
    volatile uint8_t req_ready[32];     // producer -> server (release)
    volatile uint8_t rpl_ready[32];     // server -> producer (release)
    volatile uint64_t producer_sum;      // checksum witness (child)
    uint8_t req[32][REQ_SIZE];
    uint8_t rpl[32][REQ_SIZE];
};

static struct MultiRing* multi_ring_create(void) {
    struct MultiRing* r = mmap(NULL, sizeof(struct MultiRing),
                                PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (r == MAP_FAILED) return NULL;
    memset((void*)r, 0, sizeof *r);
    return r;
}

static void multi_ring_destroy(struct MultiRing* r) {
    munmap(r, sizeof(struct MultiRing));
}

// The workload's "call": write a 64B request carrying one counter, the
// server computes over it, the 64B reply carries the result. The
// in-process tier-1 baseline of ADR-0003 performs the identical work as
// a plain function call in the calling thread.
static void make_call_request(uint8_t* dst, uint64_t value) {
    memset(dst, 0xAB, REQ_SIZE);
    memcpy(dst, &value, sizeof value);
}
static uint64_t dispatch_call_request(const uint8_t* req) {
    uint64_t v = 0;
    memcpy(&v, req, sizeof v);
    return v + 1;
}

struct ProducerArgs {
    struct MultiRing* ring;
    int slot;               // this producer's own slot index
    int ev_req;             // child -> parent doorbell (this producer bumps)
    int ev_my_reply;        // parent -> THIS producer's reply doorbell
    long calls;
    uint64_t checksum;
};

static void* producer_thread(void* arg) {
    struct ProducerArgs* a = arg;
    for (long i = 0; i < a->calls; ++i) {
        make_call_request(a->ring->req[a->slot], (uint64_t)(i + 1));
        __atomic_store_n(&a->ring->req_ready[a->slot], 1, __ATOMIC_RELEASE);
        evfd_bump(a->ev_req);
        for (;;) {
            if (__atomic_load_n(&a->ring->rpl_ready[a->slot], __ATOMIC_ACQUIRE))
                break;
            evfd_wait(a->ev_my_reply);
        }
        uint64_t reply = 0;
        memcpy(&reply, a->ring->rpl[a->slot], sizeof reply);
        __atomic_store_n(&a->ring->rpl_ready[a->slot], 0, __ATOMIC_RELEASE);
        a->checksum += reply;
    }
    return NULL;
}

enum ServeStrategy { SERVE_PARK, SERVE_SPIN_THEN_PARK };
__attribute__((unused)) static const char* strategy_name(enum ServeStrategy s) {
    return s == SERVE_PARK ? "park" : "spin-then-park";
}

struct ServerArgs {
    struct MultiRing* ring;
    int ev_req;
    const int* ev_rpls;      // per-producer reply doorbells
    int producers;
    uint64_t to_serve;
    enum ServeStrategy strategy;
};

// The parent's serve loop — single-threaded, exactly the native backend's
// parent shape. The strategy only changes the WAIT, never the work.
static void serve_loop(struct ServerArgs* a) {
    uint64_t served = 0;
    int spins = 0;
    while (served < a->to_serve) {
        int served_any = 0;
        for (int i = 0; i < a->producers; ++i) {
            if (__atomic_load_n(&a->ring->req_ready[i], __ATOMIC_ACQUIRE) == 0)
                continue;
            const uint64_t reply = dispatch_call_request(a->ring->req[i]);
            memcpy(a->ring->rpl[i], &reply, sizeof reply);
            __atomic_store_n(&a->ring->req_ready[i], 0, __ATOMIC_RELEASE);
            __atomic_store_n(&a->ring->rpl_ready[i], 1, __ATOMIC_RELEASE);
            evfd_bump(a->ev_rpls[i]);
            ++served;
            served_any = 1;
        }
        if (served >= a->to_serve) break;
        if (served_any) {
            spins = 0;   // work is flowing; stay hot
            continue;
        }
        if (a->strategy == SERVE_PARK) {
            // Park-only: every idle period ends on the doorbell. The
            // request doorbell has ONE reader (this loop), so a token can
            // never be stolen; the flag re-scan after the wake makes
            // correctness independent of the token count.
            evfd_wait(a->ev_req);
        } else {
            // Spin-then-park: burn a bounded window (~tens of
            // microseconds, the same 3000-iteration budget the
            // single-producer spin design uses) before parking.
            if (++spins < 3000) continue;
            evfd_wait(a->ev_req);
            spins = 0;
        }
    }
}

static double bench_multi_producer(int producers, long calls,
                                   enum ServeStrategy strategy,
                                   double* out_seconds, uint64_t* out_sum) {
    struct MultiRing* ring = multi_ring_create();
    if (ring == NULL) return -1.0;
    int ev_req = evfd_create();
    int ev_rpls[32];
    for (int i = 0; i < producers; ++i) {
        ev_rpls[i] = evfd_create();
        if (ev_rpls[i] < 0) return -1.0;
    }
    if (ev_req < 0) return -1.0;

    const long per_producer = calls / producers;
    const long total = per_producer * (long)producers;

    const double t0 = now_sec();
    const pid_t pid = fork();
    if (pid == 0) {
        // Child: the producers are host threads — ADR-0002's shape (one
        // host thread per guest thread, in the worker process). The
        // request doorbell is shared (one reader: the server); each
        // producer waits on its OWN reply doorbell at its OWN slot.
        struct ProducerArgs args[32];
        pthread_t th[32];
        for (int i = 0; i < producers; ++i) {
            args[i].ring = ring;
            args[i].slot = i;
            args[i].ev_req = ev_req;
            args[i].ev_my_reply = ev_rpls[i];
            args[i].calls = per_producer;
            args[i].checksum = 0;
        }
        for (int i = 0; i < producers; ++i)
            if (pthread_create(&th[i], NULL, producer_thread, &args[i]) != 0)
                _exit(150 + i);
        uint64_t sum = 0;
        for (int i = 0; i < producers; ++i) {
            pthread_join(th[i], NULL);
            sum += args[i].checksum;
        }
        __atomic_add_fetch(&ring->producer_sum, sum, __ATOMIC_RELEASE);
        _exit(0);
    }
    struct ServerArgs sa;
    sa.ring = ring;
    sa.ev_req = ev_req;
    sa.ev_rpls = ev_rpls;
    sa.producers = producers;
    sa.to_serve = (uint64_t)total;
    sa.strategy = strategy;
    serve_loop(&sa);

    int status = 0;
    waitpid(pid, &status, 0);
    const double t1 = now_sec();
    *out_sum = __atomic_load_n(&ring->producer_sum, __ATOMIC_ACQUIRE);
    *out_seconds = t1 - t0;
    multi_ring_destroy(ring);
    close(ev_req);
    for (int i = 0; i < producers; ++i) close(ev_rpls[i]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1.0;
    // Every call's reply was consumed by the producer that issued it:
    // each producer sums (j+2) over j = 0..per_producer-1.
    const uint64_t expected = (uint64_t)producers *
        ((uint64_t)per_producer * (per_producer - 1) / 2 +
         2ull * (uint64_t)per_producer);
    if (*out_sum != expected) {
        fprintf(stderr, "checksum mismatch at %d producers: %llu != %llu\n",
                producers, (unsigned long long)*out_sum,
                (unsigned long long)expected);
        return -1.0;
    }
    return *out_seconds > 0 ? (double)total / *out_seconds : -1.0;
}

// ── the frame-shaped workload ────────────────────────────────────────────
// FRAME_CALLS small calls per "frame" from FRAME_PRODUCERS threads. On the
// ring the calls travel to the parent's serve loop; in-process the same
// threads make the identical calls as plain function calls (ADR-0003's
// tier-1 shape). A producer barrier closes each frame, the way a guest
// frame's calls all land inside the frame.
#define FRAME_CALLS 30000
#define FRAMES 20

struct FrameArgs {
    struct MultiRing* ring;      // NULL in the in-process mode
    int slot;                    // this thread's own slot (ring mode)
    int ev_req;                  // shared request doorbell (this thread bumps)
    int ev_my_reply;             // this thread's own reply doorbell
    long calls;                  // this thread's calls per frame
    int frames;
    pthread_barrier_t* barrier;
    int use_ring;
    uint64_t checksum;
};

static void* frame_thread(void* arg) {
    struct FrameArgs* a = arg;
    for (int f = 0; f < a->frames; ++f) {
        for (long i = 0; i < a->calls; ++i) {
            if (a->use_ring) {
                make_call_request(a->ring->req[a->slot], (uint64_t)(i + 1));
                __atomic_store_n(&a->ring->req_ready[a->slot], 1,
                                 __ATOMIC_RELEASE);
                evfd_bump(a->ev_req);
                for (;;) {
                    if (__atomic_load_n(&a->ring->rpl_ready[a->slot],
                                        __ATOMIC_ACQUIRE))
                        break;
                    evfd_wait(a->ev_my_reply);
                }
                uint64_t reply = 0;
                memcpy(&reply, a->ring->rpl[a->slot], sizeof reply);
                __atomic_store_n(&a->ring->rpl_ready[a->slot], 0,
                                 __ATOMIC_RELEASE);
                a->checksum += reply;
            } else {
                uint8_t req[REQ_SIZE];
                make_call_request(req, (uint64_t)(i + 1));
                a->checksum += dispatch_call_request(req);
            }
        }
        pthread_barrier_wait(a->barrier);
    }
    return NULL;
}

static double bench_frame(int producers, int use_ring, enum ServeStrategy strategy,
                          double* out_frame_us, uint64_t* out_sum) {
    struct MultiRing* ring = NULL;
    int ev_req = -1;
    int ev_rpls[32];
    if (use_ring) {
        ring = multi_ring_create();
        if (ring == NULL) return -1.0;
        ev_req = evfd_create();
        if (ev_req < 0) return -1.0;
        for (int i = 0; i < producers; ++i) {
            ev_rpls[i] = evfd_create();
            if (ev_rpls[i] < 0) return -1.0;
        }
    }
    const long calls = FRAME_CALLS / producers;
    const long total_calls = calls * (long)producers * FRAMES;

    const double t0 = now_sec();
    if (use_ring) {
        // Ring mode: producers are pthreads in the forked child; the
        // parent serves (the worker shape of ADR-0002's item-3 design).
        const pid_t pid = fork();
        if (pid == 0) {
            struct FrameArgs fa[32];
            pthread_t th[32];
            pthread_barrier_t bar;
            pthread_barrier_init(&bar, NULL, (unsigned)producers);
            for (int i = 0; i < producers; ++i) {
                fa[i].ring = ring;
                fa[i].slot = i;
                fa[i].ev_req = ev_req;
                fa[i].ev_my_reply = ev_rpls[i];
                fa[i].calls = calls;
                fa[i].frames = FRAMES;
                fa[i].barrier = &bar;
                fa[i].use_ring = 1;
                fa[i].checksum = 0;
            }
            for (int i = 0; i < producers; ++i)
                if (pthread_create(&th[i], NULL, frame_thread, &fa[i]) != 0)
                    _exit(170 + i);
            uint64_t sum = 0;
            for (int i = 0; i < producers; ++i) {
                pthread_join(th[i], NULL);
                sum += fa[i].checksum;
            }
            __atomic_add_fetch(&ring->producer_sum, sum, __ATOMIC_RELEASE);
            pthread_barrier_destroy(&bar);
            _exit(0);
        }
        struct ServerArgs sa;
        sa.ring = ring;
        sa.ev_req = ev_req;
        sa.ev_rpls = ev_rpls;
        sa.producers = producers;
        sa.to_serve = (uint64_t)total_calls;
        sa.strategy = strategy;
        serve_loop(&sa);
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1.0;
        *out_sum = __atomic_load_n(&ring->producer_sum, __ATOMIC_ACQUIRE);
    } else {
        // In-process mode: identical call pattern, plain function calls,
        // everything inside one process — tier-1 dispatch of ADR-0003.
        pthread_barrier_t bar;
        pthread_barrier_init(&bar, NULL, (unsigned)producers);
        struct FrameArgs fa[32];
        pthread_t th[32];
        for (int i = 0; i < producers; ++i) {
            fa[i].ring = NULL;
            fa[i].slot = i;
            fa[i].ev_req = fa[i].ev_my_reply = -1;
            fa[i].calls = calls;
            fa[i].frames = FRAMES;
            fa[i].barrier = &bar;
            fa[i].use_ring = 0;
            fa[i].checksum = 0;
        }
        *out_sum = 0;
        for (int i = 0; i < producers; ++i)
            if (pthread_create(&th[i], NULL, frame_thread, &fa[i]) != 0)
                return -1.0;
        for (int i = 0; i < producers; ++i) {
            pthread_join(th[i], NULL);
            *out_sum += fa[i].checksum;
        }
        pthread_barrier_destroy(&bar);
    }
    const double t1 = now_sec();
    *out_frame_us = (t1 - t0) * 1e6 / FRAMES;
    if (ring != NULL) multi_ring_destroy(ring);
    if (ev_req >= 0) close(ev_req);
    if (use_ring)
        for (int i = 0; i < producers; ++i) close(ev_rpls[i]);
    return (t1 - t0) > 0 ? (double)total_calls / (t1 - t0) : -1.0;
}

// The M12 P1 sections: producer scaling (park and spin separately), then
// the frame workload (ring versus in-process). The producer axis and the
// frame thread counts are overridable through the environment.
static int m12_p1_sections(long rounds) {
    int producers_axis[8];
    int producers_n = 0;
    const char* producers_env = getenv("PRODUCERS");
    if (producers_env != NULL && producers_env[0] != '\0') {
        char* copy = strdup(producers_env);
        for (char* tok = strtok(copy, " ,"); tok != NULL && producers_n < 8;
             tok = strtok(NULL, " ,"))
            producers_axis[producers_n++] = atoi(tok);
        free(copy);
    } else {
        const int defaults[] = {1, 2, 4, 8, 16, 32};
        for (unsigned i = 0; i < sizeof defaults / sizeof defaults[0]; ++i)
            producers_axis[producers_n++] = defaults[i];
    }
    int frame_producers[4];
    int frame_n = 0;
    const char* frame_env = getenv("FRAME_PRODUCERS");
    if (frame_env != NULL && frame_env[0] != '\0') {
        char* copy = strdup(frame_env);
        for (char* tok = strtok(copy, " ,"); tok != NULL && frame_n < 4;
             tok = strtok(NULL, " ,"))
            frame_producers[frame_n++] = atoi(tok);
        free(copy);
    } else {
        frame_producers[frame_n++] = 4;
        frame_producers[frame_n++] = 8;
    }

    printf("\nM12 P1 (ADR-0002/0003) — machine: %ld online core(s)\n\n",
           cpu_count());

    // 1. Producer scaling, park versus spin-then-park reported separately.
    printf("== producer scaling: %ld total calls per cell, "
           "strategies reported separately ==\n", rounds);
    printf("%9s  %22s  %24s\n", "producers",
           "park-only (calls/s)", "spin-then-park (calls/s)");
    for (int i = 0; i < producers_n; ++i) {
        const int p = producers_axis[i];
        double t_park = 0, t_spin = 0;
        uint64_t s_park = 0, s_spin = 0;
        const double cps_park =
            bench_multi_producer(p, rounds, SERVE_PARK, &t_park, &s_park);
        const double cps_spin =
            bench_multi_producer(p, rounds, SERVE_SPIN_THEN_PARK, &t_spin, &s_spin);
        if (cps_park < 0 || cps_spin < 0) return 1;
        printf("%9d  %12.0f  %7.3fs  %12.0f  %7.3fs\n",
               p, cps_park, t_park, cps_spin, t_spin);
    }

    // 2. Frame-shaped workload: ring (both wait strategies) versus
    //    in-process, identical call patterns.
    printf("\n== frame workload: %d small calls per frame from N threads, "
           "%d frames ==\n", FRAME_CALLS, FRAMES);
    printf("%9s  %20s  %20s  %20s  %8s\n", "threads",
           "ring, park (us/f)", "ring, spin (us/f)",
           "in-process (us/f)", "park/inproc");
    for (int i = 0; i < frame_n; ++i) {
        const int p = frame_producers[i];
        double us_park = 0, us_spin = 0, us_inproc = 0;
        uint64_t sum_park = 0, sum_spin = 0, sum_inproc = 0;
        const double cps_park =
            bench_frame(p, 1, SERVE_PARK, &us_park, &sum_park);
        const double cps_spin =
            bench_frame(p, 1, SERVE_SPIN_THEN_PARK, &us_spin, &sum_spin);
        const double cps_inproc =
            bench_frame(p, 0, SERVE_PARK, &us_inproc, &sum_inproc);
        if (cps_park < 0 || cps_spin < 0 || cps_inproc < 0) return 1;
        printf("%9d  %18.1f  %18.1f  %18.1f  %8.1fx\n",
               p, us_park, us_spin, us_inproc, us_park / us_inproc);
    }
    return 0;
}

int main(int argc, char** argv) {
    long rounds = argc > 1 ? strtol(argv[1], NULL, 10) : 200000;
    if (rounds < 1000) rounds = 1000;

    printf("IPC round-trip microbenchmark (%ld rounds each, 64B payload)\n\n", rounds);

    // Warm-up + measurement, twice each; report the best (lowest noise).
    for (int pass = 0; pass < 2; ++pass) {
        long n_pipe = 0, n_ring = 0, n_spin = 0;
        const double dt_pipe = bench_pipe(rounds, &n_pipe);
        const double dt_ring = bench_ring(rounds, &n_ring);
        const double dt_spin = bench_ring_spin(rounds, &n_spin);
        if (dt_pipe < 0 || dt_ring < 0 || dt_spin < 0) return 1;
        printf("pass %d  pipe : %10.0f calls/sec  (%.3f s, %ld round trips)\n",
               pass + 1, (double)n_pipe / dt_pipe, dt_pipe, n_pipe);
        printf("pass %d  ring : %10.0f calls/sec  (%.3f s, %ld round trips)\n",
               pass + 1, (double)n_ring / dt_ring, dt_ring, n_ring);
        printf("pass %d  spin : %10.0f calls/sec  (%.3f s, %ld round trips)\n",
               pass + 1, (double)n_spin / dt_spin, dt_spin, n_spin);
    }

    // The M12 P1 (ADR-0002/0003) sections below run on the same binary.
    return m12_p1_sections(rounds);
}
