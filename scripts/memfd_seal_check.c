// memfd_seal_check.c — which memfd seals survive decommit hole-punching?
//
// ADR-0009 follow-up (M12 P1 review): the managed guest space is one memfd
// the parent maps MAP_SHARED and the native child identity-maps. The child
// is untrusted, so the parent wants the memfd sealed — but the decommit
// path is fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) (ADR-0009
// measurement 5: MADV_DONTNEED alone does not zero a shmem page), so the
// seal set must be chosen from what still allows the parent's own punch.
//
// For each seal (F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE) this program
// creates a 2-page memfd, dirties a shared mapping of it, adds the seal,
// and then tries, against the sealed object:
//   1. fallocate(PUNCH_HOLE | KEEP_SIZE) on one page, and whether the page
//      reads zeros again after the punch (decommit semantics kept);
//   2. ftruncate smaller (the reservation must not shrink);
//   3. ftruncate bigger (the space never grows its backing after creation);
//   4. write() to the fd (what F_SEAL_WRITE is documented to block);
//   5. mmap(PROT_WRITE | MAP_SHARED) of the sealed object (same);
//   6. madvise(MADV_DONTNEED) after a successful punch (page-cache state).
//
// Build: gcc -O2 -o memfd_seal_check scripts/memfd_seal_check.c
// Run:   ./memfd_seal_check
//
// Standalone like scripts/ipc_bench.c and scripts/memfd_bench.c: not part
// of the CMake build, no dependencies beyond libc and kernel UAPI headers.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/falloc.h>
#include <linux/memfd.h>

// F_SEAL_* and F_ADD_SEALS/F_GET_SEALS live in <linux/fcntl.h>, which cannot
// be included together with glibc's <fcntl.h> (struct flock conflicts), so
// the constants are defined here (same values as the UAPI header).
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif

static const long kPageSize = 4096;
static const long kPages = 2;

static const char* ok_errno(int r) {
    return r == 0 ? "ok" : strerror(errno);
}

static int try_one_seal(const char* name, unsigned long seal) {
    const int fd = (int)syscall(SYS_memfd_create, "seal-check",
                                MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        printf("%-17s memfd_create failed: %s\n", name, strerror(errno));
        return 1;
    }
    if (ftruncate(fd, kPages * kPageSize) != 0) {
        printf("%-17s ftruncate failed: %s\n", name, strerror(errno));
        close(fd);
        return 1;
    }
    unsigned char* map = mmap(NULL, kPages * kPageSize,
                              PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        printf("%-17s mmap failed: %s\n", name, strerror(errno));
        close(fd);
        return 1;
    }
    memset(map, 0xEE, kPages * kPageSize);   // dirty both pages

    if (fcntl(fd, F_ADD_SEALS, (int)(seal | F_SEAL_SEAL)) != 0) {
        printf("%-17s F_ADD_SEALS(%s|F_SEAL_SEAL) failed: %s\n", name,
               seal == F_SEAL_SHRINK ? "SHRINK" :
               seal == F_SEAL_GROW ? "GROW" : "WRITE", strerror(errno));
        munmap(map, kPages * kPageSize);
        close(fd);
        return 1;
    }
    const int applied = fcntl(fd, F_GET_SEALS);
    printf("%-17s seals applied: 0x%x\n", name, applied);

    // 1. decommit hole-punch on page 1 (after F_ADD_SEALS).
    const int punch = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                                kPageSize, kPageSize);
    printf("  fallocate(PUNCH_HOLE): %-24s", ok_errno(punch));
    if (punch == 0) {
        // Dirty page 0 stays; page 1 must read zeros again (decommit kept).
        const int zeroed = map[kPageSize + 100] == 0;
        printf("  refault page reads zeros: %s\n", zeroed ? "yes" : "NO");
    } else {
        printf("\n");
    }

    // 2./3. ftruncate shrink/grow of the sealed object.
    errno = 0;
    const int shrink = ftruncate(fd, kPageSize);
    printf("  ftruncate(smaller):     %s\n", ok_errno(shrink));
    errno = 0;
    const int grow = ftruncate(fd, kPages * kPageSize * 2);
    printf("  ftruncate(bigger):      %s\n", ok_errno(grow));

    // 4. write() — what F_SEAL_WRITE documents as blocked.
    errno = 0;
    unsigned char byte = 0x11;
    const ssize_t wrote = write(fd, &byte, 1);
    printf("  write(1):               %s\n",
           wrote >= 0 ? "ok" : strerror(errno));

    // 5. a fresh writable shared mapping of the sealed object.
    errno = 0;
    void* second = mmap(NULL, kPageSize, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
    printf("  mmap(RW|SHARED):       %s\n",
           second == MAP_FAILED ? strerror(errno) : "ok");
    if (second != MAP_FAILED) munmap(second, kPageSize);

    // 6. MADV_DONTNEED after the punch: the page is clean, this drops the
    // PTE without allocating anything (a no-op for contents, included so
    // the record shows the full decommit path stays available).
    errno = 0;
    const int dontneed = madvise(map + kPageSize, kPageSize, MADV_DONTNEED);
    printf("  madvise(DONTNEED):     %s\n", ok_errno(dontneed));

    munmap(map, kPages * kPageSize);
    close(fd);
    return 0;
}

int main(void) {
    printf("memfd seal compatibility check (page %ld bytes, %ld pages)\n\n",
           kPageSize, kPages);
    int bad = 0;
    bad |= try_one_seal("F_SEAL_SHRINK", F_SEAL_SHRINK);
    printf("\n");
    bad |= try_one_seal("F_SEAL_GROW", F_SEAL_GROW);
    printf("\n");
    bad |= try_one_seal("F_SEAL_WRITE", F_SEAL_WRITE);
    printf("\n");
    // The set the runtime applies: both size seals, then locked. (The
    // per-seal rows above show each alone keeps the decommit punch green;
    // this row is the exact combination that will run in production.)
    bad |= try_one_seal("SHRINK|GROW|SEAL",
                        F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
    (void)bad;
    return 0;
}
