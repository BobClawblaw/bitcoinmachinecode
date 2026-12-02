/* asm/bmc_csprng.h -- Unified fail-closed OS CSPRNG helper (v0.6.0).
 *
 * Uses OS-native CSPRNG interfaces across all Tier-1 platforms:
 *   - macOS (Darwin): getentropy(2) in <=256-byte chunks
 *   - Linux & Windows (musl/winsys syscall 318 -> BCryptGenRandom): getrandom(2)
 *   - Fallback POSIX: /dev/urandom with O_CLOEXEC and EINTR retry loop
 *
 * Returns 1 on complete fill, 0 on failure (never leaves partial entropy as
 * "success" and never silently falls back to zero).
 */
#ifndef BMC_CSPRNG_H
#define BMC_CSPRNG_H

#include <stddef.h>
#include <errno.h>

#if defined(__APPLE__)
#include <sys/random.h>
#elif defined(__linux__)
#include <sys/random.h>
#include <unistd.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

static inline int bmc_csprng_fill(void* out, size_t len){
    if (len == 0) return 1;
    if (!out) return 0;
    unsigned char* p = (unsigned char*)out;
    size_t got = 0;

#if defined(__APPLE__)
    while (got < len){
        size_t chunk = len - got;
        if (chunk > 256u) chunk = 256u;
        if (getentropy(p + got, chunk) != 0) return 0;
        got += chunk;
    }
    return 1;
#elif defined(__linux__)
    while (got < len){
        ssize_t r = getrandom(p + got, len - got, 0);
        if (r < 0){
            if (errno == EINTR) continue;
            return 0;
        }
        if (r == 0) return 0;
        got += (size_t)r;
    }
    return 1;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    while (got < len){
        ssize_t r = read(fd, p + got, len - got);
        if (r < 0){
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (r == 0){
            close(fd);
            return 0;
        }
        got += (size_t)r;
    }
    close(fd);
    return 1;
#endif
}

#endif /* BMC_CSPRNG_H */
