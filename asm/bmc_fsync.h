/* bmc_fsync.h -- cross-platform durable fsync helper (H-20).
 *
 * On macOS/Darwin, plain fsync(2) only flushes kernel buffers to the storage
 * device's volatile write cache, not to non-volatile NAND. fcntl(F_FULLFSYNC)
 * issues the full barrier required for power-loss durability (matching Bitcoin
 * Core and SQLite on Darwin), falling back to fsync(2) only when the target
 * filesystem does not support F_FULLFSYNC (e.g., virtual/special filesystems).
 */
#ifndef BMC_FSYNC_H
#define BMC_FSYNC_H

#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

static inline int bmc_fsync_durable(int fd){
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
    if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return -1;
#endif
    return fsync(fd);
}

#endif
