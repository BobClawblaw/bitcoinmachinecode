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
#include <string.h>
#include <stdio.h>

static inline int bmc_fsync_durable(int fd){
    if (fsync(fd) != 0) return -1;
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
    if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return -1;
#endif
    return 0;
}

static inline int bmc_fsync_dir(const char* dirpath){
    int dfd = open((dirpath && dirpath[0]) ? dirpath : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    int r = bmc_fsync_durable(dfd), e = errno;
    close(dfd);
    if (r != 0){ errno = e; return -1; }
    return 0;
}

static inline int bmc_fsync_parent_dir(const char* path){
    char dir[1024];
    if (!path || !path[0]) return bmc_fsync_dir(".");
    snprintf(dir, sizeof dir, "%s", path);
    char* slash = strrchr(dir, '/');
    if (slash){
        if (slash == dir) slash[1] = 0;
        else *slash = 0;
        return bmc_fsync_dir(dir);
    }
    return bmc_fsync_dir(".");
}

#endif
