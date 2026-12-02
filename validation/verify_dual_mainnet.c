/* validation/verify_dual_mainnet.c -- Replay real mainnet blocks from bmc's
 * archive through Bitcoin Core v32.1 libbitcoinkernel.so via ks_init(KS_MODE_DUAL).
 *
 * Usage:
 *   verify_dual_mainnet <libbitcoinkernel.so> <bmc_mainnet_dir> <max_blocks>
 *
 * Verifies 0 consensus divergences across real historical Bitcoin mainnet blocks
 * starting from height 0 (genesis). */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include "kernel_shadow.h"

static double now_sec(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char** argv){
    if (argc < 4){
        fprintf(stderr, "Usage: %s <libbitcoinkernel.so> <bmc_mainnet_dir> <max_blocks>\n", argv[0]);
        return 2;
    }
    const char* lib_path = argv[1];
    const char* bmc_dir  = argv[2];
    long max_blocks = atol(argv[3]);

    char ktmp[] = "/tmp/bmc_dual_mainnet_XXXXXX";
    if (!mkdtemp(ktmp)){ perror("mkdtemp"); return 1; }

    if (!ks_init(KS_MODE_DUAL, lib_path, "main", ktmp, 1)){
        ks_stats_t st; ks_get_stats(&st);
        fprintf(stderr, "FAIL: ks_init failed: %s\n", st.last_error);
        return 1;
    }

    char idx_path[640];
    snprintf(idx_path, sizeof idx_path, "%s/index.dat", bmc_dir);
    int ifd = open(idx_path, O_RDONLY);
    if (ifd < 0){ perror(idx_path); ks_shutdown(); return 1; }

    int bfd = -1;
    uint32_t cur_fno = 0xffffffffu;
    size_t bcap = 4u << 20;
    unsigned char* blk = malloc(bcap);
    if (!blk){ close(ifd); ks_shutdown(); return 1; }

    double t0 = now_sec();
    long checked = 0;
    for (long h = 0; h < max_blocks; h++){
        unsigned char rec[48];
        if (pread(ifd, rec, 48, (off_t)h * 48) != 48) break;
        uint32_t fno = 0, dsz = 0;
        uint64_t dpos = 0;
        memcpy(&fno, rec + 32, 4);
        memcpy(&dpos, rec + 36, 8);
        memcpy(&dsz, rec + 44, 4);
        if (dsz < 80) break;
        if (dsz > bcap){
            bcap = dsz;
            unsigned char* nb = realloc(blk, bcap);
            if (!nb){ fprintf(stderr, "OOM\n"); return 1; }
            blk = nb;
        }
        if (bfd < 0 || cur_fno != fno){
            if (bfd >= 0) close(bfd);
            char bpath[640];
            snprintf(bpath, sizeof bpath, "%s/blk%05u.dat", bmc_dir, fno);
            bfd = open(bpath, O_RDONLY);
            if (bfd < 0){ perror(bpath); break; }
            cur_fno = fno;
        }
        if (pread(bfd, blk, dsz, (off_t)(dpos + 8ULL)) != (ssize_t)dsz){
            fprintf(stderr, "short block read at h=%ld\n", h);
            break;
        }
        int ok = ks_check_block(h, blk, dsz, 1);
        if (!ok){
            fprintf(stderr, "FATAL: consensus divergence at height %ld!\n", h);
            ks_shutdown();
            return 1;
        }
        checked++;
        if ((checked % 25000) == 0){
            fprintf(stderr, "  progress: %ld blocks agreed in %.2fs (%.0f blk/s)\n",
                    checked, now_sec() - t0, (double)checked / (now_sec() - t0));
        }
    }

    double elapsed = now_sec() - t0;
    ks_stats_t st; ks_get_stats(&st);
    printf("DUAL_MAINNET_PASS: checked=%llu agreed=%llu divergences=%llu elapsed=%.2fs rate=%.1f blk/s\n",
           (unsigned long long)st.blocks_checked,
           (unsigned long long)st.blocks_agreed,
           (unsigned long long)st.divergences,
           elapsed, elapsed > 0 ? (double)checked / elapsed : 0.0);

    if (bfd >= 0) close(bfd);
    close(ifd);
    free(blk);
    ks_shutdown();

    char rmcmd[512];
    snprintf(rmcmd, sizeof rmcmd, "rm -rf '%s'", ktmp);
    if (system(rmcmd) != 0) {}
    return (st.divergences == 0 && checked == max_blocks) ? 0 : 1;
}
