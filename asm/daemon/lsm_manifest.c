/* daemon/lsm_manifest.c -- see lsm_manifest.h. */
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include "lsm_manifest.h"
#include "../bmc_fsync.h"
#include "../bmc_crc32c.h"
#define MAGIC_MANIFEST  0x4E414D55u
#define MAGIC_MANIFEST2 0x324E4D55u
#define MAGIC_MAN_CRC3  0x43524333u
#define MAGIC_RUN_CRC4  0x43524334u

static int read_raw(const char* path, unsigned char** ents, uint64_t* n, uint64_t* live){
    FILE* f = fopen(path, "rb");
    if (!f) return -1;
    unsigned char h[20];
    if (fread(h, 1, 12, f) != 12){ fclose(f); return -1; }
    uint32_t magic; memcpy(&magic, h, 4);
    memcpy(n, h + 4, 8);
    *live = ~0ULL;
    size_t hl = 12;
    if (magic == MAGIC_MANIFEST2){
        if (fread(h + 12, 1, 8, f) != 8){ fclose(f); return -1; }
        memcpy(live, h + 12, 8);
        hl = 20;
    } else if (magic != MAGIC_MANIFEST){ fclose(f); return -1; }
    if (*n > (1u << 20)){ fclose(f); return -1; }
    *ents = malloc((size_t)(*n * 16) + 16);
    if (!*ents){ fclose(f); return -1; }
    if (*n && fread(*ents, 16, (size_t)*n, f) != *n){ free(*ents); *ents = 0; fclose(f); return -1; }
    /* Optional 8-byte CRC32C trailer ("CRC3" + u32 crc). Present on all
     * manifests published by lsm_manifest_publish; if any trailing bytes exist
     * they must be a valid CRC3 trailer. */
    unsigned char tr[9];
    size_t trn = fread(tr, 1, sizeof tr, f);
    fclose(f);
    if (trn != 0){
        if (trn != 8){ free(*ents); *ents = 0; return -1; }
        uint32_t tmagic = 0, want_crc = 0;
        memcpy(&tmagic, tr, 4);
        memcpy(&want_crc, tr + 4, 4);
        uint32_t crc = bmc_crc32c(h, hl);
        if (*n) crc = bmc_crc32c_update(crc, *ents, (size_t)(*n * 16));
        if (tmagic != MAGIC_MAN_CRC3 || crc != want_crc){
            free(*ents); *ents = 0; return -1;
        }
    }
    return 0;
}
/* formal/parsers F7 (2026-10-23): next_gen / next_run_no are 1 + the largest
 * gen / run number in the manifest, so an entry of 2^64 - 1 has no successor:
 * `g + 1` wrapped to 0 and left the counter below it, and the next flush could
 * write a run no newer than an existing one -- breaking the newest-wins order
 * the lookups and the compaction tie-break rely on. Saturating cannot help
 * (UINT64_MAX is not greater than an entry of UINT64_MAX), so such a manifest
 * is refused as corrupt: nothing this node writes comes near 2^64 runs. The
 * boot reader (bitcoin_utxo_lsm.asm .rl_mscan) refuses it the same way, and a
 * refused manifest halts the boot (UTX-6). 1 = every entry has a successor. */
static int ents_have_successor(const unsigned char* e, uint64_t n){
    for (uint64_t i = 0; i < n; i++){
        uint64_t g, r; memcpy(&g, e + i*16, 8); memcpy(&r, e + i*16 + 8, 8);
        if (g == UINT64_MAX || r == UINT64_MAX) return 0;
    }
    return 1;
}
static void advance_counters(struct lsm_state* lst){
    const unsigned char* e = (const unsigned char*)lst->manifest_buf;
    for (uint64_t i = 0; i < lst->manifest_n; i++){
        uint64_t g, r; memcpy(&g, e + i*16, 8); memcpy(&r, e + i*16 + 8, 8);
        if (g + 1 > lst->next_gen)    lst->next_gen    = g + 1;
        if (r + 1 > lst->next_run_no) lst->next_run_no = r + 1;
    }
}
int lsm_manifest_read_file(const char* path, struct lsm_state* lst, uint64_t* persisted_live){
    unsigned char* ents; uint64_t n, live;
    if (read_raw(path, &ents, &n, &live) != 0) return -1;
    if (n > lst->manifest_cap){ free(ents); return -1; }
    if (!ents_have_successor(ents, n)){ free(ents); return -1; }   /* F7 */
    memcpy(lst->manifest_buf, ents, (size_t)n * 16);
    free(ents);
    lst->manifest_n = n;
    if (persisted_live) *persisted_live = live;
    advance_counters(lst);
    return 0;
}
int lsm_manifest_read(struct lsm_state* lst, uint64_t* persisted_live){
    return lsm_manifest_read_file(LSM_MANIFEST_FILE, lst, persisted_live);
}
uint64_t lsm_manifest_persisted_live_file(const char* path){
    FILE* f = fopen(path, "rb");
    if (!f) return ~0ULL;
    unsigned char h[20]; size_t got = fread(h, 1, 20, f); fclose(f);
    if (got != 20) return ~0ULL;
    uint32_t magic; memcpy(&magic, h, 4);
    if (magic != MAGIC_MANIFEST2) return ~0ULL;
    uint64_t live; memcpy(&live, h + 12, 8); return live;
}
uint64_t lsm_manifest_persisted_live(void){ return lsm_manifest_persisted_live_file(LSM_MANIFEST_FILE); }

int lsm_dir_sync(void){
    return bmc_fsync_dir(".");
}

int lsm_manifest_publish(const struct lsm_state* lst, uint64_t persisted_live){
    /* STO-W (formal/storage, 2026-10-23): the run files this manifest names
     * were created since the last directory fsync (the flush writer's run, a
     * merge child's output). POSIX orders nothing between two name ops of a
     * directory: without this fsync a power loss could keep the rename below
     * and lose a run's create, and the manifest would name a missing run
     * (ext4 commits its journal in order, so the deployment never sees it).
     * One fsync per publish covers every run created before it. A failure
     * publishes nothing: the old manifest stays, the new runs are orphans. */
    if (lsm_dir_sync() != 0) return -1;
    int fd = open(LSM_MANIFEST_PUB, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    unsigned char h[20]; size_t hl;
    uint32_t magic = persisted_live == ~0ULL ? MAGIC_MANIFEST : MAGIC_MANIFEST2;
    memcpy(h, &magic, 4); memcpy(h + 4, &lst->manifest_n, 8);
    if (persisted_live == ~0ULL) hl = 12; else { memcpy(h + 12, &persisted_live, 8); hl = 20; }
    size_t el = (size_t)lst->manifest_n * 16;
    uint32_t crc = bmc_crc32c(h, hl);
    if (el) crc = bmc_crc32c_update(crc, lst->manifest_buf, el);
    unsigned char tr[8];
    uint32_t tmagic = MAGIC_MAN_CRC3;
    memcpy(tr, &tmagic, 4);
    memcpy(tr + 4, &crc, 4);
    if (write(fd, h, hl) != (ssize_t)hl || (el && write(fd, lst->manifest_buf, el) != (ssize_t)el) ||
        write(fd, tr, 8) != 8 || bmc_fsync_durable(fd) != 0){
        close(fd); unlink(LSM_MANIFEST_PUB); return -1;
    }
    close(fd);
    if (rename(LSM_MANIFEST_PUB, LSM_MANIFEST_FILE) != 0){ unlink(LSM_MANIFEST_PUB); return -1; }
    /* STO-D (formal/storage, 2026-10-23): this result was ignored. The rename
     * is done -- the next process reads the new manifest -- but without the
     * directory fsync it may not survive a power loss, and the callers' next
     * steps (retiring the WAL generation, unlinking a merge's inputs) are
     * safe only once it does. 1 says so; the caller keeps the state those
     * steps would discard (redo work on the next boot, not a loss). */
    if (lsm_dir_sync() != 0) return 1;
    return 0;
}

static int in_list(const unsigned char* ents, uint64_t n, uint64_t run_no){
    for (uint64_t i = 0; i < n; i++){ uint64_t r; memcpy(&r, ents + i*16 + 8, 8); if (r == run_no) return 1; }
    return 0;
}
static int in_inputs(const uint64_t* inputs, int k, uint64_t run_no){
    for (int i = 0; i < k; i++) if (inputs[i] == run_no) return 1;
    return 0;
}
int lsm_manifest_adopt_child(struct lsm_state* lst, const uint64_t* inputs, int k,
                             int is_full, uint64_t base_at_fork, uint64_t* new_persisted){
    unsigned char* c; uint64_t cn, cbase;
    if (read_raw(LSM_MANIFEST_CHILD, &c, &cn, &cbase) != 0) return -1;
    if (cn < 1){ free(c); return -1; }
    if (!ents_have_successor(c, cn)){ free(c); return -1; }          /* F7: before anything is published */
    const unsigned char* cur = (const unsigned char*)lst->manifest_buf;
    /* the child's manifest = [merged] + the non-input runs it saw at fork:
     * the merged run is the one child entry we do not know; every other
     * entry must be ours, and none may be an input. (Leveled: the merged
     * run sits wherever the batch began, not necessarily at index 0.) */
    int unknown = 0, bad = 0; uint64_t merged = 0;
    for (uint64_t i = 0; i < cn && !bad; i++){
        uint64_t r; memcpy(&r, c + i*16 + 8, 8);
        if (in_inputs(inputs, k, r)) bad = 1;
        else if (!in_list(cur, lst->manifest_n, r)){ unknown++; merged = r; }
    }
    if (unknown != 1) bad = 1;
    (void)merged;
    for (int i = 0; i < k && !bad; i++) if (!in_list(cur, lst->manifest_n, inputs[i])) bad = 1;
    if (bad){ free(c); return -1; }
    /* union: child's list, then whatever we flushed since fork (in our order) */
    uint64_t total = cn;
    for (uint64_t i = 0; i < lst->manifest_n; i++){
        uint64_t r; memcpy(&r, cur + i*16 + 8, 8);
        if (!in_inputs(inputs, k, r) && !in_list(c, cn, r)) total++;
    }
    if (total > lst->manifest_cap){ free(c); return -1; }
    unsigned char* nb = malloc((size_t)total * 16);
    if (!nb){ free(c); return -1; }
    memcpy(nb, c, (size_t)cn * 16);
    uint64_t w = cn;
    for (uint64_t i = 0; i < lst->manifest_n; i++){
        uint64_t r; memcpy(&r, cur + i*16 + 8, 8);
        if (!in_inputs(inputs, k, r) && !in_list(c, cn, r)){ memcpy(nb + w*16, cur + i*16, 16); w++; }
    }
    /* live count. Flushes persist the running counter (runs-only at that
     * instant), so the on-disk base moved by exactly the net ops flushed
     * since fork. A full merge re-derived the merged runs' exact count
     * (cbase); a partial merge is count-neutral. */
    uint64_t base_now = lsm_manifest_persisted_live();
    uint64_t nbase; uint64_t heal = 0;
    if (!is_full) nbase = base_now;
    else if (cbase != ~0ULL && base_now != ~0ULL && base_at_fork != ~0ULL){
        nbase = cbase + (base_now - base_at_fork);
        heal  = cbase - base_at_fork;
    } else nbase = ~0ULL;                       /* unknown: OLD header, reload recounts */
    /* ---- UTX-5 (audit 2026-09-03): PUBLISH FIRST, COMMIT TO MEMORY ONLY
     * ON SUCCESS ----
     *
     * This used to commit to memory, then publish, with a comment claiming a
     * publish failure was "harmless: inputs still exist". It was not. Once
     * lst->manifest_n named the child's merged run M and no longer named the
     * inputs, a failed publish (ENOSPC or EIO on the .pub file -- plausible
     * precisely here, right after a compaction temporarily doubled disk
     * usage) left memory pointing at M while the caller, daemon/utxo_live.c's
     * compact_adopt, unlinked M on the non-zero return. Every lookup through
     * M then failed, and the next mac_flush published the in-memory manifest
     * -- naming a deleted run and dropping the still-present inputs as
     * orphans. Reload fails on the next boot and recovery means hand-editing
     * the manifest.
     *
     * Publishing from a temporary view of the state inverts that: on failure
     * nothing in memory ever referenced M, so the caller's unlink is correct
     * and the store is exactly as it was before the adopt. The temporary
     * copies the whole struct so publish sees identical values for every
     * field it reads; only manifest_buf/manifest_n differ. */
    struct lsm_state pubview = *lst;
    pubview.manifest_buf = nb;
    pubview.manifest_n   = total;
    int pr = lsm_manifest_publish(&pubview, nbase);
    if (pr < 0){ free(nb); free(c); return -1; }
    /* On disk (pr = 1: renamed, its durability unknown -- the file names the
     * merged run either way, so memory must too). Only now may memory name
     * the merged run. */
    memcpy(lst->manifest_buf, nb, (size_t)total * 16);
    lst->manifest_n = total;
    lst->total_live += heal;
    advance_counters(lst);
    free(nb); free(c);
    unlink(LSM_MANIFEST_CHILD);
    if (new_persisted) *new_persisted = nbase;
    return pr;
}

int lsm_manifest_sweep_orphans(const struct lsm_state* lst){
    unsigned char* e; uint64_t n, live;
    if (access(LSM_MANIFEST_FILE, F_OK) != 0) return 0;      /* fresh store: nothing published yet, nothing to sweep */
    if (read_raw(LSM_MANIFEST_FILE, &e, &n, &live) != 0) return -1;
    int same = (n == lst->manifest_n) && (n == 0 || memcmp(e, lst->manifest_buf, (size_t)n * 16) == 0);
    free(e);
    if (!same) return -1;
    /* STO-W (formal/storage, 2026-10-23): the manifest this sweep trusts is
     * the one a previous process renamed into place, perhaps without a
     * directory fsync that succeeded (it was SIGKILLed first, or the fsync
     * failed). POSIX may keep the unlinks below and lose that rename, and the
     * older manifest would come back naming runs this sweep deleted. The
     * rename durable first; if that fails, sweep nothing (the orphans only
     * cost disk space until a boot whose fsync works). */
    if (lsm_dir_sync() != 0) return -2;
    int gone = 0;
    if (unlink(LSM_MANIFEST_CHILD) == 0) gone++;
    if (unlink(LSM_MANIFEST_PUB) == 0) gone++;
    DIR* d = opendir(".");
    if (!d) return gone;
    struct dirent* de;
    while ((de = readdir(d))){
        unsigned run; char tail;
        if (sscanf(de->d_name, "utxo_run_%06u.dat%c", &run, &tail) != 1) continue;
        if (strlen(de->d_name) != strlen("utxo_run_000000.dat")) continue;
        if (in_list((const unsigned char*)lst->manifest_buf, lst->manifest_n, run)) continue;
        if (unlink(de->d_name) == 0) gone++;
    }
    closedir(d);
    return gone;
}

/* Byte budget (2026-09-01): the mapped run files must stay inside the page
 * cache next to the memtable, or every lookup faults from disk (the live
 * replay fell to 2-5 blocks/s at 10 runs / 30 GB on a 63 GB box while the
 * bulk count threshold sat at 48). When the runs' total exceeds `budget`
 * bytes the pick behaves as if the count threshold were 2: the newest
 * similar-size runs merge now, and repeated merges fold the set back under
 * the budget. budget = 0 disables the rule. */
long lsm_compact_pick_budget(const uint64_t* sizes, long n, long threshold, long max_k, uint64_t budget, long* lo){
    if (budget && n >= 2){
        uint64_t total = 0; for (long i = 0; i < n; i++) total += sizes[i];
        if (total > budget) threshold = 2;
    }
    return lsm_compact_pick(sizes, n, threshold, max_k, lo);
}
long lsm_compact_pick(const uint64_t* sizes, long n, long threshold, long max_k, long* lo){
    if (n < 2 || n < threshold) return 0;
    long l = n - 1; uint64_t acc = sizes[l];
    while (l > 0 && sizes[l-1] <= (uint64_t)LSM_COMPACT_RATIO * acc){ acc += sizes[l-1]; l--; }
    if (n - l > max_k) l = n - max_k;
    if (n - l < 2) return 0;
    *lo = l; return n - l;
}

int lsm_manifest_verify_file(const char* path){
    unsigned char* ents = NULL;
    uint64_t n = 0, live = 0;
    if (read_raw(path, &ents, &n, &live) != 0) return -1;
    int ok = ents_have_successor(ents, n);
    free(ents);
    return ok ? 0 : -1;
}

static int lsm_run_parse_bounds(const unsigned char* hdr, size_t hlen, uint64_t flen,
                                uint64_t* out_hdr_sz, uint64_t* out_sparse_off,
                                uint64_t* out_sparse_bytes, uint64_t* out_end){
    if (hlen < 28) return -1;
    uint32_t magic = 0; memcpy(&magic, hdr, 4);
    uint64_t hdr_sz = 0;
    if (magic == 0x4E555255u) hdr_sz = 28;
    else if (magic == 0x32555255u || magic == 0x33555255u) hdr_sz = 44;
    else return -1;
    if (hlen < hdr_sz || flen < hdr_sz) return -1;
    uint64_t bloom_bits = 0, sparse_off = 0, sparse_n = 0;
    memcpy(&bloom_bits, hdr + 20, 8);
    uint64_t rec_start = hdr_sz + (bloom_bits >> 3);
    if (rec_start > flen) return -1;
    if (hdr_sz == 44){
        memcpy(&sparse_off, hdr + 28, 8);
        memcpy(&sparse_n, hdr + 36, 8);
    }
    uint64_t sparse_bytes = 0, end = flen;
    if (sparse_off){
        if (sparse_off < rec_start || sparse_off > flen) return -1;
        if (sparse_n > (UINT64_MAX - sparse_off) / 44ULL) return -1;
        sparse_bytes = sparse_n * 44ULL;
        end = sparse_off + sparse_bytes;
        if (end > flen) return -1;
    }
    *out_hdr_sz = hdr_sz;
    *out_sparse_off = sparse_off;
    *out_sparse_bytes = sparse_bytes;
    *out_end = end;
    return 0;
}

int lsm_run_seal_crc32c(uint64_t run_no){
    char path[64];
    snprintf(path, sizeof path, "utxo_run_%06u.dat", (unsigned)run_no);
    int fd = open(path, O_RDWR);
    if (fd < 0) return -1;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 28){ close(fd); return -1; }
    uint64_t flen = (uint64_t)sb.st_size;
    unsigned char hdr[44];
    ssize_t hr = pread(fd, hdr, sizeof hdr, 0);
    if (hr < 28){ close(fd); return -1; }
    uint64_t hdr_sz = 0, sparse_off = 0, sparse_bytes = 0, end = 0;
    if (lsm_run_parse_bounds(hdr, (size_t)hr, flen, &hdr_sz, &sparse_off, &sparse_bytes, &end) != 0){
        close(fd); return -1;
    }
    /* Already sealed with CRC4? */
    if (flen == end + 12){
        unsigned char tr[4];
        if (pread(fd, tr, 4, (off_t)end) == 4){
            uint32_t tm = 0; memcpy(&tm, tr, 4);
            if (tm == MAGIC_RUN_CRC4){ close(fd); return 0; }
        }
    }
    if (flen != end){ close(fd); return -1; }
    unsigned char* buf = (unsigned char*)malloc(65536);
    if (!buf){ close(fd); return -1; }
    uint32_t full_crc = 0;
    uint64_t pos = 0;
    while (pos < end){
        size_t chunk = (end - pos > 65536) ? 65536 : (size_t)(end - pos);
        ssize_t r = pread(fd, buf, chunk, (off_t)pos);
        if (r != (ssize_t)chunk){ free(buf); close(fd); return -1; }
        full_crc = bmc_crc32c_update(full_crc, buf, chunk);
        pos += chunk;
    }
    uint32_t hs_crc = bmc_crc32c(hdr, (size_t)hdr_sz);
    pos = sparse_off;
    uint64_t rem = sparse_bytes;
    while (rem > 0){
        size_t chunk = (rem > 65536) ? 65536 : (size_t)rem;
        ssize_t r = pread(fd, buf, chunk, (off_t)pos);
        if (r != (ssize_t)chunk){ free(buf); close(fd); return -1; }
        hs_crc = bmc_crc32c_update(hs_crc, buf, chunk);
        pos += chunk; rem -= chunk;
    }
    free(buf);
    unsigned char trailer[12];
    uint32_t tm = MAGIC_RUN_CRC4;
    memcpy(trailer, &tm, 4);
    memcpy(trailer + 4, &hs_crc, 4);
    memcpy(trailer + 8, &full_crc, 4);
    if (pwrite(fd, trailer, 12, (off_t)end) != 12 || bmc_fsync_durable(fd) != 0){
        if (ftruncate(fd, (off_t)end) != 0) {}
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

int lsm_run_verify_crc32c(const char* path){
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 28){ close(fd); return -1; }
    uint64_t flen = (uint64_t)sb.st_size;
    unsigned char hdr[44];
    ssize_t hr = pread(fd, hdr, sizeof hdr, 0);
    if (hr < 28){ close(fd); return -1; }
    uint64_t hdr_sz = 0, sparse_off = 0, sparse_bytes = 0, end = 0;
    if (lsm_run_parse_bounds(hdr, (size_t)hr, flen, &hdr_sz, &sparse_off, &sparse_bytes, &end) != 0){
        close(fd); return -1;
    }
    if (flen == end){ close(fd); return 0; } /* legacy unsealed run */
    if (flen != end + 12){ close(fd); return -1; }
    unsigned char tr[12];
    if (pread(fd, tr, 12, (off_t)end) != 12){ close(fd); return -1; }
    uint32_t tm = 0, want_hs = 0, want_full = 0;
    memcpy(&tm, tr, 4); memcpy(&want_hs, tr + 4, 4); memcpy(&want_full, tr + 8, 4);
    if (tm != MAGIC_RUN_CRC4){ close(fd); return -1; }
    unsigned char* buf = (unsigned char*)malloc(65536);
    if (!buf){ close(fd); return -1; }
    uint32_t full_crc = 0;
    uint64_t pos = 0;
    while (pos < end){
        size_t chunk = (end - pos > 65536) ? 65536 : (size_t)(end - pos);
        ssize_t r = pread(fd, buf, chunk, (off_t)pos);
        if (r != (ssize_t)chunk){ free(buf); close(fd); return -1; }
        full_crc = bmc_crc32c_update(full_crc, buf, chunk);
        pos += chunk;
    }
    uint32_t hs_crc = bmc_crc32c(hdr, (size_t)hdr_sz);
    pos = sparse_off;
    uint64_t rem = sparse_bytes;
    while (rem > 0){
        size_t chunk = (rem > 65536) ? 65536 : (size_t)rem;
        ssize_t r = pread(fd, buf, chunk, (off_t)pos);
        if (r != (ssize_t)chunk){ free(buf); close(fd); return -1; }
        hs_crc = bmc_crc32c_update(hs_crc, buf, chunk);
        pos += chunk; rem -= chunk;
    }
    free(buf);
    close(fd);
    return (hs_crc == want_hs && full_crc == want_full) ? 0 : -1;
}
