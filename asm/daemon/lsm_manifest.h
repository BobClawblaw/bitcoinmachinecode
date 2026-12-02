/* daemon/lsm_manifest.h -- the manifest file (utxo_manifest.dat) from C.
 *
 * Format (bitcoin_utxo_lsm.asm): UMN2 header = magic(4) manifest_n(8)
 * total_live(8), then manifest_n entries of [gen:8][run_no:8]. The OLD UMAN
 * header lacks total_live (12 bytes). The persisted total_live is RUNS-ONLY;
 * the running counter lst->total_live also includes the WAL tail, so no
 * reader here ever overwrites it -- adopt_child heals it by the persisted
 * base's movement, exactly as the inline compaction does.
 *
 * Used by background compaction (daemon/utxo_live.c): the forked child merges
 * with deferred unlink AND deferred publish, leaving utxo_manifest.child; the
 * parent, which may have flushed runs meanwhile, calls adopt_child. */
#ifndef LSM_MANIFEST_H
#define LSM_MANIFEST_H
#include "lsm_state.h"
#define LSM_MANIFEST_FILE   "utxo_manifest.dat"
#define LSM_MANIFEST_CHILD  "utxo_manifest.child"
#define LSM_MANIFEST_PUB    "utxo_manifest.dat.pub"   /* our tmp; the asm writers use utxo_manifest.tmp */
/* Read a manifest file into lst (entries, manifest_n; next_gen/next_run_no
 * advanced past every entry). persisted_live (may be NULL) gets the file's
 * runs-only count, ~0ULL if OLD format. 0 ok / -1. */
int lsm_manifest_read_file(const char* path, struct lsm_state* lst, uint64_t* persisted_live);
int lsm_manifest_read(struct lsm_state* lst, uint64_t* persisted_live);
/* Just the header's persisted count (~0ULL if none/unreadable). */
uint64_t lsm_manifest_persisted_live_file(const char* path);
uint64_t lsm_manifest_persisted_live(void);
/* fsync of the working directory (the chain directory): 0 ok / -1, errno set */
int lsm_dir_sync(void);
/* Write lst's in-memory manifest crash-safely (dir fsync, tmp + fsync +
 * rename + dir fsync). persisted_live ~0ULL writes an OLD-format header so the
 * next reload recounts instead of trusting a number we could not derive.
 * 0 = published and durable; -1 = not published (the old manifest stands);
 * 1 = renamed into place but the directory fsync after it failed: the next
 * process reads the new manifest, a power loss may bring the old one back,
 * so no step may yet depend on it (STO-D). */
int lsm_manifest_publish(const struct lsm_state* lst, uint64_t persisted_live);
/* The parent's half of a background compaction. inputs[k] are the run_nos the
 * child merged (the oldest k at fork); is_full says k was the whole manifest
 * then; base_at_fork is lsm_manifest_persisted_live() taken at fork. Reads
 * utxo_manifest.child, checks it against lst's current manifest, builds
 * [child's entries] + [runs lst flushed since fork], heals lst->total_live,
 * publishes, deletes the child file. 0 ok / -1 (lst untouched: the child's
 * output run is then an orphan for the boot sweep) / 1 (adopted, but the
 * publish's directory fsync failed: lsm_manifest_publish's 1 -- the inputs
 * must stay on disk). */
int lsm_manifest_adopt_child(struct lsm_state* lst, const uint64_t* inputs, int k,
                             int is_full, uint64_t base_at_fork, uint64_t* new_persisted);
/* Boot only, before any writer: delete run files the manifest does not name
 * (crash leftovers of publish-before-unlink and of background merges) plus a
 * stale utxo_manifest.child/.pub. Guard: the on-disk manifest must exist and
 * match lst's in-memory entries byte for byte, else nothing is touched and -1
 * is returned -- a sweep against an unloaded state would delete the store.
 * The directory is fsynced before the first unlink (that manifest's rename
 * durable first); -2 = that fsync failed, nothing touched. */
int lsm_manifest_sweep_orphans(const struct lsm_state* lst);
/* Leveled compaction's choice. sizes[i] = bytes of manifest entry i (oldest
 * first). Walking from the newest run backwards, a run joins the batch while
 * it is at most LSM_COMPACT_RATIO times everything newer than it combined;
 * the first run that dwarfs the rest stops the walk. So small fresh runs fold
 * into a medium one, the medium joins once the smalls catch up to a quarter
 * of it, and the base is rewritten only when everything above it has grown
 * to a quarter of the base -- write amplification ~ratio per level instead
 * of ~base/flush. Returns k (0 = nothing to do) and *lo. Never more than
 * max_k runs (the asm's slot cap), never fewer than 2; below `threshold`
 * runs nothing is picked. */
#define LSM_COMPACT_RATIO 4
long lsm_compact_pick(const uint64_t* sizes, long n, long threshold, long max_k, long* lo);
/* same, with a byte budget over the runs' total (0 = off): above it the count threshold is 2 */
long lsm_compact_pick_budget(const uint64_t* sizes, long n, long threshold, long max_k, uint64_t budget, long* lo);
/* Verify manifest file integrity (magic, entries, successor bounds, and
 * optional trailing CRC32C checksum). Returns 0 ok / -1 corrupt or unreadable. */
int lsm_manifest_verify_file(const char* path);
/* Append CRC32C integrity trailer ("CRC4" + hdr/sparse CRC + full-file CRC)
 * to a newly written LSM run file utxo_run_%06u.dat and fsync it.
 * Returns 0 ok / -1 on I/O error. */
int lsm_run_seal_crc32c(uint64_t run_no);
/* Verify an LSM run file's header bounds and CRC4 trailer (if present).
 * Returns 0 ok / -1 corrupt or unreadable. */
int lsm_run_verify_crc32c(const char* path);
#endif
