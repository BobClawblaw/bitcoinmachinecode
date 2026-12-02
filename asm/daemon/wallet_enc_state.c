/* daemon/wallet_enc_state.c -- the runtime lock/unlock state for wallet
 * encryption, driving encryptwallet / walletpassphrase /
 * walletpassphrasechange / walletlock.
 *
 * Owns: the on-disk encrypted container (bmcwallet.enc), a decrypted-seed
 * buffer that exists ONLY while unlocked, and the unlock expiry. When the
 * store is encrypted the live RPC wallet seed is NULL (locked); unlocking
 * derives the seed from the mnemonic and installs it via a setter the daemon
 * registers, for a caller-chosen number of seconds; locking (explicit, or
 * lazily on expiry) clears it and re-NULLs the live seed. Not encrypted =>
 * this module is inert and the plaintext wallet loads as before.
 *
 * Single process (the serve parent's RPC), single wallet, so a module-global
 * state is the right shape -- no locking beyond the lazy expiry check every
 * seed access already makes.
 */
#include <stdio.h>
#include "secure_zero.h"   /* WAL-3: a memset the optimiser may not delete */
#include "log_ts.h"   /* timestamped fprintf(stderr), like every other daemon line */
#include "../bmc_fsync.h"  /* v0.6.0: F_FULLFSYNC durability on Darwin */
#include "../bmc_secmem.h" /* v0.6.0: dedicated locked secret pages */
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

typedef unsigned char u8;

extern long wcrypt_seal_argon2id(const char* pass, long passlen, const u8* seed, long seedlen, u8* out, long cap);
extern long wcrypt_open(const char* pass, long passlen, const u8* blob, long len, u8* seed_out, long cap);
extern long wcrypt_rewrap_argon2id(const char* oldp, long oldlen, const char* newp, long newlen,
                                   const u8* blob, long len, u8* out, long cap);
extern int  wcrypt_is_encrypted(const u8* blob, long len);
/* the wallet's BIP39 mnemonic -> 64-byte seed (bitcoin_bip39.asm via wallet) */
extern long wallet_mnemonic_seed(u8 seed[64], const char* mn, const char* pass, long passlen);

#define WENC_FILE   "bmcwallet.enc"
#define WENC_MNMAX  768

static int   g_encrypted;              /* an encrypted store exists */
static u8    g_blob[8192]; static long g_bloblen;
static u8    g_seed[64]; static int g_unlocked;
static long  g_unlock_until_mono;      /* CLOCK_MONOTONIC seconds; 0 = no timer */
static long  g_unlock_until_wall;      /* wall-clock hint for getwalletinfo.unlocked_until */
static char  g_enc_dir[512];           /* datadir for the .enc path */
static void (*g_set_live_seed)(const u8*);
static pthread_mutex_t g_wenc_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned long g_wenc_gen = 0;

static long wenc_now_mono(void){
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) return (long)ts.tv_sec;
    return (long)time(NULL);
}

typedef struct { unsigned long gen; long until_mono; } wenc_timer_arg_t;
static void* wenc_timer_thread(void* vp){
    wenc_timer_arg_t arg = *(wenc_timer_arg_t*)vp;
    free(vp);
    for (;;){
        long now = wenc_now_mono();
        if (now >= arg.until_mono) break;
        long rem = arg.until_mono - now;
        if (rem > 1) rem = 1;
        struct timespec sl = { rem, 0 };
        nanosleep(&sl, NULL);
        pthread_mutex_lock(&g_wenc_mu);
        int stale = (g_wenc_gen != arg.gen || !g_unlocked);
        pthread_mutex_unlock(&g_wenc_mu);
        if (stale) return NULL;
    }
    pthread_mutex_lock(&g_wenc_mu);
    if (g_wenc_gen == arg.gen && g_unlocked && g_unlock_until_mono && wenc_now_mono() >= g_unlock_until_mono){
        secure_zero(g_seed, sizeof g_seed);
        g_unlocked = 0;
        g_unlock_until_mono = 0;
        g_unlock_until_wall = 0;
        if (g_set_live_seed) g_set_live_seed(0);
    }
    pthread_mutex_unlock(&g_wenc_mu);
    return NULL;
}

long wenc_unlocked_until(void){
    pthread_mutex_lock(&g_wenc_mu);
    long u = (g_encrypted && g_unlocked) ? g_unlock_until_wall : 0;
    pthread_mutex_unlock(&g_wenc_mu);
    return u;
}

/* the daemon installs this so unlock/lock can flip the live RPC wallet's
 * seed pointer (NULL = locked). */
void wenc_set_seed_installer(void (*fn)(const u8*)){ g_set_live_seed = fn; }

/* The daemon installs this so encryptwallet can fetch the loaded wallet's
 * mnemonic (+ its bip39 passphrase) to seal. Kept here, not in main.c, so the
 * RPC layer and unit tests resolve wenc_current_mnemonic without linking the
 * daemon entry point. NULL provider (e.g. tests that never encrypt) => 0. */
static int (*g_mn_provider)(char*, long, char*, long);
void wenc_set_mnemonic_provider(int (*fn)(char*, long, char*, long)){ g_mn_provider = fn; }
/* WAL-3 (audit 2026-09-03): once encryptwallet has sealed the mnemonic and
 * verified the container, the daemon's plaintext copy is no longer the source
 * of truth -- wenc_unlock re-derives everything from the container -- and it
 * must not outlive the sealing. It used to sit in main.c statics for the life
 * of the process, so a node the operator believed locked still served the
 * mnemonic and its BIP39 passphrase through the provider, and both were
 * readable from /proc/<pid>/mem. Injected the same way the provider is, so
 * this module keeps no knowledge of where the daemon holds them. */
static void (*g_mn_forget)(void);
void wenc_set_mnemonic_forget(void (*fn)(void)){ g_mn_forget = fn; }

/* WAL-3 (rest): g_seed holds the unlocked wallet's seed for as long as the
 * wallet is unlocked, so it gets the same treatment as the daemon's own
 * copies -- out of swap, out of core files. Called once from main.c, which
 * reports the result; this module has no logging of its own to lose. */
int wenc_lock_secrets(void){
    return secure_lock(g_seed, sizeof g_seed);
}
int wenc_current_mnemonic(char* out, long cap, char* pass_out, long pcap){
    return g_mn_provider ? g_mn_provider(out, cap, pass_out, pcap) : 0;
}

static void wenc_path(char* out, long cap){
    if (g_enc_dir[0]) snprintf(out, (size_t)cap, "%s/%s", g_enc_dir, WENC_FILE);
    else snprintf(out, (size_t)cap, "%s", WENC_FILE);
}

/* ---------------------------------------------------------------- CRY-8
 * (audit 2026-10-23) fsync the directory that holds `path`, so a rename()
 * into it (or an unlink() from it) is on disk. wenc_encrypt renamed the
 * sealed container into place and then unlinked the plaintext bmcwallet.dat
 * with no directory fsync between them: on a filesystem that may reorder
 * the two directory updates (xfs, btrfs, ext4 without auto_da_alloc), a
 * crash can persist the unlink but not the rename, leaving neither the
 * plaintext store nor the container -- no wallet at all. Returns 1 on
 * success. */
static int wenc_fsync_dir(const char* path){
    char dir[640]; snprintf(dir, sizeof dir, "%s", path);
    char* slash = strrchr(dir, '/');
    if (slash){ if (slash == dir) slash[1] = 0; else *slash = 0; }
    else { dir[0] = '.'; dir[1] = 0; }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return 0;
    int ok = bmc_fsync_durable(dfd) == 0;
    close(dfd);
    return ok;
}

/* Boot: if an encrypted container exists in `dir`, adopt it (locked).
 * Returns:
 *   1  = valid encrypted container adopted (locked)
 *   0  = no encrypted container exists (ENOENT)
 *  -1  = FAIL CLOSED: bmcwallet.enc exists but is unreadable, truncated,
 *        oversized, or fails magic/checksum validation. Callers must NOT
 *        silently fall back to plaintext or an empty wallet. */
int wenc_boot(const char* dir){
    snprintf(g_enc_dir, sizeof g_enc_dir, "%s", dir ? dir : "");
    char p[600]; wenc_path(p, sizeof p);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0){
        if (errno == ENOENT) return 0;
        pthread_mutex_lock(&g_wenc_mu);
        g_encrypted = 1; g_unlocked = 0; g_bloblen = 0;
        secure_zero(g_seed, sizeof g_seed);
        pthread_mutex_unlock(&g_wenc_mu);
        fprintf(stderr, "[wallet] ERROR: cannot open %s (%s) -- refusing plaintext fallback\n", p, strerror(errno));
        return -1;
    }
    u8 tmp[sizeof g_blob + 1];
    long n = (long)read(fd, tmp, sizeof tmp);
    close(fd);
    if (n <= 0 || n > (long)sizeof g_blob || !wcrypt_is_encrypted(tmp, n)){
        secure_zero(tmp, sizeof tmp);
        pthread_mutex_lock(&g_wenc_mu);
        g_encrypted = 1; g_unlocked = 0; g_bloblen = 0;
        secure_zero(g_seed, sizeof g_seed);
        pthread_mutex_unlock(&g_wenc_mu);
        fprintf(stderr, "[wallet] ERROR: %s is corrupted or invalid (len=%ld) -- refusing plaintext fallback\n", p, n);
        return -1;
    }
    pthread_mutex_lock(&g_wenc_mu);
    memcpy(g_blob, tmp, (size_t)n);
    g_bloblen = n; g_encrypted = 1; g_unlocked = 0;
    g_unlock_until_mono = 0; g_unlock_until_wall = 0; g_wenc_gen++;
    pthread_mutex_unlock(&g_wenc_mu);
    secure_zero(tmp, sizeof tmp);
    fprintf(stderr, "[wallet] encrypted store present -- locked (walletpassphrase to unlock)\n");
    return 1;
}

/* Switch encryption manager to `dir` (for multi-wallet load/unload/encrypt).
 * Wipes any in-memory seed/blob from the previous wallet, clears lock state,
 * and adopts `<dir>/bmcwallet.enc` if present (1 = encrypted locked, 0 = none,
 * -1 = corrupt container, fail closed). */
int wenc_reset_dir(const char* dir){
    pthread_mutex_lock(&g_wenc_mu);
    secure_zero(g_seed, sizeof g_seed);
    secure_zero(g_blob, sizeof g_blob);
    g_bloblen = 0;
    g_encrypted = 0;
    g_unlocked = 0;
    g_unlock_until_mono = 0;
    g_unlock_until_wall = 0;
    g_wenc_gen++;
    snprintf(g_enc_dir, sizeof g_enc_dir, "%s", dir ? dir : "");
    pthread_mutex_unlock(&g_wenc_mu);
    if (!dir || !dir[0]) return 0;
    return wenc_boot(dir);
}

int  wenc_is_encrypted(void){ return g_encrypted; }

/* the live seed IF unlocked and unexpired; NULL otherwise (also re-locks) */
const u8* wenc_seed(void){
    pthread_mutex_lock(&g_wenc_mu);
    if (!g_encrypted || !g_unlocked){ pthread_mutex_unlock(&g_wenc_mu); return 0; }
    if (g_unlock_until_mono && wenc_now_mono() >= g_unlock_until_mono){
        secure_zero(g_seed, sizeof g_seed);
        g_unlocked = 0;
        g_unlock_until_mono = 0;
        g_unlock_until_wall = 0;
        g_wenc_gen++;
        if (g_set_live_seed) g_set_live_seed(0);
        pthread_mutex_unlock(&g_wenc_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_wenc_mu);
    return g_seed;
}

/* Encrypt a currently-plaintext wallet. `mn` is the loaded mnemonic (its
 * own passphrase-derived seed is what the wallet uses; we store the
 * mnemonic so unlock can re-derive it). Writes bmcwallet.enc atomically,
 * removes the plaintext store, and leaves the wallet LOCKED. Returns 1 ok. */
int wenc_encrypt(const char* mn, const char* mn_pass, const char* wallet_pass, long wplen){
    if (!mn || !wallet_pass) return 0;
    u8 seal[8192];
    /* store the mnemonic bytes (plus its own bip39 passphrase, if any, as a
     * newline-joined pair) so unlock reconstructs the exact seed */
    char payload[WENC_MNMAX*2];
    int pl_i = snprintf(payload, sizeof payload, "%s\n%s", mn, mn_pass ? mn_pass : "");
    if (pl_i <= 0 || (size_t)pl_i >= sizeof payload){
        secure_zero(payload, sizeof payload);
        return 0;
    }
    long pl = (long)pl_i;
    long n = wcrypt_seal_argon2id(wallet_pass, wplen, (const u8*)payload, pl, seal, sizeof seal);
    /* kept only until the container has been verified below, then wiped */
    char payload_check[WENC_MNMAX*2];
    memcpy(payload_check, payload, (size_t)pl);
    secure_zero(payload, sizeof payload);
    if (n < 0){ secure_zero(payload_check, sizeof payload_check); return 0; }
    char p[600]; wenc_path(p, sizeof p);
    char tmp[640]; snprintf(tmp, sizeof tmp, "%s.tmp", p);
    int fd = open(tmp, O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC, 0600);
    if (fd < 0){ secure_zero(payload_check, sizeof payload_check); return 0; }
    if (write(fd, seal, (size_t)n) != n || bmc_fsync_durable(fd) != 0){ close(fd); unlink(tmp); secure_zero(payload_check, sizeof payload_check); return 0; }
    close(fd);
    if (rename(tmp, p) != 0){ unlink(tmp); secure_zero(payload_check, sizeof payload_check); return 0; }
    /* CRY-8: the rename must be durable before the plaintext is unlinked
     * below; if the directory cannot be synced, keep the plaintext. */
    if (!wenc_fsync_dir(p)){
        fprintf(stderr, "[wallet] encryptwallet: could not fsync the directory of %s -- the plaintext store is kept\n", p);
        unlink(p);
        secure_zero(payload_check, sizeof payload_check);
        return 0;
    }

    { u8 back[8192]; char got[WENC_MNMAX*2];
      int ok = 0;
      int vfd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (vfd >= 0){
          long bn = (long)read(vfd, back, sizeof back);
          close(vfd);
          if (bn == n && !memcmp(back, seal, (size_t)n)){
              long gl = wcrypt_open(wallet_pass, wplen, back, bn, (u8*)got, sizeof got);
              if (gl == pl && !memcmp(got, payload_check, (size_t)pl)) ok = 1;
          }
      }
      secure_zero(got, sizeof got);
      secure_zero(back, sizeof back);
      if (!ok){
          unlink(p);                       /* discard the unverified container */
          secure_zero(payload_check, sizeof payload_check);
          return 0;                        /* plaintext store deliberately kept */
      } }

    /* verified -- now the plaintext store in THIS wallet's directory can go */
    { char d1[600]; snprintf(d1, sizeof d1, "%s/bmcwallet.dat", g_enc_dir[0]?g_enc_dir:"."); unlink(d1);
      (void)wenc_fsync_dir(d1);
      if (!g_enc_dir[0] || !strcmp(g_enc_dir, ".") || !strcmp(g_enc_dir, "data")){
          unlink("bmcwallet.dat");
          (void)wenc_fsync_dir("bmcwallet.dat");
      } }
    secure_zero(payload_check, sizeof payload_check);
    pthread_mutex_lock(&g_wenc_mu);
    memcpy(g_blob, seal, (size_t)n); g_bloblen = n;
    g_encrypted = 1; g_unlocked = 0;
    g_unlock_until_mono = 0; g_unlock_until_wall = 0; g_wenc_gen++;
    secure_zero(g_seed, sizeof g_seed);
    pthread_mutex_unlock(&g_wenc_mu);
    if (g_mn_forget) g_mn_forget();
    if (g_set_live_seed) g_set_live_seed(0);
    return 1;
}

/* Unlock for `seconds`. Returns 1 ok, 0 wrong passphrase. */
int wenc_unlock(const char* pass, long plen, long seconds){
    if (!g_encrypted) return -1;
    u8 payload[WENC_MNMAX*2];
    long pl = wcrypt_open(pass, plen, g_blob, g_bloblen, payload, (long)sizeof payload - 1);
    if (pl <= 0 || pl >= (long)sizeof payload){ secure_zero(payload, sizeof payload); return 0; }
    payload[pl] = 0;
    /* payload = "mnemonic\npassphrase" */
    char* nl = memchr(payload, '\n', (size_t)pl);
    const char* mn = (char*)payload;
    const char* mp = nl ? nl + 1 : "";
    if (nl) *nl = 0;
    { extern int bip39_validate(const char* mnemonic);
      if (bip39_validate(mn) <= 0){
          fprintf(stderr,
              "[wallet]  UNLOCK REFUSED: the passphrase was accepted but the decrypted\n"
              "[wallet]           mnemonic fails its own BIP39 checksum, so " WENC_FILE " has\n"
              "[wallet]           been altered or corrupted. Deriving from it would produce\n"
              "[wallet]           addresses whose keys nobody holds. Restore from a backup.\n");
          secure_zero(payload, sizeof payload);
          return 0;
      } }
    u8 derived[64];
    long srok = wallet_mnemonic_seed(derived, mn, mp[0] ? mp : 0, mp[0] ? (long)strlen(mp) : 0);
    secure_zero(payload, sizeof payload);
    if (srok <= 0){
        secure_zero(derived, sizeof derived);
        fprintf(stderr, "[wallet] UNLOCK REFUSED: BIP39 seed derivation failed\n");
        return 0;
    }
    pthread_mutex_lock(&g_wenc_mu);
    memcpy(g_seed, derived, sizeof g_seed);
    secure_zero(derived, sizeof derived);
    g_unlocked = 1;
    g_wenc_gen++;
    unsigned long my_gen = g_wenc_gen;
    if (seconds > 0){
        g_unlock_until_mono = wenc_now_mono() + seconds;
        g_unlock_until_wall = (long)time(NULL) + seconds;
    } else {
        g_unlock_until_mono = 0;
        g_unlock_until_wall = 0;
    }
    if (g_set_live_seed) g_set_live_seed(g_seed);
    long until_m = g_unlock_until_mono;
    pthread_mutex_unlock(&g_wenc_mu);

    if (seconds > 0){
        wenc_timer_arg_t* ta = (wenc_timer_arg_t*)malloc(sizeof *ta);
        if (ta){
            ta->gen = my_gen; ta->until_mono = until_m;
            pthread_t th;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&th, &attr, wenc_timer_thread, ta) != 0) free(ta);
            pthread_attr_destroy(&attr);
        }
    }
    return 1;
}

void wenc_lock(void){
    pthread_mutex_lock(&g_wenc_mu);
    secure_zero(g_seed, sizeof g_seed);
    g_unlocked = 0; g_unlock_until_mono = 0; g_unlock_until_wall = 0;
    g_wenc_gen++;
    if (g_set_live_seed) g_set_live_seed(0);
    pthread_mutex_unlock(&g_wenc_mu);
}

/* Change passphrase (re-wrap only). Returns 1 ok, 0 old wrong. */
int wenc_change(const char* oldp, long ol, const char* newp, long nl){
    if (!g_encrypted) return -1;
    u8 nb[8192];
    long n = wcrypt_rewrap_argon2id(oldp, ol, newp, nl, g_blob, g_bloblen, nb, sizeof nb);
    if (n <= 0) return 0;
    char p[600]; wenc_path(p, sizeof p);
    char tmp[640]; snprintf(tmp, sizeof tmp, "%s.tmp", p);
    int fd = open(tmp, O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    if (write(fd, nb, (size_t)n) != n || bmc_fsync_durable(fd) != 0){ close(fd); unlink(tmp); return 0; }
    close(fd);
    if (rename(tmp, p) != 0){ unlink(tmp); return 0; }
    (void)wenc_fsync_dir(p);            /* CRY-8: the new wrap survives a crash */
    pthread_mutex_lock(&g_wenc_mu);
    memcpy(g_blob, nb, (size_t)n); g_bloblen = n;
    pthread_mutex_unlock(&g_wenc_mu);
    return 1;
}
