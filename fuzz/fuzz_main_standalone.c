/* fuzz/fuzz_main_standalone.c -- Standalone corpus-replay + continuous havoc
 * fuzzing driver for LLVMFuzzerTestOneInput targets.
 *
 * When compiling with Clang libFuzzer (`-fsanitize=fuzzer`), omit this file.
 * When compiling standalone (GCC or Apple Clang, with or without ASan/UBSan),
 * link this file to support:
 *   1. Deterministic seed corpus replay (CI & regression gates)
 *   2. Continuous adversarial mutation (`--mutate=N` or `--seconds=T`) with
 *      Bitcoin-aware mutations (CompactSize poisons, script opcodes, splice)
 *   3. Automatic crash artifact capture via SIGSEGV/SIGBUS/SIGABRT/SIGILL handler
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

#define MAX_SEEDS     4096
#define MAX_INPUT_LEN (256 * 1024)

typedef struct {
    uint8_t* data;
    size_t   len;
} seed_t;

static seed_t  g_seeds[MAX_SEEDS];
static size_t  g_nseeds = 0;
static uint8_t g_cur_buf[MAX_INPUT_LEN];
static size_t  g_cur_len = 0;
static char    g_crash_dir[512] = "crashes";
static char    g_prog_name[128] = "fuzz";

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
static inline uint64_t xrand(void) {
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 2685821657736338717ULL;
}

static void write_crash_and_die(int sig) {
    char path[768];
    snprintf(path, sizeof(path), "%s/crash-%s-sig%d-pid%d.bin",
             g_crash_dir, g_prog_name, sig, (int)getpid());
    mkdir(g_crash_dir, 0755);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        size_t off = 0;
        while (off < g_cur_len) {
            ssize_t w = write(fd, g_cur_buf + off, g_cur_len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
    }
    const char* msg = "\n[FUZZ CRASH] signal caught; saved reproducer to: ";
    (void)!write(2, msg, strlen(msg));
    (void)!write(2, path, strlen(path));
    (void)!write(2, "\n", 1);
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = write_crash_and_die;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGILL,  &sa, NULL);
    sigaction(SIGFPE,  &sa, NULL);
}

static void add_seed_file(const char* path) {
    if (g_nseeds >= MAX_SEEDS) return;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return;
    size_t sz = (size_t)st.st_size;
    if (sz > MAX_INPUT_LEN) sz = MAX_INPUT_LEN;
    uint8_t* buf = (uint8_t*)malloc(sz ? sz : 1);
    if (!buf) return;
    FILE* f = fopen(path, "rb");
    if (!f) { free(buf); return; }
    size_t rd = sz ? fread(buf, 1, sz, f) : 0;
    fclose(f);
    g_seeds[g_nseeds].data = buf;
    g_seeds[g_nseeds].len = rd;
    g_nseeds++;
}

static void load_path(const char* path) {
    struct stat st;
    if (stat(path, &st) != 0) return;
    if (S_ISREG(st.st_mode)) {
        add_seed_file(path);
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR* d = opendir(path);
        if (!d) return;
        struct dirent* de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char sub[1024];
            snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
            add_seed_file(sub);
        }
        closedir(d);
    }
}

/* Interesting Bitcoin protocol boundary bytes: CompactSize markers, opcodes, sign bits */
static const uint8_t INTERESTING_BYTES[] = {
    0x00, 0x01, 0x02, 0x1f, 0x20, 0x21, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x60, 0x63, 0x67, 0x68, 0x6a, 0x7f, 0x80, 0x81, 0xac,
    0xae, 0xb1, 0xb2, 0xba, 0xc0, 0xfc, 0xfd, 0xfe, 0xff
};

static size_t mutate_buf(uint8_t* buf, size_t len, size_t cap) {
    if (cap == 0) return 0;
    if (len > cap) len = cap;
    int ops = 1 + (int)(xrand() % 6);
    for (int k = 0; k < ops; k++) {
        uint64_t r = xrand();
        unsigned mode = (unsigned)(r % 10);
        if (len == 0) mode = 5;
        switch (mode) {
        case 0: { /* single bit flip */
            size_t pos = (size_t)(xrand() % len);
            buf[pos] ^= (uint8_t)(1u << (xrand() & 7));
            break;
        }
        case 1: { /* interesting byte overwrite */
            size_t pos = (size_t)(xrand() % len);
            buf[pos] = INTERESTING_BYTES[xrand() % sizeof(INTERESTING_BYTES)];
            break;
        }
        case 2: { /* CompactSize hostile 9-byte poison (0xff + negative i64) */
            size_t pos = (size_t)(xrand() % len);
            buf[pos] = 0xff;
            for (size_t j = 1; j < 9 && pos + j < len; j++) {
                buf[pos + j] = (j == 8) ? 0xff : (uint8_t)xrand();
            }
            break;
        }
        case 3: { /* truncate */
            len = (size_t)(xrand() % (len + 1));
            break;
        }
        case 4: { /* delete chunk */
            if (len > 1) {
                size_t pos = (size_t)(xrand() % len);
                size_t del = 1 + (size_t)(xrand() % (len - pos));
                if (del > 64) del = 64;
                if (pos + del <= len) {
                    memmove(buf + pos, buf + pos + del, len - pos - del);
                    len -= del;
                }
            }
            break;
        }
        case 5: { /* insert random / interesting bytes */
            if (len >= cap) break;
            size_t add = 1 + (size_t)(xrand() % 32);
            if (add > cap - len) add = cap - len;
            if (add > 0) {
                size_t pos = len ? (size_t)(xrand() % (len + 1)) : 0;
                memmove(buf + pos + add, buf + pos, len - pos);
                for (size_t j = 0; j < add; j++) {
                    buf[pos + j] = (xrand() & 1)
                        ? INTERESTING_BYTES[xrand() % sizeof(INTERESTING_BYTES)]
                        : (uint8_t)xrand();
                }
                len += add;
            }
            break;
        }
        case 6: { /* arithmetic byte tweak */
            size_t pos = (size_t)(xrand() % len);
            int delta = (int)(xrand() % 71) - 35;
            buf[pos] = (uint8_t)((int)buf[pos] + delta);
            break;
        }
        case 7: { /* splice with another seed */
            if (g_nseeds > 1) {
                const seed_t* other = &g_seeds[xrand() % g_nseeds];
                if (other->len > 0) {
                    size_t cut1 = (size_t)(xrand() % (len + 1));
                    if (cut1 >= cap) break;
                    size_t cut2 = (size_t)(xrand() % other->len);
                    size_t take = other->len - cut2;
                    if (take > cap - cut1) take = cap - cut1;
                    memcpy(buf + cut1, other->data + cut2, take);
                    len = cut1 + take;
                }
            }
            break;
        }
        case 8: { /* overwrite u32/u64 boundary */
            if (len >= 4) {
                size_t pos = (size_t)(xrand() % (len - 3));
                static const uint32_t vals[] = { 0, 1, 0x7fffffffU, 0x80000000U, 0xffffffffU, 0x10000U, 4000000U };
                uint32_t v = vals[xrand() % (sizeof(vals) / sizeof(vals[0]))];
                memcpy(buf + pos, &v, 4);
            }
            break;
        }
        case 9: { /* duplicate slice */
            size_t pos = (size_t)(xrand() % len);
            size_t slen = 1 + (size_t)(xrand() % (len - pos));
            if (slen > 64) slen = 64;
            if (len + slen <= cap) {
                memcpy(buf + len, buf + pos, slen);
                len += slen;
            }
            break;
        }
        }
    }
    return len;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char** argv) {
    const char* base = strrchr(argv[0], '/');
    snprintf(g_prog_name, sizeof(g_prog_name), "%s", base ? base + 1 : argv[0]);

    uint64_t mutate_count = 0;
    double   max_seconds  = 0.0;
    uint64_t seed_val     = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    int      quiet        = 0;

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--mutate=", 9) == 0) {
            mutate_count = strtoull(argv[i] + 9, NULL, 10);
        } else if (strncmp(argv[i], "--seconds=", 10) == 0) {
            max_seconds = strtod(argv[i] + 10, NULL);
        } else if (strncmp(argv[i], "--seed=", 7) == 0) {
            seed_val = strtoull(argv[i] + 7, NULL, 0);
        } else if (strncmp(argv[i], "--crash-dir=", 12) == 0) {
            snprintf(g_crash_dir, sizeof(g_crash_dir), "%s", argv[i] + 12);
        } else if (strcmp(argv[i], "--quiet") == 0) {
            quiet = 1;
        } else {
            load_path(argv[i]);
        }
    }

    if (seed_val == 0) seed_val = 0x123456789abcdef0ULL;
    g_rng = seed_val;
    install_handlers();

    /* Ensure at least one synthetic seed exists if no corpus dir was passed */
    if (g_nseeds == 0) {
        static uint8_t empty_seed[4] = { 0x01, 0x00, 0x00, 0x00 };
        g_seeds[0].data = empty_seed;
        g_seeds[0].len = sizeof(empty_seed);
        g_nseeds = 1;
    }

    /* Phase 1: deterministic replay of every seed */
    for (size_t i = 0; i < g_nseeds; i++) {
        g_cur_len = g_seeds[i].len;
        if (g_cur_len > 0) memcpy(g_cur_buf, g_seeds[i].data, g_cur_len);
        LLVMFuzzerTestOneInput(g_cur_buf, g_cur_len);
    }

    if (mutate_count == 0 && max_seconds <= 0.0) {
        if (!quiet) {
            printf("[fuzz] %s: replayed %zu seed(s) cleanly.\n", g_prog_name, g_nseeds);
        }
        return 0;
    }

    /* Phase 2: adversarial mutation campaign */
    double t0 = now_sec();
    double last_log = t0;
    uint64_t execs = 0;
    while (1) {
        if (mutate_count > 0 && execs >= mutate_count) break;
        if (max_seconds > 0.0 && (execs & 255) == 0 && (now_sec() - t0) >= max_seconds) break;

        const seed_t* s = &g_seeds[xrand() % g_nseeds];
        size_t len = s->len;
        if (len > MAX_INPUT_LEN) len = MAX_INPUT_LEN;
        if (len > 0) memcpy(g_cur_buf, s->data, len);
        len = mutate_buf(g_cur_buf, len, MAX_INPUT_LEN);
        g_cur_len = len;

        LLVMFuzzerTestOneInput(g_cur_buf, g_cur_len);
        execs++;

        if (!quiet && (execs & 4095) == 0) {
            double now = now_sec();
            if (now - last_log >= 5.0) {
                printf("[fuzz] %s: execs=%llu (%.0f/s) elapsed=%.1fs seed=0x%llx\n",
                       g_prog_name, (unsigned long long)execs,
                       (double)execs / (now - t0), now - t0,
                       (unsigned long long)seed_val);
                fflush(stdout);
                last_log = now;
            }
        }
    }

    double elapsed = now_sec() - t0;
    if (elapsed < 1e-6) elapsed = 1e-6;
    if (!quiet) {
        printf("[fuzz] %s: PASS seeds=%zu mutated=%llu (%.0f exec/s) elapsed=%.2fs\n",
               g_prog_name, g_nseeds, (unsigned long long)execs,
               (double)execs / elapsed, elapsed);
    }
    return 0;
}
