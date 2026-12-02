/* rpc_server.c -- HTTP JSON-RPC 2.0 server endpoint (daemon side).
 *
 * See rpc_server.h for the Core-behavior contract. This module owns the
 * sockets + threading; request rendering flows through the shared
 * rpc_dispatch() so the server can never diverge from the client.
 */
#include "rpc_server.h"
#include "rest.h"                 /* Core's REST interface on this listener (rest=1) */
static volatile int g_rest_on = 0;
#include "crypto_hkdf.h"   /* hmac_sha256, shared with BIP324 */
#include "rpc_net.h"
#include "rpc_json.h"
#include "rpc_chain.h"      /* rpc_chain_method_lane: which chain methods need no execution lock */
#include "daemon/secure_zero.h"

#include <stdio.h>
#include "daemon/log_ts.h"   /* 2026-09-29: the exec-lock lines are TIMES; stderr here carried no timestamp before */
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include "bmc_thread.h"
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>

/* ---- JSON-RPC error codes (Core src/rpc/protocol.h) ---- */
#define RPC_INVALID_REQUEST  -32600
#define RPC_METHOD_NOT_FOUND -32601
#define RPC_PARSE_ERROR      -32700

/* ---- HTTP status codes (Core src/rpc/protocol.h) ---- */
#define HTTP_OK                200
#define HTTP_NO_CONTENT        204
#define HTTP_BAD_REQUEST       400
#define HTTP_UNAUTHORIZED      401
#define HTTP_NOT_FOUND         404
#define HTTP_BAD_METHOD        405
#define HTTP_INTERNAL_SERVER_ERROR 500

#define WWW_AUTH_HEADER "Basic realm=\"jsonrpc\""

/* ---- server state (single instance) ---- */
static int  g_listen_fd = -1;
static int  g_listen_fd6 = -1;     /* optional ::1 companion when rpcbind is unset */
static int  g_esp_fd = -1;
static int  g_ka_wake[2] = { -1, -1 };

/* DMN-6 (audit 2026-09-03) / H-11: let a forked child drop BOTH the JSON-RPC
 * listener and the Esplora listener (plus the keep-alive wake pipe). */
void rpc_server_close_listener_in_child(void){
    if (g_listen_fd >= 0){ close(g_listen_fd); g_listen_fd = -1; }
    if (g_listen_fd6 >= 0){ close(g_listen_fd6); g_listen_fd6 = -1; }
    if (g_esp_fd >= 0){ close(g_esp_fd); g_esp_fd = -1; }
    if (g_ka_wake[0] >= 0){ close(g_ka_wake[0]); g_ka_wake[0] = -1; }
    if (g_ka_wake[1] >= 0){ close(g_ka_wake[1]); g_ka_wake[1] = -1; }
}
static volatile int g_run = 0;
static pthread_t    g_thread;
static const rpc_wallet* g_wallet;
static int (*g_allows)(const char*);
static const char* g_user;
static const char* g_pass;

/* ---- -rpcthreads / -rpcworkqueue / -rpcservertimeout (2026-09-01) ---- */
static int g_threads = 4, g_workqueue = 64, g_timeout_s = 30;   /* Core's DEFAULT_HTTP_THREADS/WORKQUEUE/SERVER_TIMEOUT; 16 threads was a divergence until 2026-09-08 */

/* ---- RPC-4 (audit 2026-09-03): a TOTAL deadline for reading one request ----
 *
 * -rpcservertimeout is a PER-ACTIVITY timeout (SO_RCVTIMEO), in Core as here,
 * and that part is faithful. What is not faithful is where the reading
 * happens: Core reads requests non-blockingly on the libevent thread and hands
 * only COMPLETE requests to the -rpcthreads pool, so a slow sender costs
 * memory (bounded by MAX_SIZE), not a thread. Here service_conn does the
 * reading, on a pool worker, BEFORE authentication -- so a client that sends
 * one byte every g_timeout_s - 1 seconds resets the timeout forever and holds
 * a worker with no credentials at all. Sixteen such sockets (the default
 * rpcthreads) take the whole pool, the next 64 connections queue unanswered,
 * everything after that gets 503, and the operator's own `bitcoin-cli stop`
 * queues behind them.
 *
 * Restructuring onto a non-blocking accept-thread reader is the real fix and
 * is a larger change than this audit item warrants. A total wall-clock budget
 * for the pre-dispatch read closes the unbounded hold, which is the part that
 * makes this reachable by an unauthenticated client: a request that has not
 * arrived within the budget gets 408 and the worker is freed. The budget is
 * deliberately several times the per-activity timeout so that a legitimate
 * client on a slow link is unaffected -- RPC_REQ_MAX is a few hundred KB, and
 * a real client sends that in one burst. */
#define RPC_REQ_DEADLINE_DEFAULT 60
static long g_req_deadline_s = RPC_REQ_DEADLINE_DEFAULT;
#define RPC_EXEC_LOG_MS_DEFAULT 2000   /* BMC_RPC_EXEC_LOG_MS: log an execution-lock wait or hold this long (0 = off) */
#define RPC_QUEUE_CAP 4096
static int g_q[RPC_QUEUE_CAP]; static int g_q_head, g_q_tail, g_q_n;
/* RPC-24 (audit 2026-10-23): the residual RPC-4 named. Requests are read on
 * the -rpcthreads intake workers (4 by default), so a few allowed sockets
 * dribbling their headers still held all of them until the 60 s deadline.
 * Two bounds, both on the read before dispatch:
 *   - the HEADERS must arrive within RPC_HDR_DEADLINE_S (the body, which
 *     can be an 8 MB submitblock, keeps the whole g_req_deadline_s);
 *   - one source address reads on at most g_threads - 1 workers at once
 *     (RPC_PER_IP_READERS), so a remote allowed host cannot take them all;
 *     past it the connection gets 503. 127.0.0.1 and ::1 are exempt: every
 *     local client (the CLI, mempool's backend) shares that address, and a
 *     cap there would turn one local dribbler into 503s for all of them.
 * g_q_src[] carries each queued connection's source key (0 = exempt) and
 * g_rd_src[] what each worker is reading from. */
#define RPC_HDR_DEADLINE_S 15
static unsigned long long g_q_src[RPC_QUEUE_CAP];
static int g_q_uses[RPC_QUEUE_CAP];
static unsigned long long g_rd_src[256];
static pthread_mutex_t g_rd_src_mu = PTHREAD_MUTEX_INITIALIZER;

/* ---- HTTP/1.1 persistent keep-alive parking (v0.4.0) -----------------------
 * Workers serve FAST-lane keep-alive requests without holding a thread idle:
 * once a reply is flushed, the socket is parked into g_ka_in[] and server_thread
 * multiplexes up to RPC_KA_CAP idle keep-alive sockets alongside g_listen_fd
 * via poll(). When a parked socket becomes readable it is pushed back into g_q. */
#define RPC_KA_CAP       128
#define RPC_KA_IDLE_S    5
#define RPC_KA_MAX_USES  1000
typedef struct { int fd; unsigned long long src; time_t idle_since; int uses; } rpc_ka_slot;
static rpc_ka_slot g_ka_in[RPC_KA_CAP];
static int g_ka_in_n = 0;
static volatile int g_ka_total = 0;
static pthread_mutex_t g_ka_lock = PTHREAD_MUTEX_INITIALIZER;
static int ka_has_room(void){ return g_ka_total < RPC_KA_CAP - 4; }
static int ka_park(int fd, unsigned long long src, int uses){
    int ok = 0;
    pthread_mutex_lock(&g_ka_lock);
    if (g_run && g_ka_in_n < RPC_KA_CAP && g_ka_total < RPC_KA_CAP){
        g_ka_in[g_ka_in_n++] = (rpc_ka_slot){ fd, src, time(NULL), uses };
        g_ka_total++;
        ok = 1;
    }
    pthread_mutex_unlock(&g_ka_lock);
    if (ok && g_ka_wake[1] >= 0){
        char b = 1;
        ssize_t wr = write(g_ka_wake[1], &b, 1);
        (void)wr;
    }
    return ok;
}
/* True iff request headers explicitly carry Connection: keep-alive (and not close). */
static int http_wants_keepalive(const char* hdrs, size_t hdrlen){
    int saw_ka = 0;
    for (size_t i = 0; i + 12 < hdrlen; i++){
        if (hdrs[i] != '\n') continue;
        const char* p = hdrs + i + 1;
        size_t rem = hdrlen - (i + 1);
        if (rem < 11) break;
        if ((p[0]=='C'||p[0]=='c') && (p[1]=='o'||p[1]=='O') && (p[2]=='n'||p[2]=='N') &&
            (p[3]=='n'||p[3]=='N') && (p[4]=='e'||p[4]=='E') && (p[5]=='c'||p[5]=='C') &&
            (p[6]=='t'||p[6]=='T') && (p[7]=='i'||p[7]=='I') && (p[8]=='o'||p[8]=='O') &&
            (p[9]=='n'||p[9]=='N') && p[10]==':'){
            const char* v = p + 11;
            const char* vend = v;
            while ((size_t)(vend - hdrs) < hdrlen && *vend != '\r' && *vend != '\n') vend++;
            for (const char* q = v; q < vend; q++){
                if ((size_t)(vend - q) >= 5 &&
                    (q[0]=='c'||q[0]=='C') && (q[1]=='l'||q[1]=='L') && (q[2]=='o'||q[2]=='O') &&
                    (q[3]=='s'||q[3]=='S') && (q[4]=='e'||q[4]=='E')) return 0;
                if ((size_t)(vend - q) >= 10 &&
                    (q[0]=='k'||q[0]=='K') && (q[1]=='e'||q[1]=='E') && (q[2]=='e'||q[2]=='E') &&
                    (q[3]=='p'||q[3]=='P') && q[4]=='-' &&
                    (q[5]=='a'||q[5]=='A') && (q[6]=='l'||q[6]=='L') && (q[7]=='i'||q[7]=='I') &&
                    (q[8]=='v'||q[8]=='V') && (q[9]=='e'||q[9]=='E')) saw_ka = 1;
            }
        }
    }
    return saw_ka;
}
static int rpc_per_ip_readers(void){ return g_threads > 1 ? g_threads - 1 : 1; }
static unsigned long long rpc_src_key(const struct sockaddr_storage* ss){
    const unsigned char* b; size_t n;
    static const unsigned char v6lo[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
    if (ss->ss_family == AF_INET6){ b = ((const struct sockaddr_in6*)ss)->sin6_addr.s6_addr; n = 16; if (!memcmp(b, v6lo, 16)) return 0; }
    else { b = (const unsigned char*)&((const struct sockaddr_in*)ss)->sin_addr.s_addr; n = 4; if (b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] == 1) return 0; }
    unsigned long long h = 1469598103934665603ULL ^ (unsigned long long)ss->ss_family;
    for (size_t i = 0; i < n; i++){ h ^= b[i]; h *= 1099511628211ULL; }
    return h ? h : 1;
}
static pthread_mutex_t g_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_q_cond = PTHREAD_COND_INITIALIZER;
static pthread_t g_workers[256]; static int g_n_workers;

/* ---- -rpcwhitelist / -rpcwhitelistdefault ----
 * CFG-2 (audit 2026-10-23): entries are heap strings with no length or
 * count cap. A user name of 64+ bytes or a method list of 448+ was refused
 * here, the daemon only logged the refusal, and when every entry was
 * refused g_wl_n stayed 0 -- which reads as "no whitelist configured", so
 * Core's implied rpcwhitelistdefault=1 never engaged and every user could
 * call everything. Core has no such limits (httprpc.cpp InitRPCAuthentication
 * keeps a std::set per user). Core's rules, all kept:
 *   - "user" with no ':' gives that user an EMPTY list -- may call nothing --
 *     when it is the user's first entry, and changes nothing after one;
 *   - the method list splits on ',' AND ' ' (SplitString(.., ", ")), so
 *     "user:getblock, help" lists help, not " help";
 *   - several entries for one user intersect. */
typedef struct { char* user; char* methods; } rpc_wl_ent;
static rpc_wl_ent* g_wl; static int g_wl_cap;
static int g_wl_n; static int g_wl_default = -1;
int rpc_whitelist_add(const char* spec){
    if (!spec) return 0;
    const char* c = strchr(spec, ':');
    size_t ul = c ? (size_t)(c - spec) : strlen(spec);
    if (!c){
        /* no list: an empty one for a new user, nothing for a known one */
        for (int i = 0; i < g_wl_n; i++)
            if (strlen(g_wl[i].user) == ul && !memcmp(g_wl[i].user, spec, ul)) return 1;
    }
    if (g_wl_n == g_wl_cap){
        int nc = g_wl_cap ? g_wl_cap * 2 : 16;
        rpc_wl_ent* ne = realloc(g_wl, (size_t)nc * sizeof *ne);
        if (!ne) return 0;
        g_wl = ne; g_wl_cap = nc;
    }
    char* u = strndup(spec, ul);
    char* m = strdup(c ? c + 1 : "");
    if (!u || !m){ free(u); free(m); return 0; }
    g_wl[g_wl_n].user = u; g_wl[g_wl_n].methods = m;
    g_wl_n++;
    return 1;
}
void rpc_whitelist_set_default(int d){ g_wl_default = d; }
void rpc_whitelist_clear(void){
    for (int i = 0; i < g_wl_n; i++){ free(g_wl[i].user); free(g_wl[i].methods); }
    g_wl_n = 0; g_wl_default = -1;
}
static int wl_entry_has(const char* list, const char* method){
    size_t ml = strlen(method);
    if (!ml) return 0;
    for (const char* p = list; p && *p; ){
        size_t n = strcspn(p, ", ");
        if (n == ml && !memcmp(p, method, ml)) return 1;
        p = p[n] ? p + n + 1 : NULL;
    }
    return 0;
}
/* RPC-14 (audit 2026-09-03): Core's effective default is
 *   g_rpc_whitelist_default = GetBoolArg("-rpcwhitelistdefault",
 *                                        !GetArgs("-rpcwhitelist").empty())
 * -- i.e. an EXPLICIT -rpcwhitelistdefault wins, and otherwise the default is
 * "deny users with no entry" exactly when some whitelist exists.
 * g_wl_default is -1 when unset, 0 or 1 when given. */
static int wl_default_effective(void){
    return g_wl_default >= 0 ? g_wl_default : (g_wl_n > 0);
}
/* RPC-14: does this user have a whitelist entry at all? Core's
 * `user_has_whitelist`, which it tests BEFORE parsing the body. */
int rpc_whitelist_user_has(const char* user){
    for (int i = 0; i < g_wl_n; i++)
        if (!strcmp(g_wl[i].user, user ? user : "")) return 1;
    return 0;
}
int rpc_whitelist_denies_everything(const char* user){
    return !rpc_whitelist_user_has(user) && wl_default_effective();
}
int rpc_whitelist_allows(const char* user, const char* method){
    /* RPC-14: this used to `return 1` whenever no -rpcwhitelist entry existed,
     * which FAILS OPEN. With -rpcwhitelistdefault=1 and no entries Core denies
     * EVERY user ("not allowed to call any methods"); this node allowed
     * everyone -- on a configuration an operator would reasonably read as the
     * strictest one available. */
    if (g_wl_n == 0) return !wl_default_effective();
    int seen = 0;
    for (int i = 0; i < g_wl_n; i++){
        if (strcmp(g_wl[i].user, user ? user : "")) continue;
        seen = 1;
        if (!wl_entry_has(g_wl[i].methods, method)) return 0;   /* entries intersect */
    }
    if (seen) return 1;
    /* no whitelist for this user: Core denies unless rpcwhitelistdefault=0 */
    return !wl_default_effective();
}

/* ---- -rpccookieperms ---- */
static int g_cookie_perms = 0;
void rpc_cookie_set_perms(int p){ g_cookie_perms = p < 0 ? 0 : (p > 2 ? 2 : p); }

/* ---------------- base64 decode (RFC 4648) for Basic auth ---------------- */
static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static unsigned char* base64_decode(const char* in, size_t inlen, size_t* outlen) {
    size_t out_cap = (inlen / 4) * 3 + 3;
    unsigned char* out = malloc(out_cap + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i + 1 < inlen; i += 4) {
        int a = b64val(in[i]), b = i+1 < inlen ? b64val(in[i+1]) : -1;
        int c = i+2 < inlen ? b64val(in[i+2]) : -1;
        int d = i+3 < inlen ? b64val(in[i+3]) : -1;
        if (a < 0 || b < 0) { free(out); return NULL; }
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (c >= 0) out[o++] = (unsigned char)(((b & 15) << 4) | (c >> 2));
        if (d >= 0) out[o++] = (unsigned char)(((c & 3) << 6) | d);
    }
    out[o] = 0;
    *outlen = o;
    return out;
}

/* Find a header value (case-insensitive) within the raw header text. Returns a
 * pointer to the value (after ':'), NULL if absent. */
static const char* find_header(const char* headers, size_t hlen,
                               const char* name, size_t namelen) {
    const char* p = headers;
    const char* end = headers + hlen;
    while (p < end) {
        /* ---- The LAST header line has no '\r' inside `hlen` ----
         *
         * Callers pass hlen = hdrend - buf, where hdrend points AT the '\r'
         * of the terminating CRLFCRLF -- which is the final header line's own
         * terminator. So memchr found nothing for that line and this loop used
         * to `break`, making the last header invisible.
         *
         * Two live consequences, both found while building the RPC-4 slow
         * client test. (1) Content-Length is the last header in the request
         * this server's own make_post builds, so it was never found, nv stayed
         * -1, and the read loop stopped WITHOUT waiting for the body: any
         * client that writes headers and body in separate segments -- which is
         * ordinary, and unavoidable once the body exceeds one segment -- got
         * "Parse error". It only ever worked because a small request arrives in
         * one read(). (2) An Authorization header sent last was invisible to
         * auth_ok, so a correctly credentialed client got 401.
         *
         * Treat end-of-buffer as a line end instead of giving up on the line. */
        const char* le = memchr(p, '\r', (size_t)(end - p));
        if (!le) le = end;
        size_t linelen = (size_t)(le - p);
        if (linelen >= namelen + 2 && strncasecmp(p, name, namelen) == 0 && p[namelen] == ':') {
            const char* v = p + namelen + 1;
            while (v < le && (*v == ' ' || *v == '\t')) v++;
            return v;
        }
        if (le == end) break;
        p = le + 2;
    }
    return NULL;
}

/* MED-09: strict HTTP framing parser for Content-Length / Transfer-Encoding.
 * Returns:
 *   1  if a single valid Content-Length in [0, RPC_REQ_MAX] was found (*out_cl set)
 *   0  if no Content-Length header is present (and no Transfer-Encoding)
 *  -1  if framing is invalid/ambiguous (Transfer-Encoding present, duplicate
 *      Content-Length, negative/non-numeric/overflowing Content-Length, or > RPC_REQ_MAX). */
static int parse_content_length(const char* headers, size_t hlen, size_t max_len, long* out_cl) {
    const char* p = headers;
    const char* end = headers + hlen;
    int seen_cl = 0;
    long cl_val = 0;
    while (p < end) {
        const char* le = memchr(p, '\r', (size_t)(end - p));
        if (!le) le = end;
        size_t linelen = (size_t)(le - p);
        if (linelen >= 18 && strncasecmp(p, "Transfer-Encoding:", 18) == 0) {
            return -1; /* reject chunked/TE to prevent HTTP request smuggling */
        }
        if (linelen >= 15 && strncasecmp(p, "Content-Length:", 15) == 0) {
            if (seen_cl) return -1; /* reject duplicate Content-Length headers */
            const char* v = p + 15;
            while (v < le && (*v == ' ' || *v == '\t')) v++;
            const char* vend = le;
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
            if (v >= vend) return -1;
            unsigned long long acc = 0;
            for (const char* q = v; q < vend; q++) {
                if (*q < '0' || *q > '9') return -1;
                acc = acc * 10ULL + (unsigned long long)(*q - '0');
                if (acc > (unsigned long long)max_len) return -1;
            }
            seen_cl = 1;
            cl_val = (long)acc;
        }
        if (le == end) break;
        p = le + 2;
    }
    if (seen_cl && out_cl) *out_cl = cl_val;
    return seen_cl;
}

/* ---- RPC cookie authentication (Core's default) --------------------------
 * A password in the config file is a long-lived shared secret that every
 * client needs a copy of. Core's default instead writes a fresh random
 * credential to <datadir>/.cookie at 0600 on every start and deletes it on
 * exit, so a local client reads it from the filesystem and nothing durable
 * has to be distributed. This node had no such option: the plaintext
 * password was the ONLY way in.
 *
 * Format is Core's exactly -- "__cookie__:<64 hex>" with no trailing newline
 * -- so bitcoin-cli and any Core-compatible tooling authenticate unchanged. */
/* ---- rpcauth: hashed credentials, so no plaintext password in the config ---
 * Core's format, unchanged: -rpcauth=<user>:<salt>$<hmac-sha256-hex>, where
 * the HMAC is keyed by the SALT over the PASSWORD. Repeatable. Generated by
 * Core's share/rpcauth/rpcauth.py, so an operator's existing entries work
 * here verbatim.
 *
 * This is the last piece that made rpcuser/rpcpassword mandatory. Cookie auth
 * already removed the need for a shared secret between a local client and the
 * node; rpcauth removes the plaintext from the config file for the cases where
 * a fixed credential is genuinely wanted. */
#define RPC_MAX_AUTH 8
static struct { char user[256]; char salt[64]; char hash[65]; } g_rpcauth[RPC_MAX_AUTH];
static int g_n_rpcauth;

/* HMAC-SHA256 now lives in crypto_hkdf.c: BIP324's handshake needs the same
 * primitive, and two copies of a keyed hash is the shape that ends with one
 * of them quietly diverging. */

/* Register one -rpcauth value. 1 on success, 0 if malformed (which is
 * REPORTED by the caller, never silently dropped -- an operator who mistypes
 * a credential must not end up with a node that quietly accepts nothing). */
int rpc_auth_add(const char* spec){
    if (!spec || g_n_rpcauth >= RPC_MAX_AUTH) return 0;
    const char* colon = strchr(spec, ':');
    if (!colon) return 0;
    const char* dollar = strchr(colon + 1, '$');
    if (!dollar) return 0;
    size_t ul = (size_t)(colon - spec);
    size_t sl = (size_t)(dollar - colon - 1);
    size_t hl = strlen(dollar + 1);
    if (!ul || ul >= sizeof g_rpcauth[0].user) return 0;
    if (!sl || sl >= sizeof g_rpcauth[0].salt) return 0;
    if (hl != 64) return 0;                       /* sha256 hex, exactly */
    memcpy(g_rpcauth[g_n_rpcauth].user, spec, ul);      g_rpcauth[g_n_rpcauth].user[ul] = 0;
    memcpy(g_rpcauth[g_n_rpcauth].salt, colon + 1, sl); g_rpcauth[g_n_rpcauth].salt[sl] = 0;
    memcpy(g_rpcauth[g_n_rpcauth].hash, dollar + 1, 64); g_rpcauth[g_n_rpcauth].hash[64] = 0;
    g_n_rpcauth++;
    return 1;
}
int rpc_auth_count(void){ return g_n_rpcauth; }
void rpc_auth_clear(void){ g_n_rpcauth = 0; }

#define RPC_COOKIE_USER "__cookie__"
static char g_cookie_pass[65];          /* 64 hex + NUL; empty = no cookie */
static char g_cookie_path[512];

/* Compare in time independent of WHERE the mismatch is. The previous
 * comparison returned early on a length mismatch and used memcmp, so both
 * the length and a matching prefix were observable. The listener is
 * loopback-only, which makes this low severity, not a non-issue. */
static int ct_eq(const unsigned char* a, size_t alen,
                 const char* b, size_t blen) {
    unsigned diff = (unsigned)(alen ^ blen);
    size_t n = alen < blen ? alen : blen;
    for (size_t i = 0; i < n; i++) diff |= (unsigned)(a[i] ^ (unsigned char)b[i]);
    /* fold the tail of the longer side in so the loop count depends only on
     * the shorter length, never on where the bytes stop matching */
    for (size_t i = n; i < alen; i++) diff |= (unsigned)a[i];
    for (size_t i = n; i < blen; i++) diff |= (unsigned)(unsigned char)b[i];
    return diff == 0;
}

/* Write <path> with a fresh credential at 0600. 1 on success. */
int rpc_cookie_write(const char* path) {
    if (!path || !*path) return 0;
    unsigned char r[32];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t got = read(fd, r, sizeof r);
    close(fd);
    if (got != (ssize_t)sizeof r) return 0;
    static const char* H = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { g_cookie_pass[i*2] = H[r[i] >> 4]; g_cookie_pass[i*2+1] = H[r[i] & 15]; }
    g_cookie_pass[64] = 0;
    /* O_EXCL would refuse to start after an unclean shutdown left a stale
     * cookie, so replace it -- but create at 0600 from the outset rather
     * than chmod'ing afterwards, which would leave a readable window. */
    unlink(path);
    int cf = open(path, O_WRONLY | O_CREAT | O_TRUNC, g_cookie_perms == 2 ? 0644 : (g_cookie_perms == 1 ? 0640 : 0600));
    if (cf < 0) { g_cookie_pass[0] = 0; return 0; }
    char line[128];
    int n = snprintf(line, sizeof line, "%s:%s", RPC_COOKIE_USER, g_cookie_pass);
    int ok = (write(cf, line, (size_t)n) == n);
    close(cf);
    if (!ok) { unlink(path); g_cookie_pass[0] = 0; return 0; }
    snprintf(g_cookie_path, sizeof g_cookie_path, "%s", path);
    return 1;
}

void rpc_cookie_remove(void) {
    if (g_cookie_path[0]) unlink(g_cookie_path);
    g_cookie_path[0] = 0;
    memset(g_cookie_pass, 0, sizeof g_cookie_pass);
}

/* Verify Authorization: Basic <user:pass> against the configured credentials. */
/* RPC-2 (audit 2026-09-03): THREAD-LOCAL, not process-global.
 *
 * The old comment -- "one connection at a time per worker" -- described the
 * invariant this needs, and the variable did not have it. Since the 16-thread
 * RPC pool landed on 2026-09-01, up to 16 workers run service_conn ->
 * auth_ok -> the wl_forbidden copy concurrently, with nothing between the
 * write here and the read there but a return. Thread A authenticating as
 * `alice` (whitelist: getblockcount) while thread B authenticates as `admin`
 * could copy B's name, or the empty string B cleared it to, and evaluate A's
 * whitelist for the wrong principal -- in either direction.
 *
 * __thread makes the stated invariant real: each worker gets its own, and the
 * write and the read are the same thread's. Threading an out-parameter
 * through auth_ok's four call sites would do the same thing with more
 * surface; this is the smaller change and the comment now matches the code. */
static __thread char* g_last_auth_user;   /* bmc_osx: heap TLS scratch (BMC_TLS_BUF: freed at thread exit), not a Mach-O TLV array */
static int auth_ok(const char* headers, size_t hlen,
                   const char* user, const char* pass) {
    /* H-04: match node_config.h rpcuser[256] so >=64-char usernames are never
     * truncated before rpc_whitelist_check(). */
    BMC_TLS_BUF(g_last_auth_user, 256);
    g_last_auth_user[0] = 0;
    const char* auth = find_header(headers, hlen, "Authorization", 13);
    if (!auth) return 0;
    if (strncmp(auth, "Basic ", 6) != 0) return 0;
    const char* cred64 = auth + 6;
    const char* q = cred64;
    while (q < headers + hlen && *q != '\r' && *q != '\n') q++;
    size_t credlen = (size_t)(q - cred64);
    size_t declen = 0;
    unsigned char* decoded = base64_decode(cred64, credlen, &declen);
    if (!decoded) return 0;
    unsigned char* colon = memchr(decoded, ':', declen);
    int ok = 0;
    if (colon) {
        size_t ulen = (size_t)(colon - decoded);
        size_t plen = declen - ulen - 1;
        /* the configured user/pass, and -- when one was emitted -- the
         * cookie. Both arms run so acceptance does not leak which matched. */
        int by_pass   = ct_eq(decoded, ulen, user, strlen(user)) &
                        ct_eq(colon + 1, plen, pass, strlen(pass));
        int by_cookie = g_cookie_pass[0] &&
                        (ct_eq(decoded, ulen, RPC_COOKIE_USER, strlen(RPC_COOKIE_USER)) &
                         ct_eq(colon + 1, plen, g_cookie_pass, strlen(g_cookie_pass)));
        /* an empty configured password must never authenticate an empty one */
        if (!*pass) by_pass = 0;
        /* -rpcauth entries: HMAC-SHA256(salt, password) compared to the
         * stored hex. Every entry is checked so acceptance does not leak
         * which one matched, same reason both arms above always run. */
        int by_auth = 0;
        for (int i = 0; i < g_n_rpcauth; i++){
            unsigned char mac[32]; char hex[65];
            hmac_sha256(mac, (const unsigned char*)g_rpcauth[i].salt, strlen(g_rpcauth[i].salt),
                        colon + 1, plen);
            static const char* H = "0123456789abcdef";
            for (int b = 0; b < 32; b++){ hex[b*2] = H[mac[b] >> 4]; hex[b*2+1] = H[mac[b] & 15]; }
            hex[64] = 0;
            by_auth |= ct_eq(decoded, ulen, g_rpcauth[i].user, strlen(g_rpcauth[i].user)) &
                       ct_eq((const unsigned char*)hex, 64, g_rpcauth[i].hash, 64);
        }
        ok = (by_pass | by_cookie | by_auth);
        if (ok){ size_t n = ulen < 255 ? ulen : 255;
                 memcpy(g_last_auth_user, decoded, n); g_last_auth_user[n] = 0; }
    }
    free(decoded);
    return ok;
}


/* Test hook: auth_ok is static because nothing outside this file should be
 * making authentication decisions. tests/test_core_parity.c needs to assert
 * that the cookie is accepted and a wrong one is not, which is exactly an
 * authentication decision -- so it gets a named door rather than the header
 * being widened for everyone. */
int rpc_auth_ok_for_test(const char* hdrs, unsigned long hlen,
                         const char* user, const char* pass){
    return auth_ok(hdrs, (size_t)hlen, user, pass);
}

/* Deep-copy an rj_val via the serializer round-trip. */
/* RPC-16 (audit 2026-09-03): this used to round-trip the value through a
 * 64 KiB stack buffer -- rj_write into tmp[65536], then rj_parse back -- and
 * returned NULL for anything larger. The only caller is build_reply's `id`
 * echo, and the request cap is 9 MiB, so a client sending a legitimately
 * large id got its id silently replaced with `null` in the reply. A JSON-RPC
 * client that matches replies to requests by id then cannot match its own
 * reply.
 *
 * rj_clone does the same job structurally, with no buffer and no cap, and has
 * been in rpc_json.c the whole time. The serialise-and-reparse was doing
 * strictly more work to achieve strictly less. */
static rj_val* rj_dup(const rj_val* v) {
    return rj_clone(v);
}

/* Build a JSON-RPC reply per Core JSONRPCReplyObj. `result` is consumed on
 * success. `id` echoed (deep-copied) only when include_id. */
static rj_val* build_reply(rj_val* result, int is_error, long error_code,
                           const char* error_msg, int v2,
                           const rj_val* id, int include_id) {
    rj_val* obj = rj_obj();
    if (v2) rj_obj_set(obj, "jsonrpc", rj_str("2.0"));
    if (is_error) {
        rj_val* err = rj_obj();
        rj_obj_set(err, "code", rj_numf("%ld", error_code));
        rj_obj_set(err, "message", rj_str(error_msg ? error_msg : ""));
        if (!v2) rj_obj_set(obj, "result", rj_null());
        rj_obj_set(obj, "error", err);
    } else {
        rj_obj_set(obj, "result", result ? result : rj_null());
        if (!v2) rj_obj_set(obj, "error", rj_null());
    }
    if (include_id) {
        if (id) rj_obj_set(obj, "id", rj_dup(id));
        else    rj_obj_set(obj, "id", rj_null());
    }
    return obj;
}

/* Snap JSON-RPC version: V2 when jsonrpc=="2.0". Sets *invalid_version for a
 * non-string or unsupported version string. */
static int request_is_v2(const rj_val* req, int* invalid_version) {
    *invalid_version = 0;
    rj_val* jv = rj_obj_get(req, "jsonrpc");
    if (!jv || jv->typ == RJ_NULL) return 0;
    if (jv->typ != RJ_STR) { *invalid_version = 1; return 0; }
    if (!strcmp(jv->str, "2.0")) return 1;
    if (!strcmp(jv->str, "1.0")) return 0;
    *invalid_version = 1;
    return 0;
}

static int parse_method(const rj_val* req, const char** method,
                        const rj_val** params, long* ec, const char** em) {
    rj_val* m = rj_obj_get(req, "method");
    if (!m || m->typ == RJ_NULL) { *ec = RPC_INVALID_REQUEST; *em = "Missing method"; return 0; }
    if (m->typ != RJ_STR) { *ec = RPC_INVALID_REQUEST; *em = "Method must be a string"; return 0; }
    *method = m->str;
    *params = rj_obj_get(req, "params");
    return 1;
}

/* write all of [p, p+n) or fail: a short write on a reply is a corrupt
 * reply, which was silently possible for the header before 2026-09-02 */
static int write_all(int fd, const void* p, size_t n){
    const unsigned char* b = (const unsigned char*)p;
    while (n){ ssize_t w = write(fd, b, n); if (w <= 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}
static const char* status_text(int s) {
    switch (s) {
        case HTTP_OK: return "OK";
        case HTTP_NO_CONTENT: return "No Content";
        case HTTP_BAD_REQUEST: return "Bad Request";
        case HTTP_UNAUTHORIZED: return "Unauthorized";
        case HTTP_NOT_FOUND: return "Not Found";
        case HTTP_BAD_METHOD: return "Method Not Allowed";
        default: return "Internal Server Error";
    }
}

/* Dispatch a parsed JSON-RPC request object and write the exact HTTP reply. */
static int wl_forbidden(const char* user, const char* body, size_t blen){
    /* -rpcwhitelist: Core answers HTTP 403 with an empty body when the
     * authenticated user may not call the method. Checked on the raw body
     * before parsing so a forbidden call never reaches the dispatcher. */
    /* RPC-14: Core tests `user_has_whitelist` FIRST and answers 403 before it
     * parses anything -- a user with no entry is not allowed to call ANY
     * method, so the body is irrelevant. This node parsed first and only
     * forbade a well-formed object naming a disallowed method, so the same
     * user sending an unparseable body, or an object whose `method` is
     * missing or not a string, got a parse/-32600 error instead of the 403
     * Core sends. Same verdict for every body now, decided before the parse. */
    if (rpc_whitelist_denies_everything(user)) return 1;
    if (g_wl_n == 0) return 0;
    rj_val* req = rj_parse(body, blen);
    if (!req) return 0;
    int forbid = 0;
    if (req->typ == RJ_OBJ){
        rj_val* m = rj_obj_get(req, "method");
        if (m && m->typ == RJ_STR && m->str && !rpc_whitelist_allows(user, m->str)) forbid = 1;
    } else if (req->typ == RJ_ARR){
        /* RPC-6: a batch is checked ELEMENT BY ELEMENT, as Core does
         * (httprpc.cpp: "Check authorization for each request's method").
         * One forbidden member forbids the whole batch -- the 403 is written
         * before anything executes, so a whitelisted method cannot be smuggled
         * past by burying it in an array with a permitted one. A non-object
         * member is left alone here; it becomes a per-element error object in
         * the batch reply below, at HTTP 200. */
        for (size_t i = 0; i < req->nitems && !forbid; i++){
            const rj_val* e = req->items[i];
            if (!e || e->typ != RJ_OBJ) continue;
            rj_val* m = rj_obj_get(e, "method");
            if (m && m->typ == RJ_STR && m->str && !rpc_whitelist_allows(user, m->str)) forbid = 1;
        }
    }
    rj_free(req);
    return forbid;
}
/* Execute ONE JSON-RPC request object and build its reply.
 *
 * Split out of handle_request for RPC-6 so the batch path can reuse it. Two
 * contracts differ from the old inline code and matter to the caller:
 *
 *   - it does NOT free `req`. A batch element is owned by the array around
 *     it, and freeing it here would double-free at the end of handle_request.
 *   - *status is the status the SINGLE-request path would send. A batch
 *     ignores it: Core answers every batch HTTP 200 and carries each
 *     element's failure as an error OBJECT inside the array ("Batches never
 *     throw HTTP errors, they are always just included in HTTP OK
 *     responses" -- httprpc.cpp).
 *
 * A non-object where a request belongs is Core's RPC_INVALID_REQUEST
 * "Invalid Request object" (rpc/request.cpp JSONRPCRequest::parse), NOT the
 * top-level -32700; only a top level that is neither object nor array gets
 * that one.
 */
/* method classes: see rpc_method_class below */
enum { RPC_CLASS_FAST = 1, RPC_CLASS_NOLOCK = 2, RPC_CLASS_SHARED = 3, RPC_CLASS_EXCL = 4 };
static void exec_lock(void);
static void exec_rlock(void);
static void exec_unlock(void);
static int  rpc_method_class(const char* m);
static int  rpc_method_class_p(const char* m, const rj_val* params);
static __thread const char* g_exec_label;   /* defined with the lock below */
static __thread char g_exec_ctx[160];
static rj_val* exec_one(rj_val* req, int* status, int* is_notification) {
    *status = HTTP_OK;
    *is_notification = 0;
    if (!req || req->typ != RJ_OBJ) {
        *status = HTTP_BAD_REQUEST;
        return build_reply(NULL, 1, RPC_INVALID_REQUEST,
                           "Invalid Request object", /*v2*/0, NULL, 1);
    }
    rj_val* reply = NULL;
    int invalid_version = 0;
    int v2 = request_is_v2(req, &invalid_version);
    rj_val* id = rj_obj_get(req, "id");
    int has_id = (id != NULL);

    if (invalid_version) {
        reply = build_reply(NULL, 1, RPC_INVALID_REQUEST,
                            "JSON-RPC version not supported", /*v2*/0, id, has_id);
        *status = HTTP_BAD_REQUEST;
    } else {
        const char* method = NULL; const rj_val* params = NULL;
        long ec = 0; const char* em = NULL;
        if (!parse_method(req, &method, &params, &ec, &em)) {
            reply = build_reply(NULL, 1, ec, em, /*v2*/0, id, has_id);
            *status = HTTP_BAD_REQUEST; /* -32600 -> 400 */
        } else {
            rj_val* result = NULL; long dec = 0; const char* dem = NULL;
            /* named arguments to positions first (Core: transformNamedArguments,
             * 2026-11-06), so the lock class and the handler both see the array */
            rj_val* named = NULL; int ok = 0;
            if (rpc_named_params(method, params, &named, &dec, &dem)){
                if (named) params = named;
                /* the lock this METHOD needs, held for its dispatch only -- a
                 * batch takes it per entry (see rpc_method_class) */
                int cls = rpc_method_class_p(method, params);
                g_exec_label = method; g_exec_ctx[0] = 0;   /* who to name if this hold or wait is slow */
                if (cls == RPC_CLASS_EXCL) exec_lock(); else if (cls == RPC_CLASS_SHARED) exec_rlock();
                ok = rpc_dispatch(method, params, g_wallet, &result, &dec, &dem);
                if (cls == RPC_CLASS_EXCL || cls == RPC_CLASS_SHARED) exec_unlock();
                g_exec_label = 0;
            }
            rj_free(named);
            /* A V2 NOTIFICATION (no id) gets no response whatever the
             * method did. This flag used to be set only on the success
             * path, so a notification whose method FAILED was answered
             * with a full error body -- a spec violation that stayed
             * invisible while the only method the tests notified with
             * always succeeded. Core decides the same way, after
             * execution and regardless of outcome (httprpc.cpp: "Even
             * though we do execute notifications, we do not respond to
             * them"). */
            if (v2 && !has_id) *is_notification = 1;
            if (ok) {
                reply = build_reply(result, 0, 0, NULL, v2, id, has_id);
                *status = HTTP_OK;
            } else {
                if (v2) {
                    reply = build_reply(NULL, 1, dec, dem, 1, id, has_id);
                    *status = HTTP_OK; /* V2 catches errors as HTTP 200 */
                } else {
                    reply = build_reply(NULL, 1, dec, dem, 0, id, has_id);
                    if (dec == RPC_METHOD_NOT_FOUND) *status = HTTP_NOT_FOUND;
                    else if (dec == RPC_INVALID_REQUEST) *status = HTTP_BAD_REQUEST;
                    else *status = HTTP_INTERNAL_SERVER_ERROR;
                }
            }
        }
    }
    return reply;
}

/* Build the reply for one request, then write the HTTP response (2026-10-07:
 * streamed -- see render_request).
 *
 * It used to take the client fd and write the reply itself -- while holding
 * g_exec_lock, because both call sites wrap it in that lock. Execution is
 * deliberately serial here (the wallet and chain handlers are not
 * concurrent-safe), so every byte of that socket write was time no other RPC
 * could run. A reply is routinely megabytes (getblock verbosity 2,
 * getaddresstxids at its cap is ~6.6 MB), and a client that simply stops
 * reading applies TCP backpressure until the 30 s SO_SNDTIMEO fires -- so one
 * slow or malicious authenticated client could hold the single execution lock
 * for 30 seconds at a time and stall every other caller, including the
 * monitoring that would have shown it.
 *
 * Rendering needs the lock; writing to a socket does not. Separating them
 * takes network I/O out of the critical section entirely, and the serial
 * execution contract is untouched. (Since 2026-09-19 the lock is taken per
 * method inside exec_one, so by the time a reply is written no lock is held
 * -- which is what lets render_request stream it.) */
/* 2026-10-06 (plan A5): one JSON arena per request on the thread that
 * renders it -- the parsed request, the result tree and the reply wrapper
 * are bump-allocated and released together after the body is written.
 * getblock verbosity 2 on a full block built ~400,000 values through
 * malloc and freed them one by one: a third of its render time.
 *
 * 2026-10-07: the body is STREAMED from the reply tree to the client, through
 * one 64 KB buffer, instead of being serialized into a buffer that grew by
 * doubling and then copied behind the headers into a second one. A 39 MB
 * verbose getrawmempool had 64 MB + 39 MB of body in memory next to its
 * arena. Content-Length is still exact: the tree is measured first
 * (rj_measure, a pass that writes nothing). The cost is that the arena now
 * lives until the client has read the reply -- it was freed before the write
 * -- but it never outweighed the two body copies it replaces. A small reply
 * still goes out in one write(), headers and body together. */
#define RPC_OUT_CHUNK 65536
typedef struct {
    int fd;                          /* the client; -1 = collect into mem (the probe) */
    char* mem; size_t mlen, mcap;
    char* buf; size_t n;             /* RPC_OUT_CHUNK bytes */
    int failed;                      /* the client is gone: drop the rest */
} rpc_out;
static int ro_emit(rpc_out* o, const char* p, size_t n){
    if (o->failed) return -1;
    if (o->fd >= 0){ if (write_all(o->fd, p, n) != 0) o->failed = 1; }
    else {
        if (o->mlen + n + 1 > o->mcap){
            size_t c = o->mcap ? o->mcap : RPC_OUT_CHUNK;
            while (c < o->mlen + n + 1) c *= 2;
            char* m = realloc(o->mem, c);
            if (!m){ o->failed = 1; return -1; }
            o->mem = m; o->mcap = c;
        }
        memcpy(o->mem + o->mlen, p, n); o->mlen += n; o->mem[o->mlen] = 0;
    }
    return o->failed ? -1 : 0;
}
static int ro_flush(rpc_out* o){
    int r = o->n ? ro_emit(o, o->buf, o->n) : (o->failed ? -1 : 0);
    o->n = 0;
    return r;
}
static int ro_put(void* ctx, const char* p, size_t n){
    rpc_out* o = (rpc_out*)ctx;
    if (o->failed) return -1;
    if (o->n + n > RPC_OUT_CHUNK){
        if (ro_flush(o) != 0) return -1;
        if (n >= RPC_OUT_CHUNK) return ro_emit(o, p, n);   /* a big piece goes straight out */
    }
    memcpy(o->buf + o->n, p, n); o->n += n;
    return 0;
}
static rj_val* request_reply_parsed(rj_val* req, int* status_out);
static rj_val* request_reply(const char* body, size_t blen, int* status_out);
static long g_last_render_arena_bytes = -1;   /* test seam: the arena's size when the last reply was written (-1 = no arena) */
static __thread char* t_rpc_out_buf = NULL;
static char* rpc_tls_out_buf(void){
    if (!t_rpc_out_buf) t_rpc_out_buf = malloc(RPC_OUT_CHUNK);
    return t_rpc_out_buf;
}
static void render_reply_to(rj_val* reply, int status, rpc_out* o, int keep_alive){
    /* RPC-10 (audit 2026-09-03): Core appends a newline to every reply
     * body -- httprpc.cpp's `req->WriteReply(HTTP_OK, reply.write() + "\n")`
     * -- so "Core-bit-exact" was off by one byte. Only when there IS a
     * reply: a v2 notification is a 204 with no body at all, and
     * test_rpc_server's "no body" case asserts the response ends at the
     * header terminator. */
    long bodylen = reply ? rj_measure(reply, 0) + 1 : 0;
    char hdr[256];
    int hl;
    if (keep_alive){
        hl = snprintf(hdr, sizeof hdr,
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %ld\r\n"
            "Connection: keep-alive\r\n"
            "Keep-Alive: timeout=%d, max=%d\r\n"
            "\r\n",
            status, status_text(status), bodylen, RPC_KA_IDLE_S, RPC_KA_MAX_USES);
    } else {
        hl = snprintf(hdr, sizeof hdr,
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %ld\r\n"
            "Connection: close\r\n"
            "\r\n",
            status, status_text(status), bodylen);
    }
    ro_put(o, hdr, (size_t)hl);
    if (reply){ rj_write_to(reply, 0, ro_put, o); ro_put(o, "\n", 1); }
    ro_flush(o);
}
static void render_request(const char* body, size_t blen, rpc_out* o) {
    rj_arena_begin();
    int status = HTTP_OK;
    rj_val* reply = request_reply(body, blen, &status);
    render_reply_to(reply, status, o, 0);
    g_last_render_arena_bytes = rj_arena_bytes();
    rj_arena_end();
}
/* Answer one request on cfd. If keep_alive is 0, closes cfd.
 * Returns 1 if write succeeded, 0 on write failure / OOM. */
static int respond_ka(int cfd, const char* body, size_t blen, int keep_alive) {
    char* obuf = rpc_tls_out_buf();
    int ok = 0;
    if (obuf){
        rj_arena_begin();
        int status = HTTP_OK;
        rj_val* reply = request_reply(body, blen, &status);
        rpc_out o = { .fd = cfd, .buf = obuf };
        render_reply_to(reply, status, &o, keep_alive);
        ok = !o.failed;
        g_last_render_arena_bytes = rj_arena_bytes();
        rj_arena_end();
    }
    if (!keep_alive || !ok) close(cfd);
    return ok;
}
static void respond(int cfd, const char* body, size_t blen) {
    (void)respond_ka(cfd, body, blen, 0);
}
/* test seam: render one body in this process and report the arena's size */
long rpc_render_probe(const char* body, unsigned long blen, char** out, unsigned long* outlen){
    rpc_out o = { .fd = -1, .buf = malloc(RPC_OUT_CHUNK) };
    if (o.buf) render_request(body, (size_t)blen, &o);
    free(o.buf);
    if (out) *out = o.mem; else free(o.mem);
    if (outlen) *outlen = o.mlen;
    return g_last_render_arena_bytes;
}
static rj_val* request_reply_parsed(rj_val* req, int* status_out) {
    int status = HTTP_OK;
    int is_v2_notification = 0;
    rj_val* reply = NULL;

    if (!req) {
        /* non-parseable body: version unknown -> V1 reply, HTTP 500 */
        reply = build_reply(NULL, 1, RPC_PARSE_ERROR, "Parse error", /*v2*/0, NULL, 1);
        status = HTTP_INTERNAL_SERVER_ERROR;
    } else if (req->typ == RJ_OBJ) {
        reply = exec_one(req, &status, &is_v2_notification);
        rj_free(req); req = NULL;
    } else if (req->typ == RJ_ARR) {
        rj_val* arr = rj_arr();
        for (size_t i = 0; i < req->nitems; i++) {
            int st = HTTP_OK, notif = 0;
            rj_val* r = exec_one(req->items[i], &st, &notif);
            if (notif) { if (r) rj_free(r); continue; }
            rj_arr_push(arr, r ? r : rj_null());
        }
        status = HTTP_OK;
        if (arr->nitems == 0 && req->nitems > 0) {
            rj_free(arr);
            reply = NULL;
            status = HTTP_NO_CONTENT;
        } else {
            reply = arr;
        }
        rj_free(req); req = NULL;
    } else {
        reply = build_reply(NULL, 1, RPC_PARSE_ERROR, "Top-level object parse error", /*v2*/0, NULL, 1);
        status = HTTP_INTERNAL_SERVER_ERROR;
        rj_free(req); req = NULL;
    }

    if (is_v2_notification && reply) { rj_free(reply); reply = NULL; status = HTTP_NO_CONTENT; }
    *status_out = status;
    return reply;
}
static rj_val* request_reply(const char* body, size_t blen, int* status_out) {
    return request_reply_parsed(rj_parse(body, blen), status_out);
}

/* Serve one connection: read the full request, authenticate, dispatch.
 *
 * REQUEST BUFFER (2026-08-25): was a fixed 256KB stack array, which silently
 * truncated anything larger -- submitblock's hex payload alone can be ~8MB
 * (a 4MB-weight block). Now a heap buffer growing on demand up to
 * RPC_REQ_MAX; oversize requests are dropped (connection closed) rather
 * than half-parsed. The header-end scan resumes where the last read left
 * off instead of rescanning from byte 0 (quadratic at MB sizes). */
#define RPC_REQ_MAX (9u<<20)     /* 8MB hex block + JSON + headers, with margin */

/* ---- getblocktemplate longpoll (BIP22) -------------------------------------
 * EXECUTION is deliberately SERIAL -- every handler runs under g_exec_lock,
 * because the wallet and chain handlers are not concurrent-safe. The ACCEPT
 * side is not: it has been a worker pool since 2026-09-01, so connections are
 * accepted and read concurrently and only the dispatch is serialised.
 * (RPC-19, audit 2026-09-03: this said "the accept loop is deliberately
 * serial", which stopped being true when the pool landed. The distinction
 * matters -- RPC-12 is about how long that ONE execution lock is held, and a
 * reader who believes accepting is serial too will look for the wrong
 * bottleneck.) A longpoll request therefore cannot
 * simply block inside its handler -- it would stall every other RPC. Instead
 * a request whose body carries a "longpollid" is handed to a detached waiter
 * thread that (a) polls the CHAIN TIP through a shared-state-free primitive
 * -- a direct pread of index.dat's last 48-byte record, whose first 32 bytes
 * are the tip hash -- and (b) only after the tip differs from the
 * longpollid's embedded prev-hash (or a 60s cap; Core also wakes on
 * substantial mempool change -- divergence, documented here) re-enters the
 * SERIAL execution path by taking the same mutex the accept loop holds
 * around every handler. Handlers therefore never run concurrently. */
/* 2026-09-17: a READER/WRITER lock, not a mutex.
 *
 * Execution stayed serial because the wallet and chain handlers are not
 * concurrent-safe -- they share a store handle, one block buffer, and per-query
 * caches. That is still true, and every one of those handlers still takes the
 * WRITE side, so nothing about them changes.
 *
 * But a handful of the most-polled methods share none of it, and the exec lock
 * was never what protected them:
 *   - getpeerinfo / getconnectioncount / getnetworkinfo read the shared peer
 *     tables and g_node_status, which the download worker writes WITHOUT this
 *     lock (dl_publish_peer_table) -- so the lock never guarded them against
 *     their writer; it only serialised them against unrelated RPCs.
 *   - getmempoolinfo is guarded by the MEMPOOL's own lock (mp_lock/mp_unlock),
 *     which it takes itself.
 * None of the four holds static scratch. They now take the read side and run
 * concurrently with each other.
 *
 * Writer-preferring on purpose: with glibc's default a steady stream of these
 * polls would starve submitblock behind them.
 *
 * 2026-09-19: three of the four (the peer-table readers) and six chain methods
 * now take NO side of this lock, and the lock is taken per METHOD inside
 * exec_one rather than around a whole request -- see rpc_method_class. */
static pthread_rwlock_t g_exec_lock;
static void exec_lock_init(void){
    pthread_rwlockattr_t a;
    pthread_rwlockattr_init(&a);
#ifdef PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
    pthread_rwlockattr_setkind_np(&a, PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP);
#endif
    pthread_rwlock_init(&g_exec_lock, &a);
    pthread_rwlockattr_destroy(&a);
}
/* ---- how each METHOD executes (2026-09-19) ----------------------------------
 * Four classes, decided per method -- and so per batch ENTRY, not per request:
 *
 *   FAST    no execution lock, and bounded: run on the connection's own
 *           intake thread. uptime, getblockcount, getbestblockhash,
 *           getblockchaininfo, getdifficulty, getindexinfo (rpc_chain.c's fast
 *           lane: a private store handle under its own mutex), and
 *           getpeerinfo / getconnectioncount / getnetworkinfo (the shared peer
 *           tables, which the download worker writes without this lock anyway).
 *   NOLOCK  no execution lock, but possibly slow: getchaintxstats (its own
 *           lane; the first build walks the chain once) and the waitfor*
 *           family (a private handle per call; up to 30 s).
 *   SHARED  the read side: getmempoolinfo (the mempool's own lock guards it).
 *   EXCL    the write side: everything else -- the handlers that share
 *           rpc_chain's g_st, block buffer and caches, the wallet, submitters.
 *
 * WHY. Until today every one of these took the write lock but the four
 * SHARED ones, so one slow call stalled them all: on run 27 (IBD, 2026-09-19)
 * uptime took 44 s and getblockcount/getindexinfo/getchaintxstats each more
 * than 60 s, behind getindexinfo rescanning a 61 GB index tail and
 * getchaintxstats re-walking 780k blocks per new tip -- and the writer-
 * preferring rwlock parked even the SHARED readers behind the queued writers.
 *
 * A method goes on the FAST or NOLOCK list only when its handler has been
 * made independent of what the write lock protects (see "lanes" in
 * rpc_chain.c). Adding one without that is a data race, not a slow query. */
extern int rpc_node_method_lane(const char*) __attribute__((weak));   /* rpc_node.c: the mempool lane (2026-09-30); absent in some unit tests */
static int rpc_method_class_p(const char* m, const rj_val* params);
static int rpc_method_class(const char* m){ return rpc_method_class_p(m, NULL); }
/* 2026-10-05: with the params in hand a method may pick a lane by them
 * (getrawtransaction at verbosity < 2 runs in the txindex lane). */
static int rpc_method_class_p(const char* m, const rj_val* params){
    int lane = params ? rpc_chain_method_lane_p(m, params) : rpc_chain_method_lane(m);
    if (!lane && rpc_node_method_lane) lane = rpc_node_method_lane(m);
    if (lane == 1) return RPC_CLASS_FAST;
    if (lane == 2) return RPC_CLASS_NOLOCK;
    if (!strcmp(m, "getpeerinfo") || !strcmp(m, "getconnectioncount") || !strcmp(m, "getnetworkinfo"))
        return RPC_CLASS_FAST;
    /* echo touches no shared state: Core Lightning's startup probe must not
     * queue behind a slow call holding the execution lock */
    if (!strcmp(m, "echo") || !strcmp(m, "echojson") || !strcmp(m, "echoipc") ||
        !strcmp(m, "abortrescan"))
        return RPC_CLASS_FAST;
    return RPC_CLASS_EXCL;   /* getmempoolinfo took the read side until 2026-09-30; it is in the mempool lane now */
}
/* Can this whole request run on the intake thread? Only when EVERY entry is
 * FAST: a single object, or a non-empty batch of them. Anything else --
 * including an unparseable body, which renders an error -- goes to the
 * execution pool, so no intake thread ever waits on the execution lock. */
static int rpc_req_is_fast(const rj_val* req){
    if (!req) return 0;
    int yes = 0;
    if (req->typ == RJ_OBJ){
        rj_val* m = rj_obj_get((rj_val*)req, "method");
        yes = m && m->typ == RJ_STR && m->str && rpc_method_class(m->str) == RPC_CLASS_FAST;
    } else if (req->typ == RJ_ARR && req->nitems > 0){
        yes = 1;
        for (size_t i = 0; i < req->nitems && yes; i++){
            const rj_val* e = req->items[i];
            rj_val* m = (e && e->typ == RJ_OBJ) ? rj_obj_get((rj_val*)e, "method") : NULL;
            yes = m && m->typ == RJ_STR && m->str && rpc_method_class(m->str) == RPC_CLASS_FAST;
        }
    }
    return yes;
}
static int rpc_body_is_fast(const char* body, size_t blen){
    rj_val* req = rj_parse(body, blen);
    if (!req) return 0;
    int yes = rpc_req_is_fast(req);
    rj_free(req);
    return yes;
}
/* 2026-09-08: callers waiting for the exec lock. The Esplora facade's mempool
 * refresher takes the lock once per transaction of a pass and, on an
 * unfair mutex, kept winning it back: JSON-RPC and the facade's own routes
 * stalled for tens of seconds under an 11,900-transaction mempool. The
 * refresher now defers while this is non-zero (rpc_exec_waiters). */
static volatile int g_exec_waiters = 0;
/* 2026-09-29: WHO held the execution lock, and for how long. Four times in
 * three days the whole RPC surface -- JSON-RPC and the facade alike -- stopped
 * answering for more than 90 s within two seconds of a new block (2026-09-27
 * 03:20:52 block 968777 and 15:40:39 block 968855, 09-28 12:43:11 block 968997,
 * 09-29 22:54:21 blocks 969216/7), seen by BlockYard's three poll tiers and by
 * the mempool.space backend at the same instants. Nothing in the log could
 * say which handler held g_exec_lock, because nothing timed it. Every take
 * and every release is timed on the monotonic clock now, and a WAIT or a HOLD
 * of BMC_RPC_EXEC_LOG_MS or longer (default 2000 ms; 0 switches it off) is
 * one line each:
 *   [rpc] exec lock: getmininginfo (excl) waited 90123 ms; the last exclusive holder was esplora GET /internal/block/<hash>/txs -> getrawtransaction (held 90101 ms); 3 still waiting
 *   [rpc] exec lock: esplora GET /internal/block/<hash>/txs -> getrawtransaction (excl) held 90101 ms (waited 0 ms); 3 waiting behind it
 * The label is the JSON-RPC method, or for the facade and REST the route plus
 * the method it dispatched (rpc_exec_set_label / rpc_exec_set_context, both
 * thread-local: a connection is one thread here). A waiter names the LAST
 * EXCLUSIVE holder because that is what a writer-preferring rwlock made it
 * wait for; when the wait was behind readers instead, that holder's own hold
 * will be shorter than the wait, which is the tell. The line is written AFTER
 * the release, never under the lock. */
static long g_exec_log_ms = RPC_EXEC_LOG_MS_DEFAULT;
/* g_exec_label / g_exec_ctx: declared above exec_one, which names its dispatch */
static __thread struct timespec g_exec_took;      /* when this thread got the lock */
static __thread long g_exec_waited_ms;
static __thread int g_exec_cls;                   /* RPC_CLASS_EXCL / RPC_CLASS_SHARED while held */
static __thread int g_exec_held;                  /* 1 between exec_take and exec_unlock on this thread */
static __thread int g_exec_yield_cls;             /* the class to re-take after a yield (0 = not yielded) */
static long g_exec_yields;                        /* how many waits ran with the lock released; test hook */
static pthread_mutex_t g_exec_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_exec_last_holder[256];              /* the last EXCLUSIVE holder's label */
static long g_exec_last_hold_ms;
static long g_exec_slow_events;                   /* lines emitted; test hook */
static char g_exec_slow_ring[4][512];             /* the last four lines; test hook */
static int  g_exec_slow_ring_n;
static long ms_between(const struct timespec* a, const struct timespec* b){
    return (b->tv_sec - a->tv_sec) * 1000L + (b->tv_nsec - a->tv_nsec) / 1000000L;
}
static void exec_label_of(char* out, size_t cap){
    snprintf(out, cap, "%s%s%s", g_exec_ctx[0] ? g_exec_ctx : "", g_exec_ctx[0] ? " -> " : "", g_exec_label ? g_exec_label : "?");
}
static void exec_log_line(const char* line){
    fprintf(stderr, "%s\n", line);
    pthread_mutex_lock(&g_exec_log_mu);
    snprintf(g_exec_slow_ring[g_exec_slow_ring_n % 4], sizeof g_exec_slow_ring[0], "%s", line);
    g_exec_slow_ring_n++;
    g_exec_slow_events++;
    pthread_mutex_unlock(&g_exec_log_mu);
}
static void exec_take(int cls){
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    __sync_fetch_and_add(&g_exec_waiters, 1);
    if (cls == RPC_CLASS_EXCL) pthread_rwlock_wrlock(&g_exec_lock); else pthread_rwlock_rdlock(&g_exec_lock);
    __sync_fetch_and_sub(&g_exec_waiters, 1);
    clock_gettime(CLOCK_MONOTONIC, &g_exec_took);
    g_exec_waited_ms = ms_between(&t0, &g_exec_took);
    g_exec_cls = cls; g_exec_held = 1;
    if (g_exec_log_ms > 0 && g_exec_waited_ms >= g_exec_log_ms){
        char me[256]; exec_label_of(me, sizeof me);
        char last[256]; long last_ms;
        pthread_mutex_lock(&g_exec_log_mu);
        snprintf(last, sizeof last, "%s", g_exec_last_holder[0] ? g_exec_last_holder : "(none yet)");
        last_ms = g_exec_last_hold_ms;
        pthread_mutex_unlock(&g_exec_log_mu);
        char line[640];
        snprintf(line, sizeof line, "[rpc] exec lock: %s (%s) waited %ld ms; the last exclusive holder was %s (held %ld ms); %d still waiting",
                 me, cls == RPC_CLASS_EXCL ? "excl" : "shared", g_exec_waited_ms, last, last_ms, g_exec_waiters);
        exec_log_line(line);
    }
}
static void exec_lock(void){ exec_take(RPC_CLASS_EXCL); }
static void exec_rlock(void){ exec_take(RPC_CLASS_SHARED); }
static void exec_unlock(void){
    struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
    long held = ms_between(&g_exec_took, &t1);
    int cls = g_exec_cls; long waited = g_exec_waited_ms;
    char me[256]; exec_label_of(me, sizeof me);
    if (cls == RPC_CLASS_EXCL){
        pthread_mutex_lock(&g_exec_log_mu);
        snprintf(g_exec_last_holder, sizeof g_exec_last_holder, "%s", me);
        g_exec_last_hold_ms = held;
        pthread_mutex_unlock(&g_exec_log_mu);
    }
    int waiting = g_exec_waiters;
    g_exec_held = 0;
    pthread_rwlock_unlock(&g_exec_lock);
    if (g_exec_log_ms > 0 && held >= g_exec_log_ms){
        char line[640];
        snprintf(line, sizeof line, "[rpc] exec lock: %s (%s) held %ld ms (waited %ld ms); %d waiting behind it",
                 me, cls == RPC_CLASS_EXCL ? "excl" : "shared", held, waited, waiting);
        exec_log_line(line);
    }
}
int rpc_exec_waiters(void){ return g_exec_waiters; }
/* 2026-09-30: a handler that waits on the WORKER -- another process, reached
 * through the submit, block and control channels -- must not hold the
 * execution lock while it waits. sendrawtransaction spun up to 90 s for the
 * worker's ack with the write side held, and the worker picks the channel up
 * only at the top of its serve loop, so a broadcast that landed while the
 * worker was inside a new block's passes parked the whole surface -- JSON-RPC,
 * facade and REST -- behind it (four 90 s stalls in three days, each within
 * two seconds of a block). The handler releases the lock around the wait and
 * takes it back, in the class it held, before it touches anything the lock
 * protects; the channel has its own mutex (rpc_node.c g_submit_lock), which
 * is taken and released inside the yield so a second submitter waits on the
 * mutex, not on the surface. No-ops when this thread holds nothing (the FAST
 * and NOLOCK lanes, the unit tests that link rpc_node without the server). */
void rpc_exec_yield_begin(void){
    if (!g_exec_held || g_exec_yield_cls) return;
    g_exec_yield_cls = g_exec_cls;
    exec_unlock();
    __sync_fetch_and_add(&g_exec_yields, 1);
}
void rpc_exec_yield_end(void){
    if (!g_exec_yield_cls) return;
    int cls = g_exec_yield_cls; g_exec_yield_cls = 0;
    exec_take(cls);
}
long rpc_exec_yields(void){ return g_exec_yields; }
/* The facade and REST name what they dispatch (rpc_esplora.c / rest.c call
 * these through weak references, so their unit tests link without us). */
void rpc_exec_set_label(const char* method){ g_exec_label = method; }
/* The mempool lock's log (daemon/mempool_cfg.c, weak there) names the RPC
 * thread that takes the pool lock by this: the same label as above, empty
 * when this thread is not dispatching anything. */
void rpc_exec_current_label(char* out, size_t cap){
    if (!cap) return;
    if (!g_exec_label && !g_exec_ctx[0]){ out[0] = 0; return; }
    exec_label_of(out, cap);
}
void rpc_exec_set_context(const char* who, const char* verb, size_t vlen, const char* path, size_t plen){
    if (!who){ g_exec_ctx[0] = 0; return; }
    /* RPC-26: the verb and path come from an unauthenticated request and end
     * up on stderr; anything outside printable ASCII is written as \xNN so a
     * request cannot forge or split a log line. */
    size_t o = (size_t)snprintf(g_exec_ctx, sizeof g_exec_ctx, "%s ", who);
    if (o >= sizeof g_exec_ctx) return;
    if (plen > 120) plen = 120;
    for (int part = 0; part < 2; part++){
        const char* p = part ? path : verb; size_t n = part ? plen : vlen;
        if (part && o + 1 < sizeof g_exec_ctx) g_exec_ctx[o++] = ' ';
        for (size_t i = 0; p && i < n; i++){
            unsigned char c = (unsigned char)p[i];
            if (c >= 0x20 && c < 0x7f){ if (o + 1 >= sizeof g_exec_ctx) break; g_exec_ctx[o++] = (char)c; }
            else { if (o + 5 >= sizeof g_exec_ctx) break; o += (size_t)snprintf(g_exec_ctx + o, 5, "\\x%02x", c); }
        }
    }
    g_exec_ctx[o < sizeof g_exec_ctx ? o : sizeof g_exec_ctx - 1] = 0;
}
/* Test hooks: the threshold, how many lines went out, and the last four. */
void rpc_exec_set_log_ms(long ms){ g_exec_log_ms = ms < 0 ? 0 : ms; }
long rpc_exec_log_ms(void){ return g_exec_log_ms; }
long rpc_exec_slow_events(void){ pthread_mutex_lock(&g_exec_log_mu); long n = g_exec_slow_events; pthread_mutex_unlock(&g_exec_log_mu); return n; }
void rpc_exec_slow_log(char* out, size_t cap){
    pthread_mutex_lock(&g_exec_log_mu);
    size_t p = 0; if (cap) out[0] = 0;
    for (int i = 0; i < 4 && p < cap; i++){
        int k = (g_exec_slow_ring_n + i) % 4;
        if (!g_exec_slow_ring[k][0]) continue;
        int n = snprintf(out + p, cap - p, "%s\n", g_exec_slow_ring[k]);
        if (n > 0) p += (size_t)n;
    }
    pthread_mutex_unlock(&g_exec_log_mu);
}
#define LP_MAX_WAIT_S  60
#define LP_POLL_MS     250

static int lp_tip_hash(unsigned char out[32]){
    int fd = open("index.dat", O_RDONLY);
    if (fd < 0) return 0;
    off_t sz = lseek(fd, 0, SEEK_END);
    if (sz < 48){ close(fd); return 0; }
    off_t last = (sz / 48 - 1) * 48;
    int ok = pread(fd, out, 32, last) == 32;
    close(fd);
    return ok;
}

/* ---------------------------------------------------------------- RPC-5
 * (audit 2026-09-03) The longpoll path used to be chosen by searching the RAW
 * BODY for the substrings "longpollid" and "getblocktemplate", before any
 * JSON parsing -- so a request like
 *   {"method":"getrawtransaction","params":["...longpollid...getblocktemplate..."]}
 * took it, and ANY authenticated caller could reach it with any method name.
 * The path then returns before the worker slot is released, so -rpcthreads
 * and -rpcworkqueue do not bound it: every such request cost a detached
 * thread with a 64 MiB stack, an fd, and up to 9 MiB of held buffer for up to
 * 60 seconds. Thousands of them exhaust `ulimit -u`, at which point fork()
 * for inbound P2P connections fails -- an RPC client taking down the node's
 * networking.
 *
 * Two changes: the method is read with the JSON parser instead of a substring
 * (so only a real getblocktemplate can take the path), and the number of
 * waiters in flight is capped. Over the cap the request falls through to the
 * ordinary serial handler, which answers correctly -- just without waiting for
 * a tip change -- so a flood degrades to normal service instead of exhausting
 * the process.
 *
 * Core waits on a condition variable inside the handler, bounded by
 * -rpcthreads; this keeps the off-thread shape and bounds the count.
 */
#define LP_MAX_WAITERS 16
static volatile int g_lp_waiters;                 /* guarded by g_lp_count_lock */
static pthread_mutex_t g_lp_count_lock = PTHREAD_MUTEX_INITIALIZER;
static int lp_waiters_take(void){
    int ok = 0;
    pthread_mutex_lock(&g_lp_count_lock);
    if (g_lp_waiters < LP_MAX_WAITERS){ g_lp_waiters++; ok = 1; }
    pthread_mutex_unlock(&g_lp_count_lock);
    return ok;
}
static void lp_waiters_release(void){
    pthread_mutex_lock(&g_lp_count_lock);
    if (g_lp_waiters > 0) g_lp_waiters--;
    pthread_mutex_unlock(&g_lp_count_lock);
}
/* Test hooks. The longpoll path cannot be observed over HTTP -- the decoy
 * request below answers identically whether or not it was handled off-thread,
 * because the cost is the SPAWN, not the latency. (A timing assertion here
 * passed with the fix reverted, which is how that was found.) So the two
 * mechanisms are exercised directly instead. */
int rpc_lp_waiters_inflight(void){
    pthread_mutex_lock(&g_lp_count_lock);
    int n = g_lp_waiters;
    pthread_mutex_unlock(&g_lp_count_lock);
    return n;
}
int rpc_lp_max_waiters(void){ return LP_MAX_WAITERS; }
int rpc_lp_try_take(void){ return lp_waiters_take(); }
void rpc_lp_release(void){ lp_waiters_release(); }

/* RPC-5: is this genuinely a getblocktemplate? Parsed, not grepped. */
static int lp_is_gbt(const char* body, size_t blen){
    rj_val* req = rj_parse(body, blen);
    if (!req) return 0;
    int yes = 0;
    if (req->typ == RJ_OBJ){
        rj_val* m = rj_obj_get(req, "method");
        if (m && m->typ == RJ_STR && m->str && !strcmp(m->str, "getblocktemplate")) yes = 1;
    }
    rj_free(req);
    return yes;
}
int rpc_lp_is_gbt(const char* body, unsigned long blen){ return lp_is_gbt(body, (size_t)blen); }
/* Exposed for test_rpc_server: the classification that decides which lock a
 * method takes and where a request runs. Getting this wrong is a data race,
 * not a slow query, so the policy is pinned rather than inferred from
 * timings. */
int rpc_method_lock_class(const char* m){ return rpc_method_class(m); }
/* test_rpc_responsive: hold / release the execution lock's WRITE side from
 * outside any handler -- the shape of a long write-locked handler. The same
 * thread must release what it took (a pthread rwlock rule). */
void rpc_exec_hold_for_test(int take){ if (take){ g_exec_label = "test hold"; g_exec_ctx[0] = 0; exec_lock(); } else { exec_unlock(); g_exec_label = 0; } }
int rpc_body_fast(const char* body, unsigned long blen){ return rpc_body_is_fast(body, (size_t)blen); }

typedef struct { int cfd; char* buf; size_t body_off, blen; unsigned char prev[32]; int have_prev; } lp_req_t;

/* The longpoll waiters run on a FIXED pool of LP_MAX_WAITERS threads, started
 * on first use and never exiting (audit 2026-10-23, the RPC-21 follow-up).
 * They used to be one detached thread per request: the getblocktemplate it
 * rendered allocates per-thread heap scratch (static __thread buffers, the
 * RPC-21 class) that nothing frees when a thread exits, so a miner
 * long-polling every block leaked that scratch once per block, for as long as
 * the node ran. A fixed set of threads holds it at most LP_MAX_WAITERS times.
 * lp_waiters_take() already caps the requests in flight at LP_MAX_WAITERS, so
 * the queue below (the same size) always has room for an admitted request. */
static void lp_serve(lp_req_t* r){
    if (r->have_prev){
        for (int waited = 0; waited < LP_MAX_WAIT_S * 1000 && g_run; waited += LP_POLL_MS){
            unsigned char cur[32];
            if (lp_tip_hash(cur) && memcmp(cur, r->prev, 32) != 0) break;   /* tip moved */
            struct timespec ts = {0, LP_POLL_MS * 1000000L};
            nanosleep(&ts, NULL);
        }
    }
    if (g_run) respond(r->cfd, r->buf + r->body_off, r->blen);
    else close(r->cfd);
    free(r->buf); free(r);
}
static void (*g_lp_serve_fn)(lp_req_t*) = lp_serve;   /* test seam: rpc_lp_set_serve_for_test */
static pthread_mutex_t g_lp_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_lp_q_cv   = PTHREAD_COND_INITIALIZER;
static lp_req_t* g_lp_q[LP_MAX_WAITERS];
static int g_lp_q_head, g_lp_q_n, g_lp_pool_n;
static pthread_once_t g_lp_pool_once = PTHREAD_ONCE_INIT;
static void* lp_pool_thread(void* arg){
    (void)arg;
    for (;;){
        pthread_mutex_lock(&g_lp_q_lock);
        while (g_lp_q_n == 0) pthread_cond_wait(&g_lp_q_cv, &g_lp_q_lock);
        lp_req_t* r = g_lp_q[g_lp_q_head];
        g_lp_q_head = (g_lp_q_head + 1) % LP_MAX_WAITERS; g_lp_q_n--;
        pthread_mutex_unlock(&g_lp_q_lock);
        g_lp_serve_fn(r);
        lp_waiters_release();                      /* RPC-5 */
    }
    return NULL;
}
static void lp_pool_start(void){
    for (int i = 0; i < LP_MAX_WAITERS; i++){
        pthread_t th;
        if (bmc_pthread_create(&th, lp_pool_thread, 0) != 0) break;
        pthread_detach(th);
        g_lp_pool_n++;
    }
}
/* 0: queued (the pool owns r, its buf and its fd); -1: no pool thread, or the
 * queue is full -- the caller answers serially */
static int lp_submit(lp_req_t* r){
    pthread_once(&g_lp_pool_once, lp_pool_start);
    int ok = -1;
    pthread_mutex_lock(&g_lp_q_lock);
    if (g_lp_pool_n > 0 && g_lp_q_n < LP_MAX_WAITERS){
        g_lp_q[(g_lp_q_head + g_lp_q_n) % LP_MAX_WAITERS] = r; g_lp_q_n++;
        pthread_cond_signal(&g_lp_q_cv); ok = 0;
    }
    pthread_mutex_unlock(&g_lp_q_lock);
    return ok;
}
/* test_rpc_server: replace what a pool thread does with a request, and submit
 * one, so the pool's thread reuse is measured without a chain behind it */
void rpc_lp_set_serve_for_test(void (*fn)(void* req)){ g_lp_serve_fn = fn ? (void (*)(lp_req_t*))fn : lp_serve; }
int rpc_lp_submit_for_test(void* tag){
    if (!lp_waiters_take()) return -1;
    lp_req_t* r = calloc(1, sizeof *r);
    if (!r){ lp_waiters_release(); return -1; }
    r->cfd = -1; r->buf = (char*)tag;
    if (lp_submit(r) != 0){ free(r); lp_waiters_release(); return -1; }
    return 0;
}

/* extract the 64-hex prev-tip embedded in the request's longpollid ("<tip
 * display hex><counter>"); wire order out. 0 if absent/malformed (the waiter
 * then answers immediately, which is also what Core does for an unknown id). */
static int lp_extract_prev(const char* body, size_t blen, unsigned char out[32]){
    const char* k = NULL;
    for (size_t i = 0; i + 12 <= blen; i++)
        if (!memcmp(body + i, "\"longpollid\"", 12)){ k = body + i + 12; break; }
    if (!k) return 0;
    const char* end = body + blen;
    while (k < end && (*k == ':' || *k == ' ' || *k == '\t')) k++;
    if (k >= end || *k != '"') return 0;
    k++;
    if ((size_t)(end - k) < 64) return 0;
    for (int b = 0; b < 32; b++){
        unsigned hi, lo;
        char c1 = k[b*2], c2 = k[b*2+1];
        hi = (c1 >= '0' && c1 <= '9') ? (unsigned)(c1-'0') : (c1 >= 'a' && c1 <= 'f') ? (unsigned)(c1-'a'+10) : 99;
        lo = (c2 >= '0' && c2 <= '9') ? (unsigned)(c2-'0') : (c2 >= 'a' && c2 <= 'f') ? (unsigned)(c2-'a'+10) : 99;
        if (hi > 15 || lo > 15) return 0;
        out[31-b] = (unsigned char)((hi<<4)|lo);   /* display -> wire */
    }
    return 1;
}

/* ---- the execution pool (2026-09-19) ---------------------------------------
 * Requests that need the execution lock, or may be slow, run here: -rpcthreads
 * threads of their own, fed by a queue bounded by -rpcworkqueue (Core's 503
 * past it). The intake threads read, authenticate and classify; they hand
 * these over and go back to accepting, so FAST calls keep being answered
 * however many slow ones are queued. Each job owns its request buffer and the
 * client socket, and is rendered (exec_one takes each entry's lock) and
 * written here. */
typedef struct { int cfd; char* buf; size_t body_off, blen; unsigned long long src; int uses; int want_ka; } xjob_t;
static xjob_t g_xq[RPC_QUEUE_CAP]; static int g_xq_head, g_xq_tail, g_xq_n;
static pthread_mutex_t g_xq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_xq_cond = PTHREAD_COND_INITIALIZER;
static pthread_t g_xworkers[256]; static int g_n_xworkers;
static int xq_push(int cfd, char* buf, size_t body_off, size_t blen, unsigned long long src, int uses, int want_ka){
    pthread_mutex_lock(&g_xq_lock);
    if (!g_run || g_xq_n >= g_workqueue || g_xq_n >= RPC_QUEUE_CAP){ pthread_mutex_unlock(&g_xq_lock); return 0; }
    g_xq[g_xq_tail] = (xjob_t){ cfd, buf, body_off, blen, src, uses, want_ka };
    g_xq_tail = (g_xq_tail + 1) % RPC_QUEUE_CAP; g_xq_n++;
    pthread_cond_signal(&g_xq_cond);
    pthread_mutex_unlock(&g_xq_lock);
    return 1;
}
static void* exec_thread(void* arg){
    (void)arg;
    for (;;){
        pthread_mutex_lock(&g_xq_lock);
        while (g_xq_n == 0 && g_run) pthread_cond_wait(&g_xq_cond, &g_xq_lock);
        if (!g_run){ pthread_mutex_unlock(&g_xq_lock); return NULL; }   /* stop: queued jobs are closed by rpc_server_stop */
        xjob_t j = g_xq[g_xq_head]; g_xq_head = (g_xq_head + 1) % RPC_QUEUE_CAP; g_xq_n--;
        pthread_mutex_unlock(&g_xq_lock);
        int do_ka = j.want_ka && g_run && (j.uses + 1 < RPC_KA_MAX_USES) && ka_has_room();
        int ok = respond_ka(j.cfd, j.buf + j.body_off, j.blen, do_ka);   /* socket write, no lock held */
        if (j.buf) secure_zero(j.buf, j.body_off + j.blen);
        free(j.buf);
        if (do_ka && ok){
            if (!ka_park(j.cfd, j.src, j.uses + 1)) close(j.cfd);
        }
    }
}

#define RPC_TLS_REQ_CAP 65536
static __thread char* t_rpc_req_buf = NULL;
static char* rpc_tls_req_buf(void){
    if (!t_rpc_req_buf) t_rpc_req_buf = malloc(RPC_TLS_REQ_CAP);
    return t_rpc_req_buf;
}

static inline void rpc_drop_buf_n(int is_heap, char* buf, size_t n){
    if (buf && n) secure_zero(buf, n);
    if (is_heap) free(buf);
}
#define rpc_drop_buf(ih, b) rpc_drop_buf_n((ih), (b), got)

/* DNS-rebinding defense for unauthenticated REST and Esplora endpoints:
 * if a Host: header is present, require localhost or a numeric IP literal
 * (IPv4 or IPv6), rejecting arbitrary domain names with 403 Forbidden. */
static int http_host_allowed(const char* buf, size_t hdrlen){
    const char* p = buf;
    const char* end = buf + hdrlen;
    while (p < end){
        const char* nl = memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen >= 5 && strncasecmp(p, "Host:", 5) == 0){
            const char* v = p + 5;
            size_t vl = llen - 5;
            while (vl > 0 && (*v == ' ' || *v == '\t')){ v++; vl--; }
            while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
            if (vl == 0 || vl >= 128) return 0;
            char host[128];
            memcpy(host, v, vl); host[vl] = 0;
            if (host[0] == '['){
                char* rb = strchr(host, ']');
                if (!rb) return 0;
                *rb = 0;
                memmove(host, host + 1, strlen(host + 1) + 1);
            } else {
                char* colon = strrchr(host, ':');
                if (colon && colon == strchr(host, ':')) *colon = 0;
            }
            if (strcasecmp(host, "localhost") == 0) return 1;
            struct in_addr a4; struct in6_addr a6;
            if (inet_pton(AF_INET, host, &a4) == 1) return 1;
            if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
            return 0;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 1;
}

static void service_conn(int cfd, unsigned long long src, int uses) {
    if (uses == 0){
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = { g_timeout_s, 0 };            /* -rpcservertimeout */
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    int burst = 0;
    for (;;){
        /* RPC-4: the whole request must arrive within this budget, however much
         * activity keeps the per-read timeout alive. */
        struct timespec t_start; clock_gettime(CLOCK_MONOTONIC, &t_start);
        char* buf = rpc_tls_req_buf();
        int is_heap = 0;
        size_t cap = RPC_TLS_REQ_CAP;
        if (!buf) {
            cap = 262144;
            buf = malloc(cap);
            if (!buf) { close(cfd); return; }
            is_heap = 1;
        }
        size_t got = 0, scanned = 0;
        const char* hdrend = NULL;
        long parsed_cl = -1;
        while (1) {
            if (got + 1 >= cap) {
                if (cap >= RPC_REQ_MAX) { rpc_drop_buf(is_heap, buf); close(cfd); return; }
                size_t ncap = cap * 2; if (ncap > RPC_REQ_MAX) ncap = RPC_REQ_MAX;
                size_t hoff = hdrend ? (size_t)(hdrend - buf) : 0;
                char* nb;
                if (is_heap) nb = realloc(buf, ncap);
                else {
                    nb = malloc(ncap);
                    if (nb && got) memcpy(nb, buf, got);
                }
                if (!nb) { rpc_drop_buf(is_heap, buf); close(cfd); return; }
                if (hdrend) hdrend = nb + hoff;   /* pointer survives realloc */
                buf = nb; cap = ncap; is_heap = 1;
            }
            /* RPC-4: enforce the total budget, and never block past it. */
            if (g_req_deadline_s > 0){
                struct timespec now_ts; clock_gettime(CLOCK_MONOTONIC, &now_ts);
                long elapsed = (long)(now_ts.tv_sec - t_start.tv_sec);
                long budget = g_req_deadline_s;
                if (!hdrend && budget > RPC_HDR_DEADLINE_S) budget = RPC_HDR_DEADLINE_S;   /* RPC-24 */
                long left = budget - elapsed;
                if (left <= 0){
                    const char* e = "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n";
                    (void)write_all(cfd, e, strlen(e));
                    rpc_drop_buf(is_heap, buf); close(cfd); return;
                }
                if (left < g_timeout_s){
                    struct timeval tv = { left, 0 };
                    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                }
            }
            ssize_t n = read(cfd, buf + got, cap - 1 - got);
            if (n <= 0) break;
            got += (size_t)n;
            /* stop once headers + full Content-Length body are present */
            if (!hdrend) {
                size_t start = scanned > 3 ? scanned - 3 : 0;
                for (size_t i = start; i + 3 < got; i++)
                    if (buf[i]=='\r' && buf[i+1]=='\n' && buf[i+2]=='\r' && buf[i+3]=='\n') { hdrend = buf + i; break; }
                scanned = got;
            }
            if (hdrend) {
                size_t hdrlen = (size_t)(hdrend - buf);
                long nv = -1;
                int clr = parse_content_length(buf, hdrlen, RPC_REQ_MAX, &nv);
                if (clr < 0) {
                    const char* e = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
                    (void)write_all(cfd, e, strlen(e));
                    rpc_drop_buf(is_heap, buf); close(cfd); return;
                }
                if (clr == 1 && (long)(got - (hdrlen + 4)) >= nv) { parsed_cl = nv; break; }
                if (clr == 0) { parsed_cl = 0; break; }
            }
        }
        if (got == 0) { rpc_drop_buf(is_heap, buf); close(cfd); return; }
        buf[got] = 0;

        /* parse HTTP request line + headers */
        const char *m, *path, *body; size_t mlen, plen, blen;
        if (!http_request_parse(buf, (size_t)got, &m, &mlen, &path, &plen, &body, &blen)) {
            const char* e = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
            (void)write_all(cfd, e, strlen(e)); rpc_drop_buf(is_heap, buf); close(cfd); return;
        }

        /* Core's REST interface (rest=1) */
        if (g_rest_on && rest_is_path(path, plen)){
            size_t rhdrlen = hdrend ? (size_t)(hdrend - buf) : got;
            if (!http_host_allowed(buf, rhdrlen)){
                const char* e = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                (void)write_all(cfd, e, strlen(e)); rpc_drop_buf(is_heap, buf); close(cfd); return;
            }
            char* rout = 0; size_t routlen = 0; int rstatus = 500; const char* rctype = "text/plain";
            rpc_exec_set_context("rest", m, mlen, path, plen);
            rest_handle(m, mlen, path, plen, body, blen, g_wallet, &rout, &routlen, &rstatus, &rctype);
            rpc_exec_set_context(NULL, NULL, 0, NULL, 0);
            char rh[256]; int rl = snprintf(rh, sizeof rh, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", rstatus, status_text(rstatus), rctype, routlen);
            (void)write_all(cfd, rh, (size_t)rl); if (rout && routlen) (void)write_all(cfd, rout, routlen);
            free(rout); rpc_drop_buf(is_heap, buf); close(cfd); return;
        }
        /* only POST (Core exact text + 405) */
        if (mlen != 4 || memcmp(m, "POST", 4) != 0) {
            const char* txt = "JSONRPC server handles only POST requests";
            char resp[256];
            int rl = snprintf(resp, sizeof resp,
                "HTTP/1.1 405 Method Not Allowed\r\n"
                "Content-Type: text/plain\r\n"
                "Content-Length: %zu\r\n\r\n%s", strlen(txt), txt);
            (void)write_all(cfd, resp, (size_t)rl); rpc_drop_buf(is_heap, buf); close(cfd); return;
        }

        /* auth (Core: 401 + WWW-Authenticate when missing/incorrect). */
        int authorized = 0;
        size_t hdrlen = hdrend ? (size_t)(hdrend - buf) : 0;
        if (hdrend) {
            authorized = auth_ok(buf, hdrlen, g_user ? g_user : "", g_pass ? g_pass : "");
        }
        if (!authorized) {
            char resp[256];
            int rl = snprintf(resp, sizeof resp,
                "HTTP/1.1 401 Unauthorized\r\n"
                "WWW-Authenticate: %s\r\n"
                "Content-Length: 0\r\n\r\n", WWW_AUTH_HEADER);
            (void)write_all(cfd, resp, (size_t)rl); rpc_drop_buf(is_heap, buf); close(cfd); return;
        }

        { char user[256]; snprintf(user, sizeof user, "%s", g_last_auth_user);
          if (wl_forbidden(user, body, blen)){
              const char* e = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
              (void)write_all(cfd, e, strlen(e)); rpc_drop_buf(is_heap, buf); close(cfd); return;
          } }

        /* longpoll: a getblocktemplate carrying a longpollid waits OFF-THREAD */
        { int is_lp = 0;
          for (size_t i = 0; !is_lp && i + 12 <= blen; i++)
              if (!memcmp(body + i, "\"longpollid\"", 12)) is_lp = 1;
          if (is_lp){
              int has_gbt = lp_is_gbt(body, blen);
              if (has_gbt && !lp_waiters_take()) has_gbt = 0;   /* RPC-5: at the cap */
              if (has_gbt){
                  char* hbuf = is_heap ? buf : malloc(got + 1);
                  if (hbuf){
                      if (!is_heap) memcpy(hbuf, buf, got + 1);
                      lp_req_t* r = malloc(sizeof *r);
                      if (r){
                          r->cfd = cfd; r->buf = hbuf; r->body_off = (size_t)(body - buf); r->blen = blen;
                          r->have_prev = lp_extract_prev(body, blen, r->prev);
                          if (lp_submit(r) == 0) return;      /* the pool owns r, hbuf and cfd now */
                          free(r);
                      }
                      if (!is_heap) free(hbuf);
                  }
                  lp_waiters_release();
              }
          } }

        /* Single-parse FAST-lane dispatch: parse once inside the reply arena,
         * avoiding both the double rj_parse() and per-request malloc/free. */
        int want_ka = hdrend && parsed_cl >= 0 &&
                      got == hdrlen + 4 + (size_t)parsed_cl &&
                      http_wants_keepalive(buf, hdrlen);
        rj_arena_begin();
        rj_val* req = rj_parse(body, blen);
        if (req && rpc_req_is_fast(req)){
            int do_ka = want_ka && g_run && (uses + 1 < RPC_KA_MAX_USES) && ka_has_room();
            int status = HTTP_OK;
            rj_val* reply = request_reply_parsed(req, &status);
            char* obuf = rpc_tls_out_buf();
            int failed = 1;
            if (obuf){
                rpc_out o = { .fd = cfd, .buf = obuf };
                render_reply_to(reply, status, &o, do_ka);
                failed = o.failed;
            }
            g_last_render_arena_bytes = rj_arena_bytes();
            rj_arena_end();
            rpc_drop_buf(is_heap, buf);
            if (do_ka && !failed){
                uses++;
                burst++;
                if (burst < 8 && g_q_n == 0){
                    struct pollfd pf = { cfd, POLLIN, 0 };
                    if (poll(&pf, 1, 0) > 0 && (pf.revents & POLLIN)) continue;
                }
                if (ka_park(cfd, src, uses)) return;
            }
            close(cfd);
            return;
        }
        rj_arena_end();

        /* Slow / write-locked / non-fast request: hand off heap-owned copy to exec pool */
        char* hbuf = is_heap ? buf : malloc(got + 1);
        if (!hbuf){
            const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nWork queue depth exceeded";
            (void)write_all(cfd, e, strlen(e)); close(cfd); return;
        }
        if (!is_heap) memcpy(hbuf, buf, got + 1);
        if (!xq_push(cfd, hbuf, (size_t)(body - buf), blen, src, uses, want_ka)){
            const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nWork queue depth exceeded";
            (void)write_all(cfd, e, strlen(e)); close(cfd); free(hbuf);
        }
        return;
    }
}

/* ---- the Esplora facade listener (2026-09-08) ------------------------------
 * A second port, no authentication (Esplora has none; mempool.space's client
 * sends none), every request routed to rpc_esplora.c under the same
 * g_exec_lock the JSON-RPC path holds, so the handlers never run twice at
 * once. A fixed pool of threads serves the connections (RPC-21, below). */
#include "rpc_esplora.h"
/* g_esp_fd declared near top of file beside g_listen_fd so
 * rpc_server_close_listener_in_child() closes both across fork(). */
/* RPC-21 (audit 2026-10-23): a FIXED pool of ESP_MAX_CONN threads, not a
 * detached thread per connection. Handlers keep per-thread heap scratch
 * (static __thread buffers malloc'd on first use: rpc_chain's undo tables,
 * 24 MB between them, the message decoder's buffer, BMC_TLS_BUF in the
 * verifier, ...) that no thread exit releases, so every connection's thread
 * leaked them -- one unauthenticated GET /block/<h>/txs at a time. Pool
 * threads never exit: the scratch is allocated at most ESP_MAX_CONN times
 * however many requests arrive, and nothing in the call graph has to name
 * its buffers for a destructor. Accepted connections queue for a worker;
 * past ESP_QUEUE_CAP waiting they get 503, as the old cap did.
 *
 * RPC-22: the read has a TOTAL deadline (the JSON-RPC intake's, RPC-4) on
 * top of the per-read timeout, and the response a total write deadline, so a
 * client that dribbles its request or reads its response a byte at a time
 * holds a worker for a bounded time. The header scan resumes where the last
 * read stopped instead of rescanning the buffer (quadratic up to 8 MB). */
#define ESP_MAX_CONN 16
#define ESP_QUEUE_CAP 64
#define ESP_REQ_MAX (8u << 20)
#define ESP_IO_TIMEOUT_S 60          /* per read / per write, as before */
#define ESP_WRITE_DEADLINE_S 120     /* the whole response */
static int g_esp_q[ESP_QUEUE_CAP]; static unsigned long long g_esp_q_src[ESP_QUEUE_CAP];
static int g_esp_q_head, g_esp_q_tail, g_esp_q_n;
static unsigned long long g_esp_src[ESP_MAX_CONN];
static pthread_mutex_t g_esp_src_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_esp_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_esp_q_cond = PTHREAD_COND_INITIALIZER;
static int g_esp_workers;
static long g_esp_read_deadline_s = -1;      /* test seam; -1 = the JSON-RPC intake's g_req_deadline_s */
static long g_esp_write_deadline_s = ESP_WRITE_DEADLINE_S;
void rpc_esplora_set_deadlines_for_test(long read_s, long write_s){ g_esp_read_deadline_s = read_s; g_esp_write_deadline_s = write_s; }
static long esp_secs_left(const struct timespec* t0, long budget){
    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
    return budget - (long)(now.tv_sec - t0->tv_sec);
}
/* write all of p within the deadline that started at t0; 0 = sent */
static int esp_write_by(int fd, const char* p, size_t n, const struct timespec* t0){
    while (n){
        long left = esp_secs_left(t0, g_esp_write_deadline_s);
        if (left <= 0) return -1;
        struct timeval tv = { left < ESP_IO_TIMEOUT_S ? left : ESP_IO_TIMEOUT_S, 0 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}
static void esp_serve(int cfd){
    long rd_budget = g_esp_read_deadline_s >= 0 ? g_esp_read_deadline_s : g_req_deadline_s;
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    struct timeval tv = { ESP_IO_TIMEOUT_S, 0 }; setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    size_t cap = 65536, got = 0, scanned = 0; char* buf = malloc(cap); const char* hdrend = 0;
    if (!buf){ close(cfd); return; }
    for (;;){
        if (got + 1 >= cap){ if (cap >= ESP_REQ_MAX) break; size_t hoff = hdrend ? (size_t)(hdrend - buf) : 0; char* nb = realloc(buf, cap * 2); if (!nb) break; buf = nb; cap *= 2; if (hdrend) hdrend = buf + hoff; }
        if (rd_budget > 0){
            long left = esp_secs_left(&t0, rd_budget);
            if (left <= 0){
                const char* e = "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
                (void)esp_write_by(cfd, e, strlen(e), &t1);
                free(buf); close(cfd); return;
            }
            if (left < ESP_IO_TIMEOUT_S){ struct timeval t2 = { left, 0 }; setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &t2, sizeof t2); }
        }
        ssize_t n = read(cfd, buf + got, cap - 1 - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n; buf[got] = 0;
        if (!hdrend){
            size_t start = scanned > 3 ? scanned - 3 : 0;
            for (size_t i = start; i + 3 < got; i++)
                if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n'){ hdrend = buf + i; break; }
            scanned = got;
        }
        if (hdrend){
            size_t hdrlen = (size_t)(hdrend - buf);
            long nv = 0;
            int clr = parse_content_length(buf, hdrlen, ESP_REQ_MAX, &nv);
            if (clr < 0){
                struct timespec tw0; clock_gettime(CLOCK_MONOTONIC, &tw0);
                const char* e = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
                (void)esp_write_by(cfd, e, strlen(e), &tw0);
                free(buf); close(cfd); return;
            }
            if ((long)(got - (hdrlen + 4)) >= nv) break;
        }
    }
    struct timespec tw; clock_gettime(CLOCK_MONOTONIC, &tw);      /* the write deadline starts with the response */
    const char *m, *path, *body; size_t mlen, plen, blen;
    if (got == 0 || !http_request_parse(buf, got, &m, &mlen, &path, &plen, &body, &blen)){
        const char* e = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"; (void)esp_write_by(cfd, e, strlen(e), &tw);
        free(buf); close(cfd); return;
    }
    if (!http_host_allowed(buf, hdrend ? (size_t)(hdrend - buf) : got)){
        const char* e = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (void)esp_write_by(cfd, e, strlen(e), &tw);
        free(buf); close(cfd); return;
    }
    char* out = 0; size_t outlen = 0; int status = 500; const char* ctype = "text/plain";
    /* the lock is taken per dispatch inside the facade (esplora_set_exec_lock),
     * so a batch route cannot starve the JSON-RPC callers */
    esplora_handle(m, mlen, path, plen, body, blen, g_wallet, &out, &outlen, &status, &ctype);
    rpc_exec_set_context(NULL, NULL, 0, NULL, 0);   /* the route is over; this pool thread serves the next one */
    clock_gettime(CLOCK_MONOTONIC, &tw);
    /* RPC-23: no Access-Control-Allow-Origin. A wildcard let any web page a
     * user of this host opened drive the unauthenticated routes and read the
     * answers; mempool.space's backend is a server-side client and needs no
     * CORS, and electrs sends the header only when --cors is configured. */
    char hdr[256];
    int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, status_text(status), ctype, outlen);
    if (esp_write_by(cfd, hdr, (size_t)hl, &tw) == 0 && out && outlen) (void)esp_write_by(cfd, out, outlen, &tw);
    free(out); free(buf); close(cfd);
}
static void* esp_worker_thread(void* arg){
    int me = (int)(long)arg;
    for (;;){
        pthread_mutex_lock(&g_esp_q_lock);
        while (g_esp_q_n == 0) pthread_cond_wait(&g_esp_q_cond, &g_esp_q_lock);
        int c = g_esp_q[g_esp_q_head];
        unsigned long long src = g_esp_q_src[g_esp_q_head];
        g_esp_q_head = (g_esp_q_head + 1) % ESP_QUEUE_CAP; g_esp_q_n--;
        pthread_mutex_unlock(&g_esp_q_lock);
        if (src){
            int busy = 0;
            pthread_mutex_lock(&g_esp_src_mu);
            for (int i = 0; i < ESP_MAX_CONN; i++) if (i != me && g_esp_src[i] == src) busy++;
            if (busy < ESP_MAX_CONN - 1) g_esp_src[me] = src;
            pthread_mutex_unlock(&g_esp_src_mu);
            if (busy >= ESP_MAX_CONN - 1){
                struct timeval tv = { 1, 0 }; setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
                (void)write_all(c, e, strlen(e)); close(c);
                continue;
            }
        }
        esp_serve(c);
        if (src){ pthread_mutex_lock(&g_esp_src_mu); g_esp_src[me] = 0; pthread_mutex_unlock(&g_esp_src_mu); }
    }
    return 0;
}
static void* esp_server_thread(void* arg){
    (void)arg;
    for (;;){
        struct sockaddr_storage cli; socklen_t cl = sizeof cli;
        int c = accept(g_esp_fd, (struct sockaddr*)&cli, &cl);
        if (c < 0){ if (errno == EMFILE || errno == ENFILE){ struct timespec ts = { 0, 50 * 1000 * 1000 }; nanosleep(&ts, NULL); } continue; }
        if (g_allows){
            char ip[64] = {0};
            if (cli.ss_family == AF_INET6)
                inet_ntop(AF_INET6, &((struct sockaddr_in6*)&cli)->sin6_addr, ip, sizeof ip);
            else
                inet_ntop(AF_INET, &((struct sockaddr_in*)&cli)->sin_addr, ip, sizeof ip);
            if (!g_allows(ip)){
                fprintf(stderr, "[esplora] refused connection from %s (not in -rpcallowip)\n", ip);
                close(c); continue;
            }
        }
        unsigned long long src = rpc_src_key(&cli);
        pthread_mutex_lock(&g_esp_q_lock);
        if (g_esp_q_n >= ESP_QUEUE_CAP){
            pthread_mutex_unlock(&g_esp_q_lock);
            struct timeval tv = { 1, 0 }; setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"; (void)write_all(c, e, strlen(e)); close(c); continue;
        }
        g_esp_q[g_esp_q_tail] = c; g_esp_q_src[g_esp_q_tail] = src; g_esp_q_tail = (g_esp_q_tail + 1) % ESP_QUEUE_CAP; g_esp_q_n++;
        pthread_cond_signal(&g_esp_q_cond);
        pthread_mutex_unlock(&g_esp_q_lock);
    }
    return 0;
}
static void esp_lock(void){ exec_lock(); }
static void esp_unlock(void){ exec_unlock(); }
/* 2026-10-05: the facade takes the lock the METHOD needs, as the JSON-RPC
 * path does -- none for a lane method. It took the exclusive lock for every
 * dispatch, so its getblockhash (a FAST-lane call) waited 2 s behind a
 * burst it had no business queueing in. Returns 1 when a lock was taken. */
static int esp_lock_for(const char* m, const rj_val* params){
    int cls = rpc_method_class_p(m, params);
    if (cls == RPC_CLASS_EXCL){ exec_lock(); return 1; }
    if (cls == RPC_CLASS_SHARED){ exec_rlock(); return 1; }
    return 0;
}
/* Core's REST interface (rest=1, 2026-09-08): served by the JSON-RPC listener, dispatch-locked like the facade */
void rpc_rest_enable(int on){ g_rest_on = on; rest_set_exec_lock(esp_lock, esp_unlock); }
int rpc_esplora_start(const char* bind_addr, int port, char* errmsg, size_t errcap){
    if (port <= 0) return 0;
    esplora_set_exec_lock(esp_lock, esp_unlock);
    esplora_set_exec_lock_for(esp_lock_for, esp_unlock);
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
    if (!bind_addr || !*bind_addr) bind_addr = "127.0.0.1";
    if (inet_pton(AF_INET, bind_addr, &a.sin_addr) != 1){ snprintf(errmsg, errcap, "bmc.esplorabind=%s is not an IPv4 address", bind_addr); return -1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0){ snprintf(errmsg, errcap, "socket: %s", strerror(errno)); return -1; }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(fd, (struct sockaddr*)&a, sizeof a) < 0){ snprintf(errmsg, errcap, "bind %s:%d: %s", bind_addr, port, strerror(errno)); close(fd); return -1; }
    if (listen(fd, 64) < 0){ snprintf(errmsg, errcap, "listen: %s", strerror(errno)); close(fd); return -1; }
    g_esp_fd = fd;
    pthread_t th;
    for (int i = g_esp_workers; i < ESP_MAX_CONN; i++){
        if (bmc_pthread_create(&th, esp_worker_thread, (void*)(long)i) != 0) break;
        pthread_detach(th); g_esp_workers++;
    }
    if (g_esp_workers == 0){ snprintf(errmsg, errcap, "thread: %s", strerror(errno)); close(fd); g_esp_fd = -1; return -1; }
    if (bmc_pthread_create(&th, esp_server_thread, 0) != 0){ snprintf(errmsg, errcap, "thread: %s", strerror(errno)); close(fd); g_esp_fd = -1; return -1; }
    pthread_detach(th);
    /* the mempool cache refresher: a request never refreshes inline (2026-09-08) */
    if (esplora_start_refresher(g_wallet) != 0) fprintf(stderr, "[rpc] esplora: the mempool refresher thread did not start; views refresh inline\n");
    return 0;
}
static void q_enqueue_or_503(int c, unsigned long long src, int uses){
    pthread_mutex_lock(&g_q_lock);
    if (g_q_n >= g_workqueue || g_q_n >= RPC_QUEUE_CAP){
        pthread_mutex_unlock(&g_q_lock);
        const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nWork queue depth exceeded";
        (void)write_all(c, e, strlen(e)); close(c);
        return;
    }
    g_q[g_q_tail] = c; g_q_src[g_q_tail] = src; g_q_uses[g_q_tail] = uses;
    g_q_tail = (g_q_tail + 1) % RPC_QUEUE_CAP; g_q_n++;
    pthread_cond_signal(&g_q_cond);
    pthread_mutex_unlock(&g_q_lock);
}
static void* server_thread(void* arg) {
    (void)arg;
    rpc_ka_slot ka[RPC_KA_CAP];
    int n_ka = 0;
    struct pollfd pfds[3 + RPC_KA_CAP];
    while (g_run) {
        if (g_ka_in_n > 0){
            pthread_mutex_lock(&g_ka_lock);
            for (int i = 0; i < g_ka_in_n; i++){
                if (n_ka < RPC_KA_CAP) ka[n_ka++] = g_ka_in[i];
                else { close(g_ka_in[i].fd); g_ka_total--; }
            }
            g_ka_in_n = 0;
            pthread_mutex_unlock(&g_ka_lock);
        }
        int nfds = 0;
        int lidx = -1, l6idx = -1, widx = -1, kbase = 0;
        if (g_listen_fd >= 0){ lidx = nfds; pfds[nfds++] = (struct pollfd){ g_listen_fd, POLLIN, 0 }; }
        if (g_listen_fd6 >= 0){ l6idx = nfds; pfds[nfds++] = (struct pollfd){ g_listen_fd6, POLLIN, 0 }; }
        if (g_ka_wake[0] >= 0){ widx = nfds; pfds[nfds++] = (struct pollfd){ g_ka_wake[0], POLLIN, 0 }; }
        kbase = nfds;
        for (int i = 0; i < n_ka; i++) pfds[nfds++] = (struct pollfd){ ka[i].fd, POLLIN, 0 };

        int pr = poll(pfds, (nfds_t)nfds, n_ka > 0 ? 1000 : 250);
        if (!g_run) break;
        if (pr < 0){
            if (errno == EINTR) continue;
            struct timespec ts = { 0, 10 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            continue;
        }
        if (widx >= 0 && (pfds[widx].revents & POLLIN)){
            char sink[64];
            while (read(g_ka_wake[0], sink, sizeof sink) > 0) {}
        }
        int lf_list[2] = { lidx, l6idx };
        int fd_list[2] = { g_listen_fd, g_listen_fd6 };
        for (int li = 0; li < 2; li++){
            if (lf_list[li] < 0 || !(pfds[lf_list[li]].revents & POLLIN)) continue;
            struct sockaddr_storage cli; socklen_t cl = sizeof cli;
            int c = accept(fd_list[li], (struct sockaddr*)&cli, &cl);
            if (c < 0) {
                if (errno == EMFILE || errno == ENFILE) {
                    static int said = 0;
                    if (!said++)
                        fprintf(stderr, "[rpc] accept: out of file descriptors (%s) -- "
                                        "backing off; the RPC listener is degraded\n",
                                strerror(errno));
                    struct timespec ts = { 0, 50 * 1000 * 1000 };
                    nanosleep(&ts, NULL);
                }
            } else {
                int allowed = 1;
                if (g_allows){
                    char ip[64] = {0};
                    if (cli.ss_family == AF_INET6)
                        inet_ntop(AF_INET6, &((struct sockaddr_in6*)&cli)->sin6_addr, ip, sizeof ip);
                    else
                        inet_ntop(AF_INET, &((struct sockaddr_in*)&cli)->sin_addr, ip, sizeof ip);
                    if (!g_allows(ip)){
                        fprintf(stderr, "[rpc] refused connection from %s "
                                        "(not in -rpcallowip)\n", ip);
                        close(c);
                        allowed = 0;
                    }
                }
                if (allowed) q_enqueue_or_503(c, rpc_src_key(&cli), 0);
            }
        }
        time_t now = time(NULL);
        int keep = 0;
        int removed = 0;
        for (int i = 0; i < n_ka; i++){
            short ev = pfds[kbase + i].revents;
            if (ev & POLLIN){
                q_enqueue_or_503(ka[i].fd, ka[i].src, ka[i].uses);
                removed++;
            } else if ((ev & (POLLHUP | POLLERR | POLLNVAL)) || (now - ka[i].idle_since >= RPC_KA_IDLE_S)){
                close(ka[i].fd);
                removed++;
            } else {
                ka[keep++] = ka[i];
            }
        }
        if (removed > 0){
            n_ka = keep;
            pthread_mutex_lock(&g_ka_lock);
            g_ka_total -= removed;
            if (g_ka_total < 0) g_ka_total = 0;
            pthread_mutex_unlock(&g_ka_lock);
        }
    }
    for (int i = 0; i < n_ka; i++) close(ka[i].fd);
    pthread_mutex_lock(&g_ka_lock);
    for (int i = 0; i < g_ka_in_n; i++) close(g_ka_in[i].fd);
    g_ka_in_n = 0;
    g_ka_total = 0;
    pthread_mutex_unlock(&g_ka_lock);
    return NULL;
}
static void* worker_thread(void* arg){
    int me = (int)(long)arg;
    for (;;){
        pthread_mutex_lock(&g_q_lock);
        while (g_q_n == 0 && g_run) pthread_cond_wait(&g_q_cond, &g_q_lock);
        if (g_q_n == 0 && !g_run){ pthread_mutex_unlock(&g_q_lock); return NULL; }
        int c = g_q[g_q_head]; unsigned long long src = g_q_src[g_q_head]; int uses = g_q_uses[g_q_head];
        g_q_head = (g_q_head + 1) % RPC_QUEUE_CAP; g_q_n--;
        pthread_mutex_unlock(&g_q_lock);
        if (src){                                       /* RPC-24: one source, at most g_threads - 1 readers */
            int busy = 0;
            pthread_mutex_lock(&g_rd_src_mu);
            for (int i = 0; i < g_n_workers; i++) if (i != me && g_rd_src[i] == src) busy++;
            if (busy < rpc_per_ip_readers()) g_rd_src[me] = src;
            pthread_mutex_unlock(&g_rd_src_mu);
            if (busy >= rpc_per_ip_readers()){
                struct timeval tv = { 1, 0 }; setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                const char* e = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 35\r\n\r\nToo many connections from this host";
                (void)write_all(c, e, strlen(e)); close(c);
                continue;
            }
        }
        service_conn(c, src, uses);
        if (src){ pthread_mutex_lock(&g_rd_src_mu); g_rd_src[me] = 0; pthread_mutex_unlock(&g_rd_src_mu); }
    }
}

int rpc_server_start(const rpc_server_cfg* cfg, int* actual_port,
                     char* errmsg, size_t errcap) {
    exec_lock_init();   /* rwlock: writer-preferring, see g_exec_lock */
    g_user = cfg->user;
    g_pass = cfg->pass;
    g_wallet = cfg->wallet;
    g_allows = cfg->allows;

    /* never die from a peer closing a socket mid-write (SIGPIPE) */
    signal(SIGPIPE, SIG_IGN);

    /* RPC-18 (audit 2026-09-03): the listener was AF_INET only, so
     * `rpcbind=::1` was a startup error, every IPv6 -rpcallowip entry was
     * unreachable, and rpc_acl.c's ::1 default could never match. It binds
     * either family now.
     *
     * WHICH FAMILY: decided by the CONFIGURED ADDRESS, not by a flag. An
     * address containing ':' is IPv6; anything else is tried as IPv4 first
     * and then as IPv6, so a malformed value still fails with one clear
     * message instead of two confusing ones. With no -rpcbind the default is
     * IPv4 loopback, unchanged -- this must not quietly start listening
     * somewhere new on an existing deployment.
     *
     * NOT dual-stack on one socket. A v6 socket with IPV6_V6ONLY off would
     * accept v4 as v4-mapped addresses (::ffff:127.0.0.1), which the ACL
     * would then have to special-case to match a plain 127.0.0.1 rule --
     * exactly the kind of address-shape bug this audit round has been
     * removing. One family per socket, V6ONLY forced on, and the peer string
     * the ACL sees is the honest one for that family. */
    struct sockaddr_storage ss; memset(&ss, 0, sizeof ss);
    socklen_t sslen;
    int family = AF_INET;
    const char* baddr = (cfg->bind_addr && cfg->bind_addr[0]) ? cfg->bind_addr : NULL;

    if (baddr && strchr(baddr, ':')) family = AF_INET6;

    if (family == AF_INET){
        struct sockaddr_in* a4 = (struct sockaddr_in*)&ss;
        a4->sin_family = AF_INET;
        a4->sin_port = htons((unsigned short)cfg->port);
        a4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (baddr && inet_pton(AF_INET, baddr, &a4->sin_addr) != 1){
            snprintf(errmsg, errcap,
                     "rpcbind=%s is not a valid IP address (IPv4 expected; an "
                     "IPv6 address must contain ':')", baddr);
            return -1;
        }
        sslen = sizeof *a4;
    } else {
        struct sockaddr_in6* a6 = (struct sockaddr_in6*)&ss;
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((unsigned short)cfg->port);
        a6->sin6_addr = in6addr_loopback;
        if (baddr && inet_pton(AF_INET6, baddr, &a6->sin6_addr) != 1){
            snprintf(errmsg, errcap, "rpcbind=%s is not a valid IPv6 address", baddr);
            return -1;
        }
        sslen = sizeof *a6;
    }

    g_listen_fd = socket(family, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        if (errmsg && errcap) snprintf(errmsg, errcap, "socket() failed: %s", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (family == AF_INET6){
        /* see the note above: no v4-mapped addresses reaching the ACL */
        setsockopt(g_listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    }
    if (bind(g_listen_fd, (struct sockaddr*)&ss, sslen) < 0) {
        if (errmsg && errcap)
            snprintf(errmsg, errcap, "bind() failed on %s port %d: %s",
                     family == AF_INET6 ? "IPv6" : "IPv4", cfg->port, strerror(errno));
        close(g_listen_fd); g_listen_fd = -1;
        return -1;
    }
    if (listen(g_listen_fd, 128) < 0) {
        if (errmsg && errcap) snprintf(errmsg, errcap, "listen() failed: %s", strerror(errno));
        close(g_listen_fd); g_listen_fd = -1;
        return -1;
    }
    if (pipe(g_ka_wake) == 0){
        for (int k = 0; k < 2; k++){
            fcntl(g_ka_wake[k], F_SETFD, FD_CLOEXEC);
            int fl = fcntl(g_ka_wake[k], F_GETFL, 0);
            if (fl >= 0) fcntl(g_ka_wake[k], F_SETFL, fl | O_NONBLOCK);
        }
    } else {
        g_ka_wake[0] = g_ka_wake[1] = -1;
    }
    int bound_port = cfg->port;
    { socklen_t al = sizeof ss;
      if (getsockname(g_listen_fd, (struct sockaddr*)&ss, &al) == 0){
          bound_port = ntohs(family == AF_INET6
                             ? ((struct sockaddr_in6*)&ss)->sin6_port
                             : ((struct sockaddr_in*)&ss)->sin_port);
          if (actual_port) *actual_port = bound_port;
      } }
    /* Keep default (no -rpcbind) strictly IPv4 loopback (RPC-18 contract);
     * explicit rpcbind=::1 selects AF_INET6 with IPV6_V6ONLY=1 above. */
    g_listen_fd6 = -1;

    g_threads   = cfg->threads   > 0 ? (cfg->threads > 256 ? 256 : cfg->threads) : 4;
    g_workqueue = cfg->workqueue > 0 ? (cfg->workqueue > RPC_QUEUE_CAP ? RPC_QUEUE_CAP : cfg->workqueue) : 64;
    g_timeout_s = cfg->timeout_s > 0 ? cfg->timeout_s : 30;
    /* RPC-4: the total-read budget. Env-overridable so an operator on a
     * pathological link can raise it, or set it to 0 to restore the old
     * unbounded behaviour deliberately rather than by accident. */
    { const char* e = getenv("BMC_RPC_REQ_DEADLINE_SECS");
      long v = -1;
      if (e && *e) v = strtol(e, NULL, 10);
      if (v >= 0){
          /* An explicit value wins outright, including one below
           * -rpcservertimeout (which then means a single stalled read can end
           * the request) and 0, which restores the old unbounded behaviour
           * deliberately rather than by accident. */
          g_req_deadline_s = v;
      } else {
          /* Default: never shorter than the per-read timeout, or a request
           * that legitimately blocks once would be cut off mid-flight. */
          g_req_deadline_s = RPC_REQ_DEADLINE_DEFAULT;
          if (g_req_deadline_s < g_timeout_s) g_req_deadline_s = g_timeout_s;
      } }
    /* BMC_RPC_EXEC_LOG_MS: the execution-lock wait/hold worth a log line
     * (see exec_take). 0 switches the lines off; unset keeps the default. */
    { const char* e = getenv("BMC_RPC_EXEC_LOG_MS");
      if (e && *e){ long v = strtol(e, NULL, 10); g_exec_log_ms = v < 0 ? 0 : v; } }
    g_q_head = g_q_tail = g_q_n = 0;
    g_xq_head = g_xq_tail = g_xq_n = 0;
    g_run = 1;
    g_n_workers = 0; g_n_xworkers = 0;
    memset(g_rd_src, 0, sizeof g_rd_src);
    for (int i = 0; i < g_threads; i++)
        if (bmc_pthread_create(&g_workers[g_n_workers], worker_thread, (void*)(long)g_n_workers) == 0) g_n_workers++;
    for (int i = 0; i < g_threads; i++)          /* the execution pool: -rpcthreads of its own */
        if (bmc_pthread_create(&g_xworkers[g_n_xworkers], exec_thread, NULL) == 0) g_n_xworkers++;
    if (g_n_workers == 0 || g_n_xworkers == 0 || bmc_pthread_create(&g_thread, server_thread, NULL) != 0) {
        if (errmsg && errcap) snprintf(errmsg, errcap, "pthread_create failed");
        g_run = 0; pthread_cond_broadcast(&g_q_cond);
        pthread_mutex_lock(&g_xq_lock); pthread_cond_broadcast(&g_xq_cond); pthread_mutex_unlock(&g_xq_lock);
        for (int i = 0; i < g_n_workers; i++) pthread_join(g_workers[i], NULL);
        for (int i = 0; i < g_n_xworkers; i++) pthread_join(g_xworkers[i], NULL);
        g_n_workers = g_n_xworkers = 0;
        close(g_listen_fd); g_listen_fd = -1;
        if (g_listen_fd6 >= 0){ close(g_listen_fd6); g_listen_fd6 = -1; }
        return -1;
    }
    return 0;
}

void rpc_server_stop(void) {
    if (!g_run) return;
    g_run = 0;
    if (g_ka_wake[1] >= 0){ char b = 1; ssize_t wr = write(g_ka_wake[1], &b, 1); (void)wr; }
    if (g_listen_fd >= 0){ shutdown(g_listen_fd, SHUT_RDWR); close(g_listen_fd); g_listen_fd = -1; }
    if (g_listen_fd6 >= 0){ shutdown(g_listen_fd6, SHUT_RDWR); close(g_listen_fd6); g_listen_fd6 = -1; }
    pthread_join(g_thread, NULL);
    if (g_ka_wake[0] >= 0){ close(g_ka_wake[0]); g_ka_wake[0] = -1; }
    if (g_ka_wake[1] >= 0){ close(g_ka_wake[1]); g_ka_wake[1] = -1; }
    pthread_mutex_lock(&g_q_lock); pthread_cond_broadcast(&g_q_cond); pthread_mutex_unlock(&g_q_lock);
    for (int i = 0; i < g_n_workers; i++) pthread_join(g_workers[i], NULL);
    g_n_workers = 0;
    pthread_mutex_lock(&g_xq_lock); pthread_cond_broadcast(&g_xq_cond); pthread_mutex_unlock(&g_xq_lock);
    for (int i = 0; i < g_n_xworkers; i++) pthread_join(g_xworkers[i], NULL);
    g_n_xworkers = 0;
    /* connections still queued are closed unanswered (Core does the same on shutdown) */
    while (g_q_n > 0){ close(g_q[g_q_head]); g_q_head = (g_q_head + 1) % RPC_QUEUE_CAP; g_q_n--; }
    while (g_xq_n > 0){ close(g_xq[g_xq_head].cfd); free(g_xq[g_xq_head].buf); g_xq_head = (g_xq_head + 1) % RPC_QUEUE_CAP; g_xq_n--; }
}
