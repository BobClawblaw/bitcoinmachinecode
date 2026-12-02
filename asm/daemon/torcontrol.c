/* daemon/torcontrol.c -- see torcontrol.h. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "../bmc_csprng.h"
#include "../bmc_fsync.h"
#include "secure_zero.h"
#include "torcontrol.h"
#include "netaddr.h"
#include "../crypto_hkdf.h"

/* read control-protocol reply lines until the final "250 " / "5xx " line;
 * returns the status code (0 on I/O failure). `buf` collects all lines. */
static int read_reply(int fd, char* buf, long cap, int timeout_ms){
    long o = 0; int code = 0;
    for (;;){
        char line[1024]; long l = 0;
        for (;;){
            struct pollfd pf = { fd, POLLIN, 0 };
            if (poll(&pf, 1, timeout_ms) <= 0) return 0;
            char c; long r = read(fd, &c, 1);
            if (r <= 0){ if (r < 0 && errno == EINTR) continue; return 0; }
            if (c == '\n') break;
            if (c != '\r' && l < (long)sizeof line - 1) line[l++] = c;
        }
        line[l] = 0;
        if (o + l + 2 < cap){ memcpy(buf + o, line, (size_t)l); o += l; buf[o++] = '\n'; buf[o] = 0; }
        if (l >= 4 && line[3] == ' '){ code = atoi(line); break; }   /* final line: "250 OK" */
        if (l < 4) return 0;
    }
    return code;
}
static int send_cmd(int fd, const char* cmd, int timeout_ms){
    long n = (long)strlen(cmd);
    struct pollfd pf = { fd, POLLOUT, 0 };
    if (poll(&pf, 1, timeout_ms) <= 0) return 0;
    return write(fd, cmd, (size_t)n) == n;
}
static int hexbyte(unsigned char b, char* o){ static const char* H = "0123456789ABCDEF"; o[0] = H[b >> 4]; o[1] = H[b & 15]; return 2; }
/* find "KEY=" in a reply and copy its (possibly quoted) value */
static int reply_value(const char* reply, const char* key, char* out, long cap){
    const char* p = strstr(reply, key); if (!p) return 0;
    p += strlen(key);
    int q = (*p == '"'); if (q) p++;
    long n = 0;
    while (*p && n < cap - 1 && (q ? *p != '"' : (*p != ' ' && *p != '\n'))) out[n++] = *p++;
    out[n] = 0; return n > 0;
}
/* tor's control protocol quotes the cookie path with C-style escapes; we
 * handle the plain case (no escapes), which is what tor emits for normal
 * paths */
static int read_file(const char* path, unsigned char* out, long cap){
    int fd = open(path, O_RDONLY); if (fd < 0) return -1;
    long n = read(fd, out, (size_t)cap); close(fd); return (int)n;
}

/* METHODS=NULL,SAFECOOKIE,... as a set: exact names, not substrings (a
 * strstr for "COOKIE" also matched "SAFECOOKIE"). */
static int has_method(const char* methods, const char* name){
    size_t nl = strlen(name);
    for (const char* p = methods; *p; ){
        size_t n = strcspn(p, ",");
        if (n == nl && !memcmp(p, name, nl)) return 1;
        p += n; if (*p == ',') p++;
    }
    return 0;
}
static int unhex32(const char* h, unsigned char out[32]){
    if (strlen(h) != 64) return 0;
    for (int i = 0; i < 64; i++){
        char c = h[i]; int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0) return 0;
        if (i & 1) out[i/2] |= (unsigned char)v; else out[i/2] = (unsigned char)(v << 4);
    }
    return 1;
}
/* Core torcontrol.cpp ComputeResponse: HMAC-SHA256(key, cookie | client
 * nonce | server nonce). */
static void safecookie_hmac(unsigned char out[32], const char* key, const unsigned char cookie[32],
                            const unsigned char cn[32], const unsigned char sn[32]){
    unsigned char m[96];
    memcpy(m, cookie, 32); memcpy(m + 32, cn, 32); memcpy(m + 64, sn, 32);
    hmac_sha256(out, (const unsigned char*)key, strlen(key), m, sizeof m);
}
#define TOR_SAFE_SERVERKEY "Tor safe cookie authentication server-to-controller hash"
#define TOR_SAFE_CLIENTKEY "Tor safe cookie authentication controller-to-server hash"

/* Connect to Tor control port via Unix domain socket ("unix:/path" or "/path"),
 * IPv4, or IPv6 with bounded non-blocking connect timeout. */
static int tor_ctrl_connect(const char* ctrl_ip, int ctrl_port, int timeout_ms, char* err, size_t errcap){
    if (!ctrl_ip || !ctrl_ip[0]){ snprintf(err, errcap, "empty control address"); return -1; }
    int fd = -1;
    struct sockaddr_storage ss;
    socklen_t sslen = 0;
    memset(&ss, 0, sizeof ss);
    if (!strncmp(ctrl_ip, "unix:", 5) || ctrl_ip[0] == '/'){
        const char* upath = (!strncmp(ctrl_ip, "unix:", 5)) ? ctrl_ip + 5 : ctrl_ip;
        struct sockaddr_un* su = (struct sockaddr_un*)&ss;
        if (strlen(upath) >= sizeof(su->sun_path)){ snprintf(err, errcap, "tor unix socket path too long"); return -1; }
        su->sun_family = AF_UNIX;
        snprintf(su->sun_path, sizeof su->sun_path, "%s", upath);
        sslen = (socklen_t)sizeof(*su);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
    } else {
        char host[128];
        size_t hl = strlen(ctrl_ip);
        if (hl >= 2 && ctrl_ip[0] == '[' && ctrl_ip[hl - 1] == ']'){
            if (hl - 2 >= sizeof host){ snprintf(err, errcap, "bad control address"); return -1; }
            memcpy(host, ctrl_ip + 1, hl - 2); host[hl - 2] = 0;
        } else {
            snprintf(host, sizeof host, "%s", ctrl_ip);
        }
        struct in_addr a4; struct in6_addr a6;
        if (inet_pton(AF_INET, host, &a4) == 1){
            struct sockaddr_in* s4 = (struct sockaddr_in*)&ss;
            s4->sin_family = AF_INET; s4->sin_addr = a4; s4->sin_port = htons((unsigned short)ctrl_port);
            sslen = sizeof(*s4);
            fd = socket(AF_INET, SOCK_STREAM, 0);
        } else if (inet_pton(AF_INET6, host, &a6) == 1){
            struct sockaddr_in6* s6 = (struct sockaddr_in6*)&ss;
            s6->sin6_family = AF_INET6; s6->sin6_addr = a6; s6->sin6_port = htons((unsigned short)ctrl_port);
            sslen = sizeof(*s6);
            fd = socket(AF_INET6, SOCK_STREAM, 0);
        } else {
            snprintf(err, errcap, "bad control address");
            return -1;
        }
    }
    if (fd < 0){ snprintf(err, errcap, "cannot create tor control socket"); return -1; }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr*)&ss, sslen);
    if (rc != 0 && errno != EINPROGRESS){ close(fd); snprintf(err, errcap, "cannot connect to tor control port %s:%d", ctrl_ip, ctrl_port); return -1; }
    if (rc != 0){
        struct pollfd pf = { fd, POLLOUT, 0 };
        int pr = poll(&pf, 1, timeout_ms > 0 ? timeout_ms : 5000);
        if (pr <= 0 || !(pf.revents & POLLOUT)){ close(fd); snprintf(err, errcap, "tor control connect timed out"); return -1; }
        int soerr = 0; socklen_t sl = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0){ close(fd); snprintf(err, errcap, "tor control connect failed"); return -1; }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl);
    return fd;
}

int torctl_add_onion(torctl_t* t, const char* ctrl_ip, int ctrl_port,
                     const char* password, const char* cookie_override,
                     int virtual_port, const char* target,
                     const char* keyfile, int timeout_ms){
    t->fd = -1; t->onion[0] = 0; t->err[0] = 0;
    int fd = tor_ctrl_connect(ctrl_ip, ctrl_port, timeout_ms, t->err, sizeof t->err);
    if (fd < 0) return 0;

    char* reply = (char*)calloc(1, 8192);
    char cmd[2048];
    unsigned char cookie[64];
    char key[1024];
    char priv[1024];
    memset(cmd, 0, sizeof cmd);
    memset(cookie, 0, sizeof cookie);
    memset(key, 0, sizeof key);
    memset(priv, 0, sizeof priv);
    int ok = 0;

    if (!reply){ snprintf(t->err, sizeof t->err, "out of memory"); goto cleanup; }

    /* 1. PROTOCOLINFO: which auth methods, where the cookie is */
    if (!send_cmd(fd, "PROTOCOLINFO 1\r\n", timeout_ms) || read_reply(fd, reply, 8192, timeout_ms) != 250){
        snprintf(t->err, sizeof t->err, "PROTOCOLINFO failed"); goto cleanup; }
    char methods[128] = {0}, cookiefile[512] = {0};
    reply_value(reply, "METHODS=", methods, sizeof methods);
    reply_value(reply, "COOKIEFILE=", cookiefile, sizeof cookiefile);

    /* 2. AUTHENTICATE */
    if (password && *password){
        if (!has_method(methods, "HASHEDPASSWORD")){
            snprintf(t->err, sizeof t->err, "-torpassword is set but tor does not offer HASHEDPASSWORD (%s)", methods); goto cleanup; }
        /* Reject CR/LF control characters and escape both backslash and quote */
        char esc[1100]; long o = 0;
        for (const char* p = password; *p; p++){
            if ((unsigned char)*p < 0x20 || *p == '\r' || *p == '\n'){
                secure_zero(esc, sizeof esc);
                snprintf(t->err, sizeof t->err, "-torpassword contains forbidden control character");
                goto cleanup;
            }
            if (o >= (long)sizeof esc - 3){
                secure_zero(esc, sizeof esc);
                snprintf(t->err, sizeof t->err, "-torpassword too long");
                goto cleanup;
            }
            if (*p == '"' || *p == '\\') esc[o++] = '\\';
            esc[o++] = *p;
        }
        esc[o] = 0;
        snprintf(cmd, sizeof cmd, "AUTHENTICATE \"%s\"\r\n", esc);
        secure_zero(esc, sizeof esc);
    } else if (has_method(methods, "NULL")){
        snprintf(cmd, sizeof cmd, "AUTHENTICATE\r\n");
    } else if (has_method(methods, "SAFECOOKIE")){
        const char* path = cookie_override ? cookie_override : cookiefile;
        int n = read_file(path, cookie, sizeof cookie);
        if (n != 32){ snprintf(t->err, sizeof t->err, "cannot read the tor auth cookie %s (%d bytes, need 32)", path, n); goto cleanup; }
        unsigned char cn[32], sn[32], sh[32], want[32];
        if (!bmc_csprng_fill(cn, sizeof cn)){
            snprintf(t->err, sizeof t->err, "no randomness for the SAFECOOKIE nonce"); goto cleanup; }
        char hex[65]; for (int i = 0; i < 32; i++) hexbyte(cn[i], hex + 2*i);
        hex[64] = 0;
        snprintf(cmd, sizeof cmd, "AUTHCHALLENGE SAFECOOKIE %s\r\n", hex);
        if (!send_cmd(fd, cmd, timeout_ms) || read_reply(fd, reply, 8192, timeout_ms) != 250){
            snprintf(t->err, sizeof t->err, "tor AUTHCHALLENGE failed: %.100s", reply); goto cleanup; }
        char shx[80] = {0}, snx[80] = {0};
        if (strlen(reply) < 4 || strncmp(reply + 4, "AUTHCHALLENGE ", 14) || !reply_value(reply, "SERVERHASH=", shx, sizeof shx)
            || !reply_value(reply, "SERVERNONCE=", snx, sizeof snx) || !unhex32(shx, sh) || !unhex32(snx, sn)){
            snprintf(t->err, sizeof t->err, "invalid reply to AUTHCHALLENGE"); goto cleanup; }
        safecookie_hmac(want, TOR_SAFE_SERVERKEY, cookie, cn, sn);
        unsigned char diff = 0; for (int i = 0; i < 32; i++) diff |= (unsigned char)(want[i] ^ sh[i]);
        if (diff){ secure_zero(want, sizeof want); snprintf(t->err, sizeof t->err, "tor's SERVERHASH does not prove the cookie -- not authenticating"); goto cleanup; }
        safecookie_hmac(want, TOR_SAFE_CLIENTKEY, cookie, cn, sn);
        for (int i = 0; i < 32; i++) hexbyte(want[i], hex + 2*i);
        hex[64] = 0;
        snprintf(cmd, sizeof cmd, "AUTHENTICATE %s\r\n", hex);
        secure_zero(want, sizeof want);
        secure_zero(hex, sizeof hex);
        secure_zero(cookie, sizeof cookie);
    } else if (has_method(methods, "HASHEDPASSWORD")){
        snprintf(t->err, sizeof t->err, "tor wants a password and no -torpassword is set"); goto cleanup;
    } else { snprintf(t->err, sizeof t->err, "no supported tor auth method (%s)", methods); goto cleanup; }

    if (!send_cmd(fd, cmd, timeout_ms) || read_reply(fd, reply, 8192, timeout_ms) != 250){
        snprintf(t->err, sizeof t->err, "tor AUTHENTICATE rejected: %.100s", reply); goto cleanup; }
    secure_zero(cmd, sizeof cmd);

    /* 3. ADD_ONION */
    { int n = read_file(keyfile, (unsigned char*)key, sizeof key - 1);
      if (n > 0){ key[n] = 0; char* nl = strchr(key, '\n'); if (nl) *nl = 0; } else key[0] = 0; }
    snprintf(cmd, sizeof cmd, "ADD_ONION %s PoWDefensesEnabled=1 Port=%d,%s\r\n",
             key[0] ? key : "NEW:ED25519-V3", virtual_port, target);
    if (!send_cmd(fd, cmd, timeout_ms) || read_reply(fd, reply, 8192, timeout_ms) != 250){
        snprintf(cmd, sizeof cmd, "ADD_ONION %s Port=%d,%s\r\n",
                 key[0] ? key : "NEW:ED25519-V3", virtual_port, target);
        if (!send_cmd(fd, cmd, timeout_ms) || read_reply(fd, reply, 8192, timeout_ms) != 250){
            snprintf(t->err, sizeof t->err, "ADD_ONION failed: %.100s", reply); goto cleanup; }
    }
    char sid[80] = {0};
    reply_value(reply, "ServiceID=", sid, sizeof sid);
    reply_value(reply, "PrivateKey=", priv, sizeof priv);
    if (strlen(sid) != 56){ snprintf(t->err, sizeof t->err, "ADD_ONION returned no v3 ServiceID"); goto cleanup; }
    snprintf(t->onion, sizeof t->onion, "%s.onion", sid);
    bmc_addr_t a;
    if (!bmc_addr_from_string(&a, t->onion) || a.net != BMC_NET_TORV3){
        snprintf(t->err, sizeof t->err, "ADD_ONION ServiceID is not a valid v3 onion: %s", t->onion); t->onion[0] = 0; goto cleanup; }
    if (!key[0] && priv[0]){
        char ktmp[540]; snprintf(ktmp, sizeof ktmp, "%s.tmp", keyfile);
        int kf = open(ktmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (kf >= 0){
            size_t pl = strlen(priv);
            if (write(kf, priv, pl) == (ssize_t)pl && write(kf, "\n", 1) == 1 && bmc_fsync_durable(kf) == 0){
                close(kf);
                if (rename(ktmp, keyfile) == 0) (void)bmc_fsync_parent_dir(keyfile);
                else unlink(ktmp);
            } else { close(kf); unlink(ktmp); }
        }
    }
    t->fd = fd;
    fd = -1;
    ok = 1;

cleanup:
    if (fd >= 0) close(fd);
    secure_zero(cookie, sizeof cookie);
    secure_zero(cmd, sizeof cmd);
    secure_zero(key, sizeof key);
    secure_zero(priv, sizeof priv);
    if (reply){ secure_zero(reply, 8192); free(reply); }
    return ok;
}
void torctl_close(torctl_t* t){ if (t->fd >= 0) close(t->fd); t->fd = -1; }
