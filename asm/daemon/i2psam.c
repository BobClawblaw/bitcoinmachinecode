/* daemon/i2psam.c -- see i2psam.h. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "i2psam.h"
#include "../base32.h"
#include "secure_zero.h"
#include "../bmc_fsync.h"

extern void sha256_full(unsigned char* out, const void* msg, long len);   /* sha256.asm */

/* I2P's base64 alphabet: standard, with '-' for '+' and '~' for '/' */
static int b64val(char c){
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '~' || c == '/') return 63;
    return -1;
}
static long i2p_b64decode(unsigned char* out, long cap, const char* s){
    long o = 0; unsigned acc = 0; int bits = 0;
    for (; *s && *s != '='; s++){
        int v = b64val(*s); if (v < 0) return -1;
        acc = (acc << 6) | (unsigned)v; bits += 6;
        if (bits >= 8){ bits -= 8; if (o >= cap) return -1; out[o++] = (unsigned char)((acc >> bits) & 0xff); }
    }
    return o;
}
int i2psam_dest_to_b32(char* out, long cap, const char* dest_b64){
    unsigned char raw[4096];
    long n = i2p_b64decode(raw, sizeof raw, dest_b64);
    if (n < 387 || cap < 62) return 0;
    unsigned char h[32]; sha256_full(h, raw, n);
    long l = base32_encode(out, h, 32);
    memcpy(out + l, ".b32.i2p", 9);
    return 1;
}
int i2psam_privkey_to_b32(char* out, long cap, const char* priv_b64){
    unsigned char raw[4096];
    long n = i2p_b64decode(raw, sizeof raw, priv_b64);
    int ok = 0;
    if (n >= 387 && cap >= 62){
        long dest_len = 387 + (((long)raw[385] << 8) | raw[386]);
        if (n >= dest_len){
            unsigned char h[32]; sha256_full(h, raw, dest_len);
            long l = base32_encode(out, h, 32);
            memcpy(out + l, ".b32.i2p", 9);
            ok = 1;
        }
    }
    secure_zero(raw, sizeof raw);
    return ok;
}
static int send_line(int fd, const char* s, int timeout_ms){
    long n = (long)strlen(s);
    struct pollfd pf = { fd, POLLOUT, 0 };
    if (poll(&pf, 1, timeout_ms) <= 0) return 0;
    return write(fd, s, (size_t)n) == n;
}
/* SAM replies are one '\n'-terminated line */
static int read_line(int fd, char* b, long cap, int timeout_ms){
    long n = 0;
    for (;;){
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, timeout_ms) <= 0) return 0;
        char c; long r = read(fd, &c, 1);
        if (r <= 0){ if (r < 0 && errno == EINTR) continue; return 0; }
        if (c == '\n') break;
        if (n < cap - 1) b[n++] = c;
    }
    b[n] = 0; return 1;
}
static int reply_val(const char* line, const char* key, char* out, long cap){
    const char* p = strstr(line, key); if (!p) return 0;
    p += strlen(key);
    int q = (*p == '"'); if (q) p++;
    long n = 0;
    while (*p && n < cap - 1 && (q ? *p != '"' : *p != ' ')) out[n++] = *p++;
    out[n] = 0; return n > 0;
}
static int hello(int fd, int timeout_ms){
    char l[512];
    if (!send_line(fd, "HELLO VERSION MIN=3.1 MAX=3.1\n", timeout_ms)) return 0;
    if (!read_line(fd, l, sizeof l, timeout_ms)) return 0;
    return strstr(l, "RESULT=OK") != NULL;
}
/* Reject CR/LF/whitespace/control characters to prevent SAM command injection. */
static int sam_dest_valid(const char* s){
    if (!s || !s[0]) return 0;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++){
        if (*p <= 0x20 || *p >= 0x7f) return 0;
    }
    return 1;
}

static int sam_open(const char* ip, int port, int timeout_ms){
    if (!ip || port <= 0 || port > 65535) return -1;
    struct sockaddr_storage ss;
    socklen_t sslen = 0;
    int fam = 0;
    memset(&ss, 0, sizeof ss);
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip, &a4) == 1){
        struct sockaddr_in* s4 = (struct sockaddr_in*)&ss;
        s4->sin_family = AF_INET;
        s4->sin_addr = a4;
        s4->sin_port = htons((unsigned short)port);
        sslen = sizeof(*s4);
        fam = AF_INET;
    } else if (inet_pton(AF_INET6, ip, &a6) == 1){
        struct sockaddr_in6* s6 = (struct sockaddr_in6*)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = a6;
        s6->sin6_port = htons((unsigned short)port);
        sslen = sizeof(*s6);
        fam = AF_INET6;
    } else {
        return -1;
    }
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr*)&ss, sslen);
    if (rc != 0 && errno != EINPROGRESS){ close(fd); return -1; }
    if (rc != 0){
        struct pollfd pf = { fd, POLLOUT, 0 };
        int pr = poll(&pf, 1, timeout_ms > 0 ? timeout_ms : 5000);
        if (pr <= 0 || !(pf.revents & POLLOUT)){ close(fd); return -1; }
        int soerr = 0; socklen_t sl = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0){ close(fd); return -1; }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl);
    if (!hello(fd, timeout_ms)){ close(fd); return -1; }
    return fd;
}
int i2psam_session(i2psam_t* s, const char* sam_ip, int sam_port, const char* keyfile, int timeout_ms){
    memset(s, 0, sizeof *s); s->ctrl = -1;
    int fd = sam_open(sam_ip, sam_port, timeout_ms);
    if (fd < 0){ snprintf(s->err, sizeof s->err, "cannot reach the SAM bridge at %s:%d", sam_ip, sam_port); return 0; }
    char* key = (char*)calloc(1, 4096);
    char* cmd = (char*)calloc(1, 8192);
    char* line = (char*)calloc(1, 8192);
    char* dest = (char*)calloc(1, 4096);
    int ok = 0;
    if (!key || !cmd || !line || !dest){
        snprintf(s->err, sizeof s->err, "out of memory");
        goto done;
    }
    { int kf = open(keyfile, O_RDONLY);
      if (kf >= 0){ long n = read(kf, key, 4095); close(kf); if (n > 0){ key[n] = 0; char* nl = strchr(key, '\n'); if (nl) *nl = 0; } else key[0] = 0; } }
    snprintf(s->id, sizeof s->id, "bmc-%d", (int)getpid());
    snprintf(cmd, 8192,
             "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s SIGNATURE_TYPE=7 "
             "i2cp.leaseSetEncType=4,0 inbound.quantity=3 outbound.quantity=3\n",
             s->id, key[0] ? key : "TRANSIENT");
    if (!send_line(fd, cmd, timeout_ms) || !read_line(fd, line, 8192, timeout_ms)){
        snprintf(s->err, sizeof s->err, "SESSION CREATE: no reply"); goto done; }
    if (!strstr(line, "RESULT=OK")){
        snprintf(s->err, sizeof s->err, "SESSION CREATE: %.150s", line); goto done; }
    if (!reply_val(line, "DESTINATION=", dest, 4096)){
        snprintf(dest, 4096, "%s", key);
    } else if (!key[0]){
        char ktmp[540]; snprintf(ktmp, sizeof ktmp, "%s.tmp", keyfile);
        int kf = open(ktmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (kf >= 0){
            size_t dl = strlen(dest);
            if (write(kf, dest, dl) == (ssize_t)dl && write(kf, "\n", 1) == 1 && bmc_fsync_durable(kf) == 0){
                close(kf);
                if (rename(ktmp, keyfile) == 0) (void)bmc_fsync_parent_dir(keyfile);
                else unlink(ktmp);
            } else { close(kf); unlink(ktmp); }
        }
    }
    if (!i2psam_privkey_to_b32(s->b32, sizeof s->b32, dest)){
        snprintf(s->err, sizeof s->err, "cannot derive our .b32.i2p from the destination"); goto done; }
    s->ctrl = fd;
    fd = -1;
    ok = 1;
done:
    if (fd >= 0) close(fd);
    if (key){ secure_zero(key, 4096); free(key); }
    if (cmd){ secure_zero(cmd, 8192); free(cmd); }
    if (line){ secure_zero(line, 8192); free(line); }
    if (dest){ secure_zero(dest, 4096); free(dest); }
    return ok;
}
void i2psam_close(i2psam_t* s){ if (s->ctrl >= 0) close(s->ctrl); s->ctrl = -1; }
int i2psam_connect(i2psam_t* s, const char* sam_ip, int sam_port, const char* dest_or_b32,
                   int timeout_ms, char* err, long errcap){
    if (err && errcap) err[0] = 0;
    if (!sam_dest_valid(dest_or_b32)){
        if (err && errcap) snprintf(err, errcap, "invalid I2P destination");
        return -1;
    }
    int fd = sam_open(sam_ip, sam_port, timeout_ms);
    if (fd < 0){ if (err) snprintf(err, errcap, "SAM unreachable"); return -1; }
    char* cmd = (char*)malloc(8192);
    char* line = (char*)malloc(8192);
    if (!cmd || !line){ free(cmd); free(line); close(fd); return -1; }
    snprintf(cmd, 8192, "STREAM CONNECT ID=%s DESTINATION=%s SILENT=false\n", s->id, dest_or_b32);
    int ok = send_line(fd, cmd, timeout_ms) && read_line(fd, line, 8192, timeout_ms) && strstr(line, "RESULT=OK") != NULL;
    if (!ok){
        if (err && errcap) snprintf(err, errcap, "%.150s", line[0] ? line : "STREAM CONNECT: no reply");
        close(fd); fd = -1;
    }
    free(cmd); free(line);
    return fd;
}
int i2psam_accept(i2psam_t* s, const char* sam_ip, int sam_port, char* peer_b32, long cap, int timeout_ms){
    int fd = sam_open(sam_ip, sam_port, timeout_ms);
    if (fd < 0) return -1;
    char cmd[512];
    char* line = (char*)malloc(8192);
    if (!line){ close(fd); return -1; }
    snprintf(cmd, sizeof cmd, "STREAM ACCEPT ID=%s SILENT=false\n", s->id);
    if (!send_line(fd, cmd, timeout_ms) || !read_line(fd, line, 8192, timeout_ms) || !strstr(line, "RESULT=OK")){
        free(line); close(fd); return -1;
    }
    if (!read_line(fd, line, 8192, timeout_ms)){ free(line); close(fd); return -1; }
    if (peer_b32 && cap){ peer_b32[0] = 0; i2psam_dest_to_b32(peer_b32, cap, line); }
    free(line);
    return fd;
}
