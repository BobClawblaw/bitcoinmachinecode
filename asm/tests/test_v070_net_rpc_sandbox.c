/* asm/tests/test_v070_net_rpc_sandbox.c -- v0.7.0 network, RPC, and parser hardening:
 *  1. I2P SAM destination CRLF/whitespace/control-char injection rejection.
 *  2. ASMap bytecode sanity check rejecting malformed/truncated/out-of-bounds files.
 *  3. Compressed CJDNS IPv6 (fc00::1) eviction protection classification.
 *  4. RPC REST DNS-rebinding defense (Host: evil.example -> 403; Host: localhost /
 *     127.0.0.1 -> allowed) and 200-byte -rpcwhitelist username handling over TCP.
 *  5. rpc_json depth / malformed input resilience (never aborts). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "daemon/i2psam.h"
#include "daemon/asmap.h"
#include "daemon/inbound_evict.h"
#include "rpc_server.h"
#include "rpc_json.h"

extern void rpc_rest_enable(int on);

static int g_pass = 0, g_fail = 0;
static void ck(const char* name, int ok){
    if (ok){ g_pass++; printf("  PASS: %s\n", name); }
    else   { g_fail++; printf("  FAIL: %s\n", name); }
}

static int http_roundtrip(int port, const char* req, char* resp, size_t cap){
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr*)&a, sizeof a) != 0){ close(fd); return -1; }
    size_t reqlen = strlen(req);
    if (write(fd, req, reqlen) != (ssize_t)reqlen){ close(fd); return -1; }
    size_t got = 0;
    while (got + 1 < cap){
        ssize_t n = read(fd, resp + got, cap - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    resp[got] = 0;
    close(fd);
    return (int)got;
}

static void b64_encode(const char* in, char* out){
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in), o = 0;
    for (size_t i = 0; i < len; i += 3){
        unsigned v = ((unsigned)(unsigned char)in[i]) << 16;
        if (i + 1 < len) v |= ((unsigned)(unsigned char)in[i + 1]) << 8;
        if (i + 2 < len) v |= (unsigned)(unsigned char)in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? T[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? T[v & 63] : '=';
    }
    out[o] = 0;
}

int main(void){
    printf("=== test_v070_net_rpc_sandbox ===\n");

    /* 1. I2P SAM destination CRLF / whitespace / control-char injection rejection */
    {
        i2psam_t s; memset(&s, 0, sizeof s);
        s.ctrl = -1;
        snprintf(s.id, sizeof s.id, "bmc-test");
        char ierr[128] = {0};
        ck("i2psam_connect rejects CRLF injection in destination",
           i2psam_connect(&s, "127.0.0.1", 7656, "AAAA\r\nSTREAM ACCEPT", 100, ierr, sizeof ierr) < 0);
        ck("i2psam_connect rejects space in destination",
           i2psam_connect(&s, "127.0.0.1", 7656, "AAAA BBBB", 100, ierr, sizeof ierr) < 0);
        ck("i2psam_connect rejects empty destination",
           i2psam_connect(&s, "127.0.0.1", 7656, "", 100, ierr, sizeof ierr) < 0);
    }

    /* 2. ASMap bytecode sanity check */
    {
        char tmp[] = "/tmp/bmc_v070_asmap_XXXXXX";
        int fd = mkstemp(tmp);
        ck("created temp file for malformed asmap", fd >= 0);
        if (fd >= 0){
            /* 0xff = truncated/invalid jump opcode */
            unsigned char bad1[2] = { 0xff, 0xff };
            (void)!write(fd, bad1, sizeof bad1);
            close(fd);
            ck("asmap_load rejects malformed bytecode", asmap_load(tmp) != 1);

            /* Empty file */
            fd = open(tmp, O_WRONLY | O_TRUNC);
            if (fd >= 0) close(fd);
            ck("asmap_load rejects empty file", asmap_load(tmp) != 1);
            unlink(tmp);
        }
    }

    /* 3. Compressed CJDNS IPv6 eviction classification */
    {
        node_status_t* st = calloc(1, sizeof *st);
        ck("allocated node_status_t for CJDNS eviction check", st != NULL);
        if (st){
            inbound_evict_set_key(0x1122334455667788ULL, 0x8877665544332211ULL);
            /* Fill 24 clearnet peers (group 42) + 1 compressed CJDNS peer [fc00::1]:8333.
             * Make CJDNS peer newest with worst ping so it is ONLY saved by CJDNS net-type protection. */
            const long long NOW = 1000000;
            for (int i = 0; i < 24; i++){
                rpc_peer_t* q = &st->peers[64 + i];
                q->used = 1; q->inbound = 1; q->pid = 1; q->relaytxes = 1; q->services = 9;
                q->conn_time = NOW - 10000 + i;
                q->min_ping_us = 1000 + i;
                q->net_group = 42;
                snprintf(q->addr, sizeof q->addr, "198.51.100.%d:8333", i + 1);
            }
            rpc_peer_t* cjd = &st->peers[64 + 24];
            cjd->used = 1; cjd->inbound = 1; cjd->pid = 1; cjd->relaytxes = 1; cjd->services = 9;
            cjd->conn_time = NOW - 1;       /* newest */
            cjd->min_ping_us = 9999999;     /* worst ping */
            cjd->net_group = 42;            /* same netgroup as clearnet peers */
            snprintf(cjd->addr, sizeof cjd->addr, "[fc00::1]:8333");

            int victim = inbound_select_victim(st, NOW, 64, 127);
            ck("compressed CJDNS [fc00::1]:8333 is protected in eviction selection",
               victim >= 64 && victim != 64 + 24);
            free(st);
        }
    }

    /* 4. RPC server: REST DNS-rebinding defense + 200-byte rpcwhitelist username */
    {
        char longuser[201];
        memset(longuser, 'u', 200);
        longuser[200] = 0;
        char wlspec[256];
        snprintf(wlspec, sizeof wlspec, "%s:getblockcount", longuser);
        rpc_whitelist_clear();
        (void)rpc_whitelist_add(wlspec);
        rpc_rest_enable(1);

        rpc_server_cfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.bind_addr = "127.0.0.1";
        cfg.port = 0;
        cfg.user = longuser;
        cfg.pass = "secretpass";
        cfg.threads = 2;
        cfg.workqueue = 16;
        cfg.timeout_s = 5;

        int port = 0;
        char err[256] = {0};
        int sr = rpc_server_start(&cfg, &port, err, sizeof err);
        ck("rpc_server_start succeeded for v0.7.0 HTTP tests", sr == 0 && port > 0);
        if (sr == 0 && port > 0){
            char resp[4096];

            /* 4a: Evil Host header -> 403 Forbidden on REST */
            int r1 = http_roundtrip(port,
                "GET /rest/chaininfo.json HTTP/1.1\r\n"
                "Host: evil.attacker.example:8332\r\n"
                "Connection: close\r\n\r\n", resp, sizeof resp);
            ck("REST rejects DNS-rebinding Host: evil.attacker.example with 403",
               r1 > 0 && strstr(resp, "403 Forbidden") != NULL);

            /* 4b: Legitimate Host: localhost -> NOT 403 */
            int r2 = http_roundtrip(port,
                "GET /rest/chaininfo.json HTTP/1.1\r\n"
                "Host: localhost:8332\r\n"
                "Connection: close\r\n\r\n", resp, sizeof resp);
            ck("REST allows Host: localhost (no 403)",
               r2 > 0 && strstr(resp, "403 Forbidden") == NULL);

            /* 4c: 200-byte username allowed on whitelisted method, forbidden on non-whitelisted */
            char cred[256], b64[400], req[1024];
            snprintf(cred, sizeof cred, "%s:secretpass", longuser);
            b64_encode(cred, b64);

            const char* body_ok = "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"getblockcount\",\"params\":[]}";
            snprintf(req, sizeof req,
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic %s\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                b64, strlen(body_ok), body_ok);
            int r3 = http_roundtrip(port, req, resp, sizeof resp);
            ck("200-byte rpcwhitelist user allowed on whitelisted method (not 403/401)",
               r3 > 0 && strstr(resp, "403 Forbidden") == NULL && strstr(resp, "401 Unauthorized") == NULL);

            const char* body_deny = "{\"jsonrpc\":\"1.0\",\"id\":2,\"method\":\"stop\",\"params\":[]}";
            snprintf(req, sizeof req,
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic %s\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                b64, strlen(body_deny), body_deny);
            int r4 = http_roundtrip(port, req, resp, sizeof resp);
            ck("200-byte rpcwhitelist user rejected on non-whitelisted method with 403",
               r4 > 0 && strstr(resp, "403 Forbidden") != NULL);

            rpc_server_stop();
        }
    }

    /* 5. rpc_json deeply nested + malformed inputs never abort */
    {
        char deep[2048];
        memset(deep, '[', 600);
        memset(deep + 600, ']', 600);
        deep[1200] = 0;
        rj_val* v = rj_parse(deep, 1200);
        ck("rj_parse rejects excessive nesting cleanly without abort", v == NULL);
        rj_val* okv = rj_parse("{\"a\":[1,2,3]}", 13);
        ck("rj_parse accepts normal JSON", okv != NULL);
        rj_free(okv);
    }

    printf("test_v070_net_rpc_sandbox: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
