/* fuzz/fuzz_rpc_http.c -- ASan+UBSan adversarial fuzzer for pre-auth HTTP/1.1
 * request parsing (rpc_net.c), JSON-RPC reply parsing, and -rpcallowip ACL
 * subnet/IP parsing (daemon/rpc_acl.c + daemon/subnet.c).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "rpc_net.h"
#include "daemon/rpc_acl.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 32768) return 0;

    uint8_t mode = data[0] & 3u;
    const char* buf = (const char*)(data + 1);
    size_t len = size - 1;

    if (mode <= 1) {
        /* Pre-auth HTTP/1.1 request parser */
        const char *method = NULL, *path = NULL, *body = NULL;
        size_t mlen = 0, plen = 0, blen = 0;
        int ok = http_request_parse(buf, len, &method, &mlen, &path, &plen, &body, &blen);
        if (ok) {
            /* Invariants: all returned slices must lie strictly inside [buf, buf+len] */
            if (!method || method < buf || method + mlen > buf + len) abort();
            if (!path || path < buf || path + plen > buf + len) abort();
            if (!body || body < buf || body + blen > buf + len) abort();
            if (blen > 0) {
                rj_val* v = rj_parse(body, blen);
                if (v) rj_free(v);
            }
        }
    } else if (mode == 2) {
        /* JSON-RPC 2.0 reply parser */
        rpc_reply rep;
        memset(&rep, 0, sizeof(rep));
        if (rpc_reply_parse(buf, len, &rep)) {
            rpc_reply_free(&rep);
        }
    } else {
        /* -rpcallowip subnet parser & peer IP matcher */
        char spec[128], ip[128];
        size_t half = len / 2;
        size_t s1 = half < sizeof(spec) - 1 ? half : sizeof(spec) - 1;
        size_t s2 = (len - half) < sizeof(ip) - 1 ? (len - half) : sizeof(ip) - 1;
        memcpy(spec, buf, s1); spec[s1] = 0;
        memcpy(ip, buf + half, s2); ip[s2] = 0;
        rpc_acl_reset();
        (void)rpc_acl_add(spec);
        (void)rpc_acl_allows(ip);
        /* Loopback must ALWAYS stay allowed after reset */
        if (!rpc_acl_allows("127.0.0.1") || !rpc_acl_allows("::1")) abort();
    }

    return 0;
}
