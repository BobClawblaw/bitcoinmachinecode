/* test_rpc_help.c -- unit test for per-method help lookup table (asm/rpc_help.h). */
#include <stdio.h>
#include <string.h>
#include "../rpc_help.h"

static int g_pass = 0, g_fail = 0;
#define CK(msg, cond) do { if (cond){ g_pass++; } else { g_fail++; fprintf(stderr, "FAIL: %s\n", msg); } } while (0)

int main(void){
    const char* core_methods[] = {
        "getblockchaininfo", "getblock", "getblockheader", "getblockhash",
        "getblockcount", "getbestblockhash", "getblocktemplate", "submitblock",
        "gettxout", "gettxoutsetinfo", "dumptxoutset", "loadtxoutset",
        "getmempoolinfo", "getrawmempool", "getmempoolentry", "sendrawtransaction",
        "testmempoolaccept", "submitpackage", "getrawtransaction", "decoderawtransaction",
        "createwallet", "loadwallet", "encryptwallet", "walletpassphrase",
        "getnewaddress", "getbalance", "sendtoaddress", "listunspent",
        "getnetworkinfo", "getpeerinfo", "estimatesmartfee", "help", "stop"
    };
    size_t n = sizeof(core_methods) / sizeof(core_methods[0]);
    for (size_t i = 0; i < n; i++){
        const char* m = core_methods[i];
        const char* doc = rpc_help_lookup(m);
        char buf[128];
        snprintf(buf, sizeof buf, "help lookup present for %s", m ? m : "");
        CK(buf, doc != NULL && m != NULL && strstr(doc, m) != NULL && strlen(doc) > 20);
    }
    CK("NULL returns NULL", rpc_help_lookup(NULL) == NULL);
    CK("empty returns NULL", rpc_help_lookup("") == NULL);
    CK("unknown method returns NULL", rpc_help_lookup("nosuchmethod_xyz") == NULL);
    CK("help count >= 60", rpc_help_count() >= 60);

    printf("test_rpc_help: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
