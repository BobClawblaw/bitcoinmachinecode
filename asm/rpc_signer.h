/* rpc_signer.h -- the external signer interface (Core's -signer / HWI);
 * see rpc_signer.c for the protocol and the quoting note. */
#ifndef RPC_SIGNER_H
#define RPC_SIGNER_H
#include "rpc_json.h"

/* The operator's signer command (bitcoin.conf signer=). Empty/NULL detaches;
 * with none configured the methods answer Core's exact
 * "Error: restart bitcoind with -signer=<cmd>". */
void rpc_signer_set_cmd(const char* cmd);
void rpc_signer_set_timeout_ms(int ms);
int  rpc_signer_configured(void);

int rpc_signer_enumerate(rj_val** res, long* ec, const char** em);
int rpc_signer_display(const char* fingerprint, const char* desc,
                       rj_val** res, long* ec, const char** em);
/* Ask the configured external signer (HWI) to sign a base64 PSBT via
 * `<signer> [--fingerprint <fp>] signtx '<psbt>'`. On success returns 1 and
 * writes a heap-allocated base64 PSBT to *signed_psbt_out (caller frees). */
int rpc_signer_signtx(const char* fingerprint, const char* psbt_b64,
                      char** signed_psbt_out, long* ec, const char** em);
#endif
