/* rpc_cmd_psbt.h - extracted from rpc_commands.c (v0.4.0):
 * PSBT v2 (BIP370) synthesis, decodepsbt, and analyzepsbt. */
/* ==== PSBT v2 (BIP370), 2026-09-01 ============================================
 * Every PSBT RPC works on a v0-SHAPED buffer: the global map begins with the
 * unsigned transaction, real (v0) or SYNTHESIZED from the v2 fields
 * (tx_version, per-input previous txid/index/sequence, required locktimes
 * folded per BIP370, per-output amount/script). The v2 per-input and
 * per-output keys stay inside their maps untouched, so every role that
 * copies "other" keys through keeps them, and psbt_v2_emit turns the result
 * back into the caller's version: strips the unsigned tx, re-adds the v2
 * globals, fills the v2 input/output keys a Creator implies, and sorts every
 * map by key -- Core's serialization order -- so a v2 that Core produced
 * comes back byte-identical. The validation messages are Core's
 * (psbt.h), prefixed "TX decode failed " the way DecodeBase64PSBT's caller
 * reports them. */
typedef struct {
    int version;                       /* 0 or 2 */
    unsigned tx_version;
    int has_fallback; unsigned fallback_locktime;
    int has_mod; unsigned char mod;
    int created;                       /* built from a tx here: sequences are written (Core's constructor sets them) */
    int locktime_conflict;             /* inputs' required locktimes cannot be satisfied together */
    unsigned long n_in, n_out;
} psbt_v2meta;
static char g_psbt_errbuf[192];
static const char* psbt_v2_fail(const char* what){ snprintf(g_psbt_errbuf, sizeof g_psbt_errbuf, "TX decode failed %s", what); return g_psbt_errbuf; }
static unsigned psbt_rd32(const unsigned char* p){ return (unsigned)p[0] | ((unsigned)p[1]<<8) | ((unsigned)p[2]<<16) | ((unsigned)p[3]<<24); }
static void psbt_wr32(unsigned char* p, unsigned v){ p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8); p[2]=(unsigned char)(v>>16); p[3]=(unsigned char)(v>>24); }
static int psbt_kv_cmp(const void* a, const void* b){
    const psbt_kv* x = a; const psbt_kv* y = b;
    unsigned long n = x->kl < y->kl ? x->kl : y->kl;
    int c = memcmp(x->k, y->k, n); if (c) return c;
    return x->kl < y->kl ? -1 : x->kl > y->kl ? 1 : 0;
}
/* Any PSBT -> v0-shaped buffer. Returns the length, or -1 with *err set. */
static long psbt_v2_normalize(const unsigned char* in, long inlen, unsigned char* out, long cap, psbt_v2meta* m, const char** err){
    memset(m, 0, sizeof *m);
    if (inlen < 5 || memcmp(in, "psbt\xff", 5)){ *err = "TX decode failed"; return -1; }
    long p = 5; static psbt_kv g[PSBT_MAXKV]; int gn = psbt_parse_map(in, inlen, &p, g, PSBT_MAXKV);
    long maps_start = p;
    const unsigned char* utx = NULL; unsigned long utxl = 0;
    int f_txver = 0, f_fb = 0, f_in = 0, f_out = 0, f_ver = 0, f_mod = 0; unsigned ver = 0, txver = 0, fb = 0; unsigned long cin = 0, cout = 0; unsigned char mod = 0;
    for (int i = 0; i < gn; i++){
        if (g[i].kl != 1) continue;
        switch (g[i].k[0]){
        case 0x00: utx = g[i].v; utxl = g[i].vl; break;
        case 0x02: if (g[i].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } txver = psbt_rd32(g[i].v); f_txver = 1; break;
        case 0x03: if (g[i].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } fb = psbt_rd32(g[i].v); f_fb = 1; break;
        case 0x04: { unsigned long cc; cin = srw_varint(g[i].v, &cc); if (cc != g[i].vl){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } f_in = 1; } break;
        case 0x05: { unsigned long cc; cout = srw_varint(g[i].v, &cc); if (cc != g[i].vl){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } f_out = 1; } break;
        case 0x06: if (g[i].vl != 1){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } mod = g[i].v[0]; f_mod = 1; break;
        case 0xfb: if (g[i].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } ver = psbt_rd32(g[i].v); f_ver = 1;
                   if (ver > 2){ *err = psbt_v2_fail("Unsupported version number"); return -1; } break;
        default: break;
        }
    }
    (void)f_ver;
    if (ver == 0){
        if (!utx){ *err = psbt_v2_fail("No unsigned transaction was provided"); return -1; }
        if (f_txver){ *err = psbt_v2_fail("PSBT_GLOBAL_TX_VERSION is not allowed in PSBTv0"); return -1; }
        if (f_fb){ *err = psbt_v2_fail("PSBT_GLOBAL_FALLBACK_LOCKTIME is not allowed in PSBTv0"); return -1; }
        if (f_in){ *err = psbt_v2_fail("PSBT_GLOBAL_INPUT_COUNT is not allowed in PSBTv0"); return -1; }
        if (f_out){ *err = psbt_v2_fail("PSBT_GLOBAL_OUTPUT_COUNT is not allowed in PSBTv0"); return -1; }
        if (f_mod){ *err = psbt_v2_fail("PSBT_GLOBAL_TX_MODIFIABLE is not allowed in PSBTv0"); return -1; }
        if (inlen > cap){ *err = "TX decode failed"; return -1; }
        memcpy(out, in, (size_t)inlen);
        m->version = 0; m->tx_version = psbt_rd32(utx);
        { unsigned long cc; long q = 4; m->n_in = srw_varint(utx + q, &cc); q += cc;
          for (unsigned long k = 0; k < m->n_in && (unsigned long)q < utxl; k++){ q += 36; unsigned long sl = srw_varint(utx + q, &cc); q += cc + sl + 4; }
          m->n_out = (unsigned long)q < utxl ? srw_varint(utx + q, &cc) : 0; }
        return inlen;
    }
    if (ver == 1){ *err = psbt_v2_fail("There is no PSBT version 1"); return -1; }
    if (!f_txver){ *err = psbt_v2_fail("PSBT_GLOBAL_TX_VERSION is required in PSBTv2"); return -1; }
    if (!f_in){ *err = psbt_v2_fail("PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2"); return -1; }
    if (!f_out){ *err = psbt_v2_fail("PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2"); return -1; }
    if (utx){ *err = psbt_v2_fail("PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2"); return -1; }
    if (cin > PSBT_MAXIO || cout > PSBT_MAXIO){ *err = "TX decode failed PSBT too large"; return -1; }
    m->version = 2; m->tx_version = txver; m->has_fallback = f_fb; m->fallback_locktime = fb; m->has_mod = f_mod; m->mod = mod; m->n_in = cin; m->n_out = cout;
    /* inputs: previous txid/index required; sequence, required locktimes optional */
    static unsigned char tx[200000]; long t = 0;
    psbt_wr32(tx + t, txver); t += 4;
    t += crt_varint(tx + t, cin);
    int have_time = 1, have_height = 1; unsigned time_lock = 0, height_lock = 0;
    for (unsigned long i = 0; i < cin; i++){
        static psbt_kv kv[PSBT_MAXKV]; int n = psbt_parse_map(in, inlen, &p, kv, PSBT_MAXKV);
        const unsigned char* ptxid = NULL; int f_idx = 0; unsigned idx = 0, seq = 0xffffffffu; int f_tl = 0, f_hl = 0; unsigned tl = 0, hl = 0;
        for (int j = 0; j < n; j++){
            if (kv[j].kl != 1) continue;
            switch (kv[j].k[0]){
            case 0x0e: if (kv[j].vl != 32){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } ptxid = kv[j].v; break;
            case 0x0f: if (kv[j].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } idx = psbt_rd32(kv[j].v); f_idx = 1; break;
            case 0x10: if (kv[j].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } seq = psbt_rd32(kv[j].v); break;
            case 0x11: if (kv[j].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } tl = psbt_rd32(kv[j].v); f_tl = 1;
                       if (tl < 500000000u){ *err = psbt_v2_fail("Required time based locktime is invalid (less than 500000000)"); return -1; } break;
            case 0x12: if (kv[j].vl != 4){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } hl = psbt_rd32(kv[j].v); f_hl = 1;
                       if (hl >= 500000000u){ *err = psbt_v2_fail("Required height based locktime is invalid (greater than or equal to 500000000)"); return -1; }
                       if (hl == 0){ *err = psbt_v2_fail("Required height based locktime is invalid (0)"); return -1; } break;
            default: break;
            }
        }
        if (!ptxid){ *err = psbt_v2_fail("Previous TXID is required in PSBTv2"); return -1; }
        if (!f_idx){ *err = psbt_v2_fail("Previous output's index is required in PSBTv2"); return -1; }
        /* BIP370 locktime fold (Core ComputeTimeLock) */
        if (f_tl && !f_hl){ have_height = 0; if (!have_time) m->locktime_conflict = 1; }
        else if (!f_tl && f_hl){ have_time = 0; if (!have_height) m->locktime_conflict = 1; }
        if (f_tl && have_time && tl > time_lock) time_lock = tl;
        if (f_hl && have_height && hl > height_lock) height_lock = hl;
        if (t + 41 > (long)sizeof tx){ *err = "TX decode failed PSBT too large"; return -1; }
        memcpy(tx + t, ptxid, 32); t += 32; psbt_wr32(tx + t, idx); t += 4; tx[t++] = 0x00; psbt_wr32(tx + t, seq); t += 4;
    }
    t += crt_varint(tx + t, cout);
    for (unsigned long i = 0; i < cout; i++){
        static psbt_kv kv[PSBT_MAXKV]; int n = psbt_parse_map(in, inlen, &p, kv, PSBT_MAXKV);
        const unsigned char* amt = NULL; const unsigned char* sc = NULL; unsigned long scl = 0; int f_sc = 0;
        for (int j = 0; j < n; j++){
            if (kv[j].kl != 1) continue;
            if (kv[j].k[0] == 0x03){ if (kv[j].vl != 8){ *err = psbt_v2_fail("Size of value was not the stated size"); return -1; } amt = kv[j].v; }
            else if (kv[j].k[0] == 0x04){ sc = kv[j].v; scl = kv[j].vl; f_sc = 1; }
        }
        if (!amt){ *err = psbt_v2_fail("Output amount is required in PSBTv2"); return -1; }
        if (!f_sc){ *err = psbt_v2_fail("Output script is required in PSBTv2"); return -1; }
        if (t + 17 + (long)scl > (long)sizeof tx){ *err = "TX decode failed PSBT too large"; return -1; }
        memcpy(tx + t, amt, 8); t += 8; t += crt_varint(tx + t, scl); if (scl) memcpy(tx + t, sc, scl); t += scl;
    }
    unsigned locktime = 0;
    if (!m->locktime_conflict){
        if (have_height && height_lock > 0) locktime = height_lock;
        else if (have_time && time_lock > 0) locktime = time_lock;
        else locktime = f_fb ? fb : 0;
    }
    psbt_wr32(tx + t, locktime); t += 4;
    /* write: magic | global [unsigned tx, then every other global key except the v2 ones] | the maps verbatim */
    long o = 0;
    if (5 + 12 + t + (inlen - maps_start) + 64 > cap){ *err = "TX decode failed PSBT too large"; return -1; }
    memcpy(out, "psbt\xff", 5); o = 5;
    out[o++] = 0x01; out[o++] = 0x00; o += crt_varint(out + o, (unsigned long long)t); memcpy(out + o, tx, (size_t)t); o += t;
    for (int i = 0; i < gn; i++){
        if (g[i].kl == 1 && (g[i].k[0] == 0x00 || (g[i].k[0] >= 0x02 && g[i].k[0] <= 0x06) || g[i].k[0] == 0xfb)) continue;
        if (o + 20 + (long)g[i].kl + (long)g[i].vl > cap){ *err = "TX decode failed PSBT too large"; return -1; }
        o += crt_varint(out + o, g[i].kl); memcpy(out + o, g[i].k, g[i].kl); o += g[i].kl;
        o += crt_varint(out + o, g[i].vl); memcpy(out + o, g[i].v, g[i].vl); o += g[i].vl;
    }
    out[o++] = 0x00;
    memcpy(out + o, in + maps_start, (size_t)(inlen - maps_start)); o += inlen - maps_start;
    return o;
}
/* v0-shaped buffer -> the caller's version. Returns the length or -1. */
static long psbt_v2_emit(const unsigned char* v0, long v0len, unsigned char* out, long cap, const psbt_v2meta* m){
    if (m->version != 2){ if (v0len > cap) return -1; memcpy(out, v0, (size_t)v0len); return v0len; }
    long p = 5; static psbt_kv g[PSBT_MAXKV + 8]; int gn = psbt_parse_map(v0, v0len, &p, g, PSBT_MAXKV);
    const unsigned char* utx = NULL; unsigned long utxl = 0;
    for (int i = 0; i < gn; i++) if (g[i].kl == 1 && g[i].k[0] == 0x00){ utx = g[i].v; utxl = g[i].vl; }
    if (!utx) return -1;
    static crt_in_t uin[PSBT_MAXIO]; int n_in, sw; unsigned long ost, oen;
    if (!crt_walk(utx, utxl, uin, PSBT_MAXIO, &n_in, &ost, &oen, &sw)) return -1;
    unsigned long n_out; unsigned long cc; n_out = srw_varint(utx + ost, &cc);
    /* globals: drop the unsigned tx and any stale v2 globals, add the current ones, sort */
    static unsigned char kb[8][2], vb[8][9]; int kn = 0; static psbt_kv add[8]; int an = 0;
    static psbt_kv gg[PSBT_MAXKV + 8]; int ggn = 0;
    for (int i = 0; i < gn; i++){ if (g[i].kl == 1 && (g[i].k[0] == 0x00 || (g[i].k[0] >= 0x02 && g[i].k[0] <= 0x06) || g[i].k[0] == 0xfb)) continue; gg[ggn++] = g[i]; }
    #define PSBT_ADD1(T, VAL, VL) do{ kb[kn][0] = (T); add[an].k = kb[kn]; add[an].kl = 1; memcpy(vb[kn], (VAL), (VL)); add[an].v = vb[kn]; add[an].vl = (VL); an++; kn++; }while(0)
    { unsigned char v4[4]; psbt_wr32(v4, m->tx_version ? m->tx_version : psbt_rd32(utx)); PSBT_ADD1(0x02, v4, 4); }
    if (m->has_fallback){ unsigned char v4[4]; psbt_wr32(v4, m->fallback_locktime); PSBT_ADD1(0x03, v4, 4); }
    { unsigned char cs[9]; long l = crt_varint(cs, (unsigned long long)n_in); PSBT_ADD1(0x04, cs, (unsigned long)l); }
    { unsigned char cs[9]; long l = crt_varint(cs, (unsigned long long)n_out); PSBT_ADD1(0x05, cs, (unsigned long)l); }
    if (m->has_mod){ PSBT_ADD1(0x06, &m->mod, 1); }
    { unsigned char v4[4]; psbt_wr32(v4, 2); PSBT_ADD1(0xfb, v4, 4); }
    for (int i = 0; i < an; i++) gg[ggn++] = add[i];
    qsort(gg, (size_t)ggn, sizeof(psbt_kv), psbt_kv_cmp);
    long o = 0; memcpy(out, "psbt\xff", 5); o = 5;
    { long m = psbt_ser_map_b(out + o, cap - o, gg, ggn); if (m < 0) return -1; o += m; }
    /* inputs: fill previous txid/index (+sequence for a PSBT created here), sort */
    static const unsigned char K0E = 0x0e, K0F = 0x0f, K10 = 0x10, K03 = 0x03, K04 = 0x04;
    for (int i = 0; i < n_in; i++){
        static psbt_kv kv[PSBT_MAXKV + 3]; int n = psbt_parse_map(v0, v0len, &p, kv, PSBT_MAXKV);
        int has_e = 0, has_f = 0, has_s = 0;
        for (int j = 0; j < n; j++) if (kv[j].kl == 1){ if (kv[j].k[0] == 0x0e) has_e = 1; else if (kv[j].k[0] == 0x0f) has_f = 1; else if (kv[j].k[0] == 0x10) has_s = 1; }
        if (!has_e){ kv[n].k = &K0E; kv[n].kl = 1; kv[n].v = uin[i].op; kv[n].vl = 32; n++; }
        if (!has_f){ kv[n].k = &K0F; kv[n].kl = 1; kv[n].v = uin[i].op + 32; kv[n].vl = 4; n++; }
        if (!has_s && m->created){ kv[n].k = &K10; kv[n].kl = 1; kv[n].v = uin[i].op + 37; kv[n].vl = 4; n++; }   /* empty scriptSig: the sequence follows the 1-byte length */
        qsort(kv, (size_t)n, sizeof(psbt_kv), psbt_kv_cmp);
        long m2 = psbt_ser_map_b(out + o, cap - o, kv, n); if (m2 < 0) return -1;
        o += m2;
    }
    { const unsigned char* q = utx + ost + cc;
      for (unsigned long i = 0; i < n_out; i++){
        static psbt_kv kv[PSBT_MAXKV + 3]; int n = psbt_parse_map(v0, v0len, &p, kv, PSBT_MAXKV);
        const unsigned char* amt = q; unsigned long c2; unsigned long sl = srw_varint(q + 8, &c2); const unsigned char* sc = q + 8 + c2; q += 8 + c2 + sl;
        int has_a = 0, has_sc = 0;
        for (int j = 0; j < n; j++) if (kv[j].kl == 1){ if (kv[j].k[0] == 0x03) has_a = 1; else if (kv[j].k[0] == 0x04) has_sc = 1; }
        if (!has_a){ kv[n].k = &K03; kv[n].kl = 1; kv[n].v = amt; kv[n].vl = 8; n++; }
        if (!has_sc){ kv[n].k = &K04; kv[n].kl = 1; kv[n].v = sc; kv[n].vl = sl; n++; }
        qsort(kv, (size_t)n, sizeof(psbt_kv), psbt_kv_cmp);
        long m2 = psbt_ser_map_b(out + o, cap - o, kv, n); if (m2 < 0) return -1;
        o += m2;
      } }
    return o;
}
/* Core's GetUniqueID for v2 hashes the unsigned tx with every sequence zeroed */
static int psbt_same_tx_seqblind(const unsigned char* a, const unsigned char* b, unsigned long len){
    static unsigned char ca[200000], cb[200000]; if (len > sizeof ca) return 0;
    memcpy(ca, a, len); memcpy(cb, b, len);
    for (int w = 0; w < 2; w++){ unsigned char* t = w ? cb : ca; unsigned long cc; long q = 4; unsigned long n_in = srw_varint(t + q, &cc); q += cc;
        for (unsigned long k = 0; k < n_in && (unsigned long)q + 41 <= len; k++){ q += 36; unsigned long sl = srw_varint(t + q, &cc); q += cc + sl; memset(t + q, 0, 4); q += 4; } }
    return memcmp(ca, cb, len) == 0;
}
/* decode + normalize a base64 PSBT into `out`; 0 with ec/em on failure */
static int psbt_load(const char* b64, unsigned char* out, long cap, long* outlen, psbt_v2meta* m, long* ec, const char** em){
    static unsigned char raw[400000]; long rl = 0;
    if (!crt_b64dec(b64, raw, sizeof raw, &rl) || rl < 5 || memcmp(raw, "psbt\xff", 5)){ *ec = -22; *em = "TX decode failed"; return 0; }
    const char* err = NULL; long n = psbt_v2_normalize(raw, rl, out, cap, m, &err);
    if (n < 0){ *ec = -22; *em = err ? err : "TX decode failed"; return 0; }
    *outlen = n; return 1;
}
/* v0-shaped bytes -> base64 in the caller's version (malloc'd) */
static char* psbt_b64_out(const unsigned char* v0, long v0len, const psbt_v2meta* m){
    static unsigned char ob[440000]; long n = psbt_v2_emit(v0, v0len, ob, sizeof ob, m);
    if (n < 0) return NULL;
    char* b = malloc((size_t)((n + 2) / 3) * 4 + 1); if (!b) return NULL;
    crt_b64(b, ob, n); return b;
}
/* psbt_version argument (Core: default 2, only 0 or 2) at `idx` */
/* Core checks this argument's TYPE before the method body and its VALUE after.
 * Measured against v31.1, 2026-09-15, with a real signed transaction:
 *   converttopsbt <signed tx> false true "x" -> -3  Position 4 (psbt_version)
 *   converttopsbt <signed tx> false true 7   -> -22 Inputs must not have scriptSigs
 * So a bad TYPE beats the decode error and a bad VALUE loses to it. Calling
 * the whole check at the end, as this did, could only ever produce the second
 * ordering -- the -3 was written but unreachable for any transaction that
 * failed to decode or carried signatures. Hence the two stages.
 *
 * The position is the caller's index + 1; both callers name it psbt_version
 * (createpsbt has it at 6, converttopsbt at 4). */
static int psbt_version_type(const rj_val* params, unsigned long idx, long* ec, const char** em){
    if (params && params->typ == RJ_ARR && params->nitems > idx &&
        params->items[idx]->typ != RJ_NULL && params->items[idx]->typ != RJ_NUM){
        static char tb[256];
        return rpc_wrong_type(ec, em, tb, sizeof tb, (int)idx + 1, "psbt_version",
                              params->items[idx], "number"); }
    return 1;
}
static int psbt_version_arg(const rj_val* params, unsigned long idx, int* ver, long* ec, const char** em){
    *ver = 2;
    if (!psbt_version_type(params, idx, ec, em)) return 0;
    if (params && params->typ == RJ_ARR && params->nitems > idx && params->items[idx]->typ != RJ_NULL){
        long v = strtol(params->items[idx]->str, 0, 10);
        if (v != 0 && v != 2){ *ec = -8; *em = "The PSBT version can only be 2 or 0"; return 0; }
        *ver = (int)v;
    }
    return 1;
}
/* wrap an unsigned tx as a PSBT of the requested version (Core's Creator) */
static char* psbt_wrap_version(const unsigned char* tx, long n, size_t nin, size_t nout, int ver){
    char* b64 = psbt_wrap_unsigned(tx, n, nin, nout); if (!b64 || ver != 2) return b64;
    static unsigned char v0[400000]; long v0l = 0;
    if (!crt_b64dec(b64, v0, sizeof v0, &v0l)){ free(b64); return NULL; }
    free(b64);
    psbt_v2meta m; memset(&m, 0, sizeof m); m.version = 2; m.tx_version = psbt_rd32(tx);
    m.has_fallback = 1; m.fallback_locktime = psbt_rd32(tx + n - 4); m.created = 1;
    return psbt_b64_out(v0, v0l, &m);
}

static void psbt_path_str(char* out, unsigned long cap, const unsigned char* p, unsigned long n){
    /* Core's WriteHDKeypath: "m" then "/<i>" with an h suffix for hardened */
    unsigned long o = 0; o += (unsigned long)snprintf(out + o, cap - o, "m");
    for (unsigned long i = 0; i + 4 <= n && o + 16 < cap; i += 4){
        unsigned v = (unsigned)p[i] | ((unsigned)p[i+1]<<8) | ((unsigned)p[i+2]<<16) | ((unsigned)p[i+3]<<24);
        o += (unsigned long)snprintf(out + o, cap - o, "/%u%s", v & 0x7fffffffu, (v & 0x80000000u) ? "h" : "");
    }
}
static rj_val* psbt_hexval(const unsigned char* v, unsigned long n){ char* h = malloc(n*2+1); if (!h) return rj_str(""); bin_to_hex(h, v, n); rj_val* r = rj_str(h); free(h); return r; }
static rj_val* psbt_obj_arr(rj_val* o, const char* name){ rj_val* a = rj_obj_get(o, name); if (!a){ a = rj_arr(); rj_obj_set(o, name, a); } return a; }
/* decodepsbt input/output taproot + partial-signature fields, Core's names
 * (rpc/rawtransaction.cpp decodepsbt). Returns 1 if the key was consumed. */
static int psbt_decode_common(rj_val* o, const unsigned char* key, unsigned long kl, const unsigned char* val, unsigned long vl, int is_input){
    unsigned char t = key[0];
    if (is_input){
        /* CRIT-05: cap pubkey length to valid compressed (33) or uncompressed (65)
         * pubkeys so bin_to_hex cannot overflow stack buffer kh[140]. */
        if (t == 0x02 && (kl == 34 || kl == 66)){ rj_val* ps = rj_obj_get(o, "partial_signatures"); if (!ps){ ps = rj_obj(); rj_obj_set(o, "partial_signatures", ps); }
            char kh[140]; bin_to_hex(kh, key+1, kl-1); rj_obj_set(ps, kh, psbt_hexval(val, vl)); return 1; }
        if (t == 0x03 && vl == 4){ unsigned v = (unsigned)val[0] | ((unsigned)val[1]<<8); const char* nm = NULL;
            switch (v){ case 0: nm = "DEFAULT"; break; case 1: nm = "ALL"; break; case 2: nm = "NONE"; break; case 3: nm = "SINGLE"; break;
                        case 0x81: nm = "ALL|ANYONECANPAY"; break; case 0x82: nm = "NONE|ANYONECANPAY"; break; case 0x83: nm = "SINGLE|ANYONECANPAY"; break; default: break; }
            if (nm) rj_obj_set(o, "sighash", rj_str(nm));
            return 1; }
        if (t == 0x06 && kl >= 34 && vl >= 4){ rj_val* a = psbt_obj_arr(o, "bip32_derivs"); rj_val* d = rj_obj();
            rj_obj_set(d, "pubkey", psbt_hexval(key+1, kl-1)); rj_obj_set(d, "master_fingerprint", psbt_hexval(val, 4));
            char ps[512]; psbt_path_str(ps, sizeof ps, val+4, vl-4); rj_obj_set(d, "path", rj_str(ps)); rj_arr_push(a, d); return 1; }
        if (t == 0x08){ rj_val* a = rj_arr(); const unsigned char* q = val; unsigned long cc; unsigned long cnt = srw_varint(q, &cc); q += cc;
            for (unsigned long z = 0; z < cnt && (unsigned long)(q - val) < vl; z++){ unsigned long l = srw_varint(q, &cc); q += cc; if ((unsigned long)(q - val) + l > vl) break; rj_arr_push(a, psbt_hexval(q, l)); q += l; }
            rj_obj_set(o, "final_scriptwitness", a); return 1; }
        if (t == 0x13 && (vl == 64 || vl == 65)){ rj_obj_set(o, "taproot_key_path_sig", psbt_hexval(val, vl)); return 1; }
        if (t == 0x14 && kl == 65){ rj_val* a = psbt_obj_arr(o, "taproot_script_path_sigs"); rj_val* d = rj_obj();
            rj_obj_set(d, "pubkey", psbt_hexval(key+1, 32)); rj_obj_set(d, "leaf_hash", psbt_hexval(key+33, 32)); rj_obj_set(d, "sig", psbt_hexval(val, vl)); rj_arr_push(a, d); return 1; }
        if (t == 0x15 && kl >= 34 && vl >= 1){ rj_val* a = psbt_obj_arr(o, "taproot_scripts"); rj_val* d = NULL;
            /* Core groups control blocks by (script, leaf_ver) */
            for (unsigned long z = 0; z < a->nitems; z++){ rj_val* e = a->items[z]; rj_val* sc = rj_obj_get(e, "script"); rj_val* lv = rj_obj_get(e, "leaf_ver");
                if (sc && sc->str && strlen(sc->str) == (vl-1)*2 && lv && (unsigned)strtoul(lv->str, 0, 10) == val[vl-1]){ char* h = malloc(vl*2); bin_to_hex(h, val, vl-1); int same = !strcmp(h, sc->str); free(h); if (same){ d = e; break; } } }
            if (!d){ d = rj_obj(); rj_obj_set(d, "script", psbt_hexval(val, vl-1)); rj_obj_set(d, "leaf_ver", rj_numf("%u", (unsigned)val[vl-1])); rj_obj_set(d, "control_blocks", rj_arr()); rj_arr_push(a, d); }
            rj_arr_push(rj_obj_get(d, "control_blocks"), psbt_hexval(key+1, kl-1)); return 1; }
        if (t == 0x17 && vl == 32){ rj_obj_set(o, "taproot_internal_key", psbt_hexval(val, 32)); return 1; }
        if (t == 0x18 && vl == 32){ rj_obj_set(o, "taproot_merkle_root", psbt_hexval(val, 32)); return 1; }
    } else {
        if (t == 0x02 && kl >= 34 && vl >= 4){ rj_val* a = psbt_obj_arr(o, "bip32_derivs"); rj_val* d = rj_obj();
            rj_obj_set(d, "pubkey", psbt_hexval(key+1, kl-1)); rj_obj_set(d, "master_fingerprint", psbt_hexval(val, 4));
            char ps[512]; psbt_path_str(ps, sizeof ps, val+4, vl-4); rj_obj_set(d, "path", rj_str(ps)); rj_arr_push(a, d); return 1; }
        if (t == 0x05 && vl == 32){ rj_obj_set(o, "taproot_internal_key", psbt_hexval(val, 32)); return 1; }
        if (t == 0x06){ rj_val* a = rj_arr(); const unsigned char* q = val;
            while ((unsigned long)(q - val) + 2 < vl){ unsigned char depth = q[0], lv = q[1]; unsigned long cc; unsigned long l = srw_varint(q+2, &cc); q += 2 + cc; if ((unsigned long)(q - val) + l > vl) break;
                rj_val* d = rj_obj(); rj_obj_set(d, "depth", rj_numf("%u", depth)); rj_obj_set(d, "leaf_ver", rj_numf("%u", lv)); rj_obj_set(d, "script", psbt_hexval(q, l)); rj_arr_push(a, d); q += l; }
            rj_obj_set(o, "taproot_tree", a); return 1; }
    }
    /* taproot bip32 derivs share a shape on both sides: 0x16 (input) / 0x07 (output) */
    if (((is_input && t == 0x16) || (!is_input && t == 0x07)) && kl == 33){
        unsigned long cc; unsigned long nlh = srw_varint(val, &cc); unsigned long q = cc + nlh * 32; if (q + 4 > vl) return 1;
        rj_val* a = psbt_obj_arr(o, "taproot_bip32_derivs"); rj_val* d = rj_obj();
        rj_obj_set(d, "pubkey", psbt_hexval(key+1, 32)); rj_obj_set(d, "master_fingerprint", psbt_hexval(val+q, 4));
        char ps[512]; psbt_path_str(ps, sizeof ps, val+q+4, vl-q-4); rj_obj_set(d, "path", rj_str(ps));
        rj_val* lh = rj_arr(); for (unsigned long z = 0; z < nlh; z++) rj_arr_push(lh, psbt_hexval(val+cc+z*32, 32)); rj_obj_set(d, "leaf_hashes", lh);
        rj_arr_push(a, d); return 1; }
    return 0;
}
/* MuSig2 (BIP373) in decodepsbt, Core's field names: musig2_participant_pubkeys
 * [{aggregate_pubkey, participant_pubkeys[]}], musig2_pubnonces /
 * musig2_partial_sigs [{participant_pubkey, aggregate_pubkey, [leaf_hash],
 * pubnonce|partial_sig}] */
static rj_val* psbt_arr_at(rj_val* o, const char* name){ rj_val* a=rj_obj_get(o,name); if(!a){ a=rj_arr(); rj_obj_set(o,name,a); a=rj_obj_get(o,name); } return a; }
static void psbt_musig_participants(rj_val* o, const unsigned char* agg, const unsigned char* val, unsigned long vl){
    rj_val* e=rj_obj(); psbt_field_hex(e,"aggregate_pubkey",agg,33);
    rj_val* parts=rj_arr(); for (unsigned long q=0;q+33<=vl;q+=33){ char h[67]; bin_to_hex(h,val+q,33); rj_arr_push(parts,rj_str(h)); }
    rj_obj_set(e,"participant_pubkeys",parts); rj_arr_push(psbt_arr_at(o,"musig2_participant_pubkeys"),e);
}
static void psbt_musig_signer_field(rj_val* o, unsigned char type, const unsigned char* key, unsigned long kl, const unsigned char* val, unsigned long vl){
    rj_val* e=rj_obj(); psbt_field_hex(e,"participant_pubkey",key+1,33); psbt_field_hex(e,"aggregate_pubkey",key+34,33);
    if (kl==99) psbt_field_hex(e,"leaf_hash",key+67,32);
    psbt_field_hex(e,type==0x1b?"pubnonce":"partial_sig",val,vl);
    rj_arr_push(psbt_arr_at(o,type==0x1b?"musig2_pubnonces":"musig2_partial_sigs"),e);
}
static int cmd_decodepsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    const char* b64 = rpc_param_str(params,0,ec,em); if (!b64) return 0;
    static unsigned char buf[400000]; long blen=0; psbt_v2meta vm;
    if (!psbt_load(b64, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    long p=5; const unsigned char* utx=NULL; unsigned long utxlen=0; int psbtver=vm.version;
    while (p<blen){ unsigned long cc; unsigned long kl=srw_varint(buf+p,&cc); p+=cc; if (kl==0) break;
        const unsigned char* key=buf+p; p+=kl;
        unsigned long vl=srw_varint(buf+p,&cc); p+=cc; const unsigned char* val=buf+p; p+=vl;
        if (kl>=1 && key[0]==0x00){ utx=val; utxlen=vl; }
    }
    rj_val* o=rj_obj();
    long n_in=0, n_out=0; rj_val* txo=NULL;
    if (utx){
        long e2; const char* m2;
        if (rpc_chain_decode_rawtx(utx,(long)utxlen,&txo,&e2,&m2)){
            rj_val* vin=rj_obj_get(txo,"vin"); rj_val* vout=rj_obj_get(txo,"vout");
            n_in = vin?(long)vin->nitems:0; n_out = vout?(long)vout->nitems:0;
            if (psbtver < 2) rj_obj_set(o,"tx",txo);                /* Core: the decoded tx only for v0 */
        }
    }
    rj_obj_set(o,"global_xpubs",rj_arr());
    if (psbtver >= 2){                                              /* Core's PSBTv2 globals, in its order */
        rj_obj_set(o,"tx_version",rj_numf("%u",vm.tx_version));
        if (vm.has_fallback) rj_obj_set(o,"fallback_locktime",rj_numf("%u",vm.fallback_locktime));
        rj_obj_set(o,"input_count",rj_numf("%lu",vm.n_in));
        rj_obj_set(o,"output_count",rj_numf("%lu",vm.n_out));
        if (vm.has_mod){ rj_obj_set(o,"inputs_modifiable",rj_bool(vm.mod&1)); rj_obj_set(o,"outputs_modifiable",rj_bool((vm.mod>>1)&1)); rj_obj_set(o,"has_sighash_single",rj_bool((vm.mod>>2)&1)); }
    }
    rj_obj_set(o,"psbt_version",rj_numf("%d",psbtver));
    rj_obj_set(o,"proprietary",rj_arr());
    rj_obj_set(o,"unknown",rj_obj());
    rj_val* ins=rj_arr();
    long long total_in = 0; int have_all_utxos = 1;                 /* Core: "fee" when every input's UTXO is known */
    static crt_in_t d_uin[PSBT_MAXIO]; int d_nin = 0; { int sw; unsigned long os, oe; if (!utx || !crt_walk(utx, utxlen, d_uin, PSBT_MAXIO, &d_nin, &os, &oe, &sw)) d_nin = 0; }
    for (long i=0;i<n_in && p<blen;i++){
        rj_val* io=rj_obj(); long long in_val = -1;
        while (p<blen){ unsigned long cc; unsigned long kl=srw_varint(buf+p,&cc); p+=cc; if (kl==0) break;
            const unsigned char* key=buf+p; p+=kl; unsigned long vl=srw_varint(buf+p,&cc); p+=cc; const unsigned char* val=buf+p; p+=vl;
            if (kl>=1){ switch (key[0]){
                    case 0x00: { rj_val* t2=NULL; long e3; const char* m3;
                        if (rpc_chain_decode_rawtx(val,(long)vl,&t2,&e3,&m3)){ rj_obj_set(io,"non_witness_utxo",t2);
                            /* Verify parent txid matches input outpoint before trusting its output value */
                            if (i < d_nin && in_val < 0){
                                unsigned long long nv = 0;
                                if (psbt_verify_nwu(val, vl, d_uin[i].op, &nv, NULL, NULL))
                                    in_val = (long long)nv;
                            } }
                        break; }
                    case 0x01: if (vl >= 9){ long long v = 0; for (int b = 0; b < 8; b++) v |= ((long long)val[b]) << (8*b);
                        unsigned long c2; unsigned long sl = srw_varint(val+8,&c2);
                        if (8 + c2 + sl <= vl){ rj_val* wo = rj_obj(); char am[32]; rpc_amounts(v, am, sizeof am); rj_obj_set(wo,"amount",rj_numf("%s",am));
                            rj_obj_set(wo,"scriptPubKey",rpc_chain_script_pubkey_json(val+8+c2, sl)); rj_obj_set(io,"witness_utxo",wo); in_val = v; } }
                        break;
                    case 0x04: rj_obj_set(io,"redeem_script",rpc_chain_script_json_noaddr(val,vl)); break;      /* Core: ScriptToUniv object */
                    case 0x05: rj_obj_set(io,"witness_script",rpc_chain_script_json_noaddr(val,vl)); break;
                    case 0x07: { rj_val* fo = rj_obj(); char* a = rpc_chain_script_asm(val, vl, 1); rj_obj_set(fo,"asm",rj_str(a ? a : "")); free(a);
                                 char* hx = malloc(vl*2+1); if (hx){ bin_to_hex(hx,val,vl); rj_obj_set(fo,"hex",rj_str(hx)); free(hx); }
                                 rj_obj_set(io,"final_scriptSig",fo); break; }
                    case 0x0e: if (vl==32){ char hx[65]; for (int b=0;b<32;b++) sprintf(hx+2*b,"%02x",val[31-b]); rj_obj_set(io,"previous_txid",rj_str(hx)); } break;
                    case 0x0f: if (vl==4) rj_obj_set(io,"previous_vout",rj_numf("%u",psbt_rd32(val))); break;
                    case 0x10: if (vl==4) rj_obj_set(io,"sequence",rj_numf("%u",psbt_rd32(val))); break;
                    case 0x11: if (vl==4) rj_obj_set(io,"time_locktime",rj_numf("%u",psbt_rd32(val))); break;
                    case 0x12: if (vl==4) rj_obj_set(io,"height_locktime",rj_numf("%u",psbt_rd32(val))); break;
                    /* MuSig2 (BIP373), Core's decodepsbt shapes */
                    case 0x1a: if (kl==34 && vl%33==0) psbt_musig_participants(io,key+1,val,vl); break;
                    case 0x1b: case 0x1c: if ((kl==67||kl==99) && vl==(key[0]==0x1b?66:32)) psbt_musig_signer_field(io,key[0],key,kl,val,vl); break;
                    default: psbt_decode_common(io,key,kl,val,vl,1); break; } }
        }
        if (in_val < 0) have_all_utxos = 0; else total_in += in_val;
        rj_arr_push(ins,io);
    }
    rj_obj_set(o,"inputs",ins);
    rj_val* outs=rj_arr();
    rj_val* dvout = txo ? rj_obj_get(txo,"vout") : NULL;
    for (long i=0;i<n_out && p<blen;i++){
        rj_val* oo=rj_obj();
        if (psbtver >= 2 && dvout && (unsigned long)i < dvout->nitems){        /* Core: amount + ScriptToUniv(script) */
            rj_val* dv = dvout->items[i]; rj_val* val_ = rj_obj_get(dv,"value"); rj_val* spk = rj_obj_get(dv,"scriptPubKey");
            if (val_) rj_obj_set(oo,"amount",rj_clone(val_));
            if (spk) rj_obj_set(oo,"script",rj_clone(spk));
        }
        while (p<blen){ unsigned long cc; unsigned long kl=srw_varint(buf+p,&cc); p+=cc; if (kl==0) break;
            const unsigned char* key=buf+p; p+=kl; unsigned long vl=srw_varint(buf+p,&cc); p+=cc; const unsigned char* val=buf+p; p+=vl;
            if (kl>=1){ switch (key[0]){ case 0x00: rj_obj_set(oo,"redeem_script",rpc_chain_script_json_noaddr(val,vl)); break;
                                         case 0x01: rj_obj_set(oo,"witness_script",rpc_chain_script_json_noaddr(val,vl)); break;
                                         case 0x08: if (kl==34 && vl%33==0) psbt_musig_participants(oo,key+1,val,vl); break;
                                         default: psbt_decode_common(oo,key,kl,val,vl,0); break; } }
        }
        rj_arr_push(outs,oo);
    }
    rj_obj_set(o,"outputs",outs);
    if (have_all_utxos && n_in > 0 && utx){                          /* Core: fee = inputs - outputs, only when every UTXO is known */
        long long out_sum = 0; unsigned long cc; long q = 4; unsigned long ni = srw_varint(utx+q,&cc); q += cc;
        for (unsigned long k = 0; k < ni; k++){ q += 36; unsigned long sl = srw_varint(utx+q,&cc); q += cc + sl + 4; }
        unsigned long no = srw_varint(utx+q,&cc); q += cc;
        for (unsigned long k = 0; k < no; k++){ long long v = 0; for (int b = 0; b < 8; b++) v |= ((long long)utx[q+b]) << (8*b); out_sum += v; q += 8; unsigned long sl = srw_varint(utx+q,&cc); q += cc + sl; }
        char am[32]; rpc_amounts(total_in - out_sum, am, sizeof am); rj_obj_set(o,"fee",rj_numf("%s",am));
    }
    if (txo && psbtver >= 2) rj_free(txo);
    *result=o;
    return 1;
}

/* combinepsbt (Core rpc/rawtransaction.cpp): merge PSBTs for the SAME unsigned
 * tx by unioning each map's key-value pairs (dedup by key; first occurrence
 * wins). Returns the merged base64 PSBT. */
static int cmd_combinepsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!params||params->typ!=RJ_ARR||params->nitems<1||params->items[0]->typ!=RJ_ARR||params->items[0]->nitems<1){
        *ec=-8; *em="Invalid parameter, expected an array of base64 PSBTs"; return 0; }
    const rj_val* arr=params->items[0]; int np=(int)arr->nitems; if (np>PSBT_MAXP) np=PSBT_MAXP;
    static unsigned char bufs[PSBT_MAXP][200000]; long blens[PSBT_MAXP];
    const unsigned char* utx0=NULL; unsigned long utx0len=0;
    static psbt_kv gkv[PSBT_MAXKV]; int gn=0;
    static psbt_kv ikv[PSBT_MAXIO][PSBT_MAXKV]; static int in_n[PSBT_MAXIO];
    static psbt_kv okv[PSBT_MAXIO][PSBT_MAXKV]; static int out_n[PSBT_MAXIO];
    long n_in=-1, n_out=-1;
    psbt_v2meta vm0; memset(&vm0, 0, sizeof vm0);
    for (int pi=0; pi<np; pi++){
        if (arr->items[pi]->typ!=RJ_STR){ *ec=-22; *em="TX decode failed"; return 0; }
        psbt_v2meta vm;
        if (!psbt_load(arr->items[pi]->str, bufs[pi], sizeof bufs[pi], &blens[pi], &vm, ec, em)) return 0;
        if (pi == 0) vm0 = vm; else if (vm.version != vm0.version){ *ec=-8; *em="PSBTs not compatible (different transactions)"; return 0; }
        long p=5;
        psbt_kv g[PSBT_MAXKV]; int g_n=psbt_parse_map(bufs[pi],blens[pi],&p,g,PSBT_MAXKV);
        const unsigned char* utx=NULL; unsigned long utxl=0;
        for (int j=0;j<g_n;j++) if (g[j].kl>=1 && g[j].k[0]==0x00){ utx=g[j].v; utxl=g[j].vl; break; }
        if (!utx){ *ec=-22; *em="TX decode failed"; return 0; }
        if (!utx0){ utx0=utx; utx0len=utxl;
            unsigned long cc; long q=4; n_in=(long)srw_varint(utx+q,&cc); q+=cc;
            for (long k=0;k<n_in;k++){ q+=36; unsigned long sl=srw_varint(utx+q,&cc); q+=cc+sl+4; }
            n_out=(long)srw_varint(utx+q,&cc);
            if (n_in>PSBT_MAXIO||n_out>PSBT_MAXIO){ *ec=-22; *em="PSBT too large to combine"; return 0; }
            for (long k=0;k<n_in;k++) in_n[k]=0;
            for (long k=0;k<n_out;k++) out_n[k]=0;
        } else if (utxl!=utx0len || (vm0.version < 2 ? memcmp(utx,utx0,utxl) != 0 : !psbt_same_tx_seqblind(utx,utx0,utxl))){ *ec=-8; *em="PSBTs not compatible (different transactions)"; return 0; }
        gn=psbt_union(gkv,gn,PSBT_MAXKV,g,g_n);
        for (long k=0;k<n_in;k++){ psbt_kv m[PSBT_MAXKV]; int mn=psbt_parse_map(bufs[pi],blens[pi],&p,m,PSBT_MAXKV); in_n[k]=psbt_union(ikv[k],in_n[k],PSBT_MAXKV,m,mn); }
        for (long k=0;k<n_out;k++){ psbt_kv m[PSBT_MAXKV]; int mn=psbt_parse_map(bufs[pi],blens[pi],&p,m,PSBT_MAXKV); out_n[k]=psbt_union(okv[k],out_n[k],PSBT_MAXKV,m,mn); }
    }
    static unsigned char out[220000]; long n=0;
    out[n++]=0x70;out[n++]=0x73;out[n++]=0x62;out[n++]=0x74;out[n++]=0xff;
    { long m = psbt_ser_map_b(out+n, (long)sizeof out - n, gkv, gn); if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } n += m; }
    for (long k=0;k<n_in;k++){ long m = psbt_ser_map_b(out+n, (long)sizeof out - n, ikv[k], in_n[k]); if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } n += m; }
    for (long k=0;k<n_out;k++){ long m = psbt_ser_map_b(out+n, (long)sizeof out - n, okv[k], out_n[k]); if (m < 0){ *ec=-22; *em="PSBT too large"; return 0; } n += m; }
    char* b64=psbt_b64_out(out,n,&vm0); if(!b64){ *ec=-7; *em="oom"; return 0; }
    *result=rj_str(b64); free(b64);
    return 1;
}

/* joinpsbts (Core rpc/rawtransaction.cpp): join distinct PSBTs into one whose
 * unsigned tx spends all their inputs and creates all their outputs. Core
 * builds a fresh tx (version 2, locktime 0) and appends each PSBT's inputs and
 * outputs (with their per-input/output maps) in order. */
static int cmd_joinpsbts(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!params||params->typ!=RJ_ARR||params->nitems<1||params->items[0]->typ!=RJ_ARR||params->items[0]->nitems<2){
        *ec=-8; *em="At least two PSBTs are required to join PSBTs."; return 0; }
    const rj_val* arr=params->items[0]; int np=(int)arr->nitems; if (np>PSBT_MAXP) np=PSBT_MAXP;
    static unsigned char bufs[PSBT_MAXP][200000]; long blens[PSBT_MAXP];
    /* merged tx pieces + maps, in append order */
    static unsigned char vin_buf[200000]; long vin_n=0; long total_in=0;
    static unsigned char vout_buf[200000]; long vout_n=0; long total_out=0;
    static psbt_kv imaps[PSBT_MAXIO][PSBT_MAXKV]; static int imaps_n[PSBT_MAXIO]; long tot_i=0;
    static psbt_kv omaps[PSBT_MAXIO][PSBT_MAXKV]; static int omaps_n[PSBT_MAXIO]; long tot_o=0;
    for (int pi=0; pi<np; pi++){
        if (arr->items[pi]->typ!=RJ_STR){ *ec=-22; *em="TX decode failed"; return 0; }
        { psbt_v2meta vm; if (!psbt_load(arr->items[pi]->str, bufs[pi], sizeof bufs[pi], &blens[pi], &vm, ec, em)) return 0;
          if (vm.version >= 2){ *ec=-8; *em="joinpsbts only operates on version 0 PSBTs"; return 0; } }
        long p=5; psbt_kv g[PSBT_MAXKV]; int gn=psbt_parse_map(bufs[pi],blens[pi],&p,g,PSBT_MAXKV);
        const unsigned char* utx=NULL; unsigned long utxl=0;
        for (int j=0;j<gn;j++) if (g[j].kl>=1 && g[j].k[0]==0x00){ utx=g[j].v; utxl=g[j].vl; break; }
        if (!utx || utxl < 10){ *ec=-22; *em="TX decode failed"; return 0; }
        /* parse this tx's inputs/outputs with strict bmc_cur_t bounds */
        bmc_cur_t cur; bmc_cur_init(&cur, utx, (size_t)utxl);
        if (!bmc_cur_skip(&cur, 4)){ *ec=-22; *em="TX decode failed"; return 0; }
        uint64_t n_in = 0, n_out = 0;
        if (!bmc_cur_cs_relaxed(&cur, &n_in) || n_in > PSBT_MAXIO){ *ec=-22; *em="TX decode failed"; return 0; }
        for (uint64_t k=0;k<n_in;k++){
            if (bmc_cur_rem(&cur) < 36 || vin_n + 41 > (long)sizeof vin_buf || total_in >= PSBT_MAXIO){
                *ec=-22; *em="TX decode failed"; return 0;
            }
            memcpy(vin_buf+vin_n, cur.p, 36); vin_n+=36; bmc_cur_skip(&cur, 36);
            uint64_t sl = 0;
            if (!bmc_cur_cs_relaxed(&cur, &sl) || sl > bmc_cur_rem(&cur)){ *ec=-22; *em="TX decode failed"; return 0; }
            bmc_cur_skip(&cur, (size_t)sl);
            vin_buf[vin_n++]=0x00;
            if (bmc_cur_rem(&cur) < 4){ *ec=-22; *em="TX decode failed"; return 0; }
            memcpy(vin_buf+vin_n, cur.p, 4); vin_n+=4; bmc_cur_skip(&cur, 4);
            total_in++;
        }
        if (!bmc_cur_cs_relaxed(&cur, &n_out) || n_out > PSBT_MAXIO){ *ec=-22; *em="TX decode failed"; return 0; }
        for (uint64_t k=0;k<n_out;k++){
            const unsigned char* os = cur.p;
            uint64_t sl = 0;
            if (!bmc_cur_skip(&cur, 8) || !bmc_cur_cs_relaxed(&cur, &sl) ||
                sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl)){
                *ec=-22; *em="TX decode failed"; return 0;
            }
            size_t olen = (size_t)(cur.p - os);
            if ((size_t)vout_n + olen > sizeof vout_buf || total_out >= PSBT_MAXIO){
                *ec=-22; *em="PSBT too large to join"; return 0;
            }
            memcpy(vout_buf+vout_n, os, olen); vout_n+=(long)olen; total_out++;
        }
        if (bmc_cur_rem(&cur) != 4){ *ec=-22; *em="TX decode failed"; return 0; }
        /* this PSBT's input/output maps, appended in order */
        if (tot_i + (long)n_in > PSBT_MAXIO || tot_o + (long)n_out > PSBT_MAXIO){
            *ec=-22; *em="PSBT too large to join"; return 0;
        }
        for (uint64_t k=0;k<n_in;k++){ imaps_n[tot_i]=psbt_parse_map(bufs[pi],blens[pi],&p,imaps[tot_i],PSBT_MAXKV); tot_i++; }
        for (uint64_t k=0;k<n_out;k++){ omaps_n[tot_o]=psbt_parse_map(bufs[pi],blens[pi],&p,omaps[tot_o],PSBT_MAXKV); tot_o++; }
    }
    /* build merged unsigned tx: version 2, all inputs, all outputs, locktime 0 */
    static unsigned char tx[420000]; long t=0;
    if (4 + 9 + vin_n + 9 + vout_n + 4 > (long)sizeof tx){ *ec=-22; *em="PSBT too large to join"; return 0; }
    tx[t++]=2;tx[t++]=0;tx[t++]=0;tx[t++]=0;
    t+=crt_varint(tx+t,(unsigned long long)total_in); memcpy(tx+t,vin_buf,vin_n); t+=vin_n;
    t+=crt_varint(tx+t,(unsigned long long)total_out); memcpy(tx+t,vout_buf,vout_n); t+=vout_n;
    tx[t++]=0;tx[t++]=0;tx[t++]=0;tx[t++]=0;   /* locktime 0 */
    /* serialize PSBT: magic | global(unsigned tx) | input maps | output maps */
    static unsigned char out[440000]; long n=0;
    out[n++]=0x70;out[n++]=0x73;out[n++]=0x62;out[n++]=0x74;out[n++]=0xff;
    if (n + 2 + 9 + t + 1 > (long)sizeof out){ *ec=-22; *em="PSBT too large to join"; return 0; }
    out[n++]=0x01; out[n++]=0x00; n+=crt_varint(out+n,(unsigned long long)t); memcpy(out+n,tx,t); n+=t; out[n++]=0x00;
    for (long k=0;k<tot_i;k++){ long m = psbt_ser_map_b(out+n, (long)sizeof out - n, imaps[k], imaps_n[k]); if (m < 0){ *ec=-22; *em="PSBT too large to join"; return 0; } n += m; }
    for (long k=0;k<tot_o;k++){ long m = psbt_ser_map_b(out+n, (long)sizeof out - n, omaps[k], omaps_n[k]); if (m < 0){ *ec=-22; *em="PSBT too large to join"; return 0; } n += m; }
    char* b64=malloc((size_t)((n+2)/3)*4+1); if(!b64){ *ec=-7; *em="oom"; return 0; }
    crt_b64(b64,out,n); *result=rj_str(b64); free(b64);
    return 1;
}

/* ---- analyzepsbt (Core node/psbt.cpp AnalyzePSBT) --------------------------
 * Roles order CREATOR < UPDATER < SIGNER < FINALIZER < EXTRACTOR; the psbt's
 * "next" is the minimum (earliest still-needed) across inputs. Per input we
 * resolve the UTXO (witness_utxo/non_witness_utxo), decide finality, and if not
 * final work out what a signer still needs by inspecting the effective script.
 *
 * is_final here is PRESENCE-of-a-final-field based: unlike Core we do not re-run
 * consensus script verification on the final data, so a deliberately malformed
 * final field would be reported final here but not by Core -- for all conformant
 * PSBTs the results match. Coverage of the "missing"/vsize logic: P2WPKH, P2PKH,
 * and the P2SH/P2WSH wrappers (missing redeem/witness script); other script
 * types fall through to next=updater with no "missing" (documented divergence).*/
#define APR_UPDATER 1
#define APR_SIGNER 2
#define APR_FINALIZER 3
#define APR_EXTRACTOR 4
static const char* apsbt_role(int r){
    return r==APR_UPDATER?"updater":r==APR_SIGNER?"signer":r==APR_FINALIZER?"finalizer":"extractor"; }
static long apsbt_vilen(unsigned long n){ return n<0xfd?1: n<=0xffff?3: n<=0xffffffffUL?5:9; }
/* pubkey (via bip32_deriv 0x06 or partial_sig 0x02) with hash160==keyid present? */
static int apsbt_key_known(const psbt_kv* kv, int nkv, const unsigned char keyid[20], int* has_sig){
    int known=0; if (has_sig) *has_sig=0;
    for (int i=0;i<nkv;i++){
        unsigned long kl=kv[i].kl; if (kl!=34 && kl!=66) continue;      /* 1 + 33|65 */
        unsigned char t=kv[i].k[0]; if (t!=0x02 && t!=0x06) continue;   /* partial_sig | bip32 */
        unsigned char h[20]; hash160(h, kv[i].k+1, (long long)(kl-1));
        if (!memcmp(h,keyid,20)){ known=1; if (t==0x02 && has_sig) *has_sig=1; }
    }
    return known;
}
static void apsbt_hex(char* dst, const unsigned char* b, int n){ for(int i=0;i<n;i++) sprintf(dst+2*i,"%02x",b[i]); }

static int cmd_analyzepsbt(const rj_val* params, long* ec, const char** em, rj_val** result){
    if (!params||params->typ!=RJ_ARR||params->nitems<1||params->items[0]->typ!=RJ_STR){
        *ec=-8; *em="Invalid parameters, expected a PSBT string"; return 0; }
    static unsigned char buf[400000]; long blen; psbt_v2meta vm;
    if (!psbt_load(params->items[0]->str, buf, sizeof buf, &blen, &vm, ec, em)) return 0;
    long p=5; psbt_kv g[PSBT_MAXKV]; int gn=psbt_parse_map(buf,blen,&p,g,PSBT_MAXKV);
    const unsigned char* utx=NULL; unsigned long utxl=0;
    for (int j=0;j<gn;j++) if (g[j].kl>=1 && g[j].k[0]==0x00){ utx=g[j].v; utxl=g[j].vl; break; }
    rj_val* out=rj_obj();
    if (!utx || utxl < 10 || vm.locktime_conflict){ rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1; }

    bmc_cur_t cur; bmc_cur_init(&cur, utx, (size_t)utxl);
    if (!bmc_cur_skip(&cur, 4)){ rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1; }
    uint64_t n_in = 0, n_out = 0;
    if (!bmc_cur_cs_relaxed(&cur, &n_in)){ rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1; }
    #define APSBT_MAXIN 5000
    static unsigned char in_op[APSBT_MAXIN][36];
    if (n_in>APSBT_MAXIN){ rj_free(out); *ec=-22; *em="PSBT too large"; return 0; }
    for (uint64_t k=0;k<n_in;k++){
        uint64_t sl = 0;
        if (bmc_cur_rem(&cur) < 36){ rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1; }
        memcpy(in_op[k], cur.p, 36);
        bmc_cur_skip(&cur, 36);
        if (!bmc_cur_cs_relaxed(&cur, &sl) || sl > bmc_cur_rem(&cur) ||
            !bmc_cur_skip(&cur, (size_t)sl) || !bmc_cur_skip(&cur, 4)){
            rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1;
        }
    }
    const unsigned char* out_start_p = cur.p;
    if (!bmc_cur_cs_relaxed(&cur, &n_out) || n_out > 100000){
        rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1;
    }
    long long out_sum=0;
    for (uint64_t k=0;k<n_out;k++){
        if (bmc_cur_rem(&cur) < 9){ rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1; }
        long long v=0; for(int b=0;b<8;b++) v|=((long long)cur.p[b])<<(8*b);
        out_sum+=v; bmc_cur_skip(&cur, 8);
        uint64_t sl = 0;
        if (!bmc_cur_cs_relaxed(&cur, &sl) || sl > bmc_cur_rem(&cur) || !bmc_cur_skip(&cur, (size_t)sl)){
            rj_obj_set(out,"error",rj_str("PSBT cannot be made into a valid transaction")); *result=out; return 1;
        }
    }
    long outs_bytes = (long)(cur.p - out_start_p);   /* n_out varint + all output bodies */

    rj_val* inputs=rj_arr();
    int psbt_next=APR_EXTRACTOR, all_utxo=1, all_signable=1, any_wit=0;
    long long in_sum=0;
    long est_base = 4 + 4 + apsbt_vilen((unsigned long)n_in) + outs_bytes;   /* version+locktime+in_count+outputs */
    long est_wit = 0;

    for (uint64_t i=0;i<n_in;i++){
        psbt_kv kv[PSBT_MAXKV]; int nkv=psbt_parse_map(buf,blen,&p,kv,PSBT_MAXKV);
        rj_val* ia=rj_obj();
        const unsigned char* spk=NULL; unsigned long spklen=0; long long uval=-1;
        const unsigned char *fin_sig=NULL,*fin_wit=NULL,*redeem=NULL,*wscript=NULL,*nwu=NULL,*wu=NULL;
        unsigned long fin_sig_l=0,fin_wit_l=0,redeem_l=0,wscript_l=0;
        for (int j=0;j<nkv;j++){
            if (kv[j].kl!=1) continue;
            unsigned char t=kv[j].k[0];
            if (t==0x00) nwu=kv[j].v;
            else if (t==0x01) wu=kv[j].v;
            else if (t==0x04){ redeem=kv[j].v; redeem_l=kv[j].vl; }
            else if (t==0x05){ wscript=kv[j].v; wscript_l=kv[j].vl; }
            else if (t==0x07){ fin_sig=kv[j].v; fin_sig_l=kv[j].vl; }
            else if (t==0x08){ fin_wit=kv[j].v; fin_wit_l=kv[j].vl; }
        }
        unsigned long long resolved_v = 0; int inv = 0;
        if (psbt_resolve_utxo(kv, nkv, in_op[i], &resolved_v, &spk, &spklen, &inv)){
            uval = (long long)resolved_v;
        } else if (inv){
            rj_free(ia); rj_free(inputs);
            rj_obj_set(out,"error",rj_str("Invalid non_witness_utxo or witness_utxo mismatch"));
            *result=out; return 1;
        }
        int has_utxo = (spk!=NULL);
        rj_obj_set(ia,"has_utxo", rj_bool(has_utxo));
        if (!has_utxo){ all_utxo=0; all_signable=0; } else in_sum+=uval;

        int is_final = (fin_sig || fin_wit) ? 1 : 0;
        int role=APR_UPDATER, is_wit=0, solvable=0; rj_val* missing=NULL;
        long est_ss_l=0, est_wit_l=0;

        if (is_final){
            role=APR_EXTRACTOR; solvable=1;
            if (fin_sig) est_ss_l=(long)fin_sig_l;
            if (fin_wit){ est_wit_l=(long)fin_wit_l; is_wit=1; }
        } else if (has_utxo){
            const unsigned char* es=spk; unsigned long esl=spklen; int resolved=0;
            if (spklen==23 && spk[0]==0xa9 && spk[1]==0x14 && spk[22]==0x87){        /* P2SH */
                if (!redeem){ char hx[41]; apsbt_hex(hx,spk+2,20);
                    missing=rj_obj(); rj_obj_set(missing,"redeemscript",rj_str(hx)); resolved=1; }
                else { es=redeem; esl=redeem_l;
                    est_ss_l=1+(long)redeem_l; }   /* scriptSig = push of redeem */
            }
            if (!resolved && esl==34 && es[0]==0x00 && es[1]==0x20){                 /* P2WSH */
                if (!wscript){ char hx[65]; apsbt_hex(hx,es+2,32);
                    missing=rj_obj(); rj_obj_set(missing,"witnessscript",rj_str(hx)); resolved=1; }
                else { es=wscript; esl=wscript_l; is_wit=1; }
            }
            if (!resolved){
                unsigned char keyid[20]; int have_keyid=0;
                if (esl==22 && es[0]==0x00 && es[1]==0x14){ memcpy(keyid,es+2,20); have_keyid=1; is_wit=1; }
                else if (esl==25 && es[0]==0x76 && es[1]==0xa9 && es[2]==0x14 && es[23]==0x88 && es[24]==0xac){
                    memcpy(keyid,es+3,20); have_keyid=1; }
                if (have_keyid){
                    int has_sig=0, known=apsbt_key_known(kv,nkv,keyid,&has_sig);
                    char hx[41]; apsbt_hex(hx,keyid,20);
                    if (has_sig){ role=APR_FINALIZER; solvable=1; }
                    else if (known){ role=APR_SIGNER; solvable=1;
                        missing=rj_obj(); rj_val* a=rj_arr(); rj_arr_push(a,rj_str(hx));
                        rj_obj_set(missing,"signatures",a); }
                    else { missing=rj_obj(); rj_val* a=rj_arr(); rj_arr_push(a,rj_str(hx));
                        rj_obj_set(missing,"pubkeys",a); }
                    /* Core's DUMMY_SIGNATURE_CREATOR sig is 32+32+7 = 71 bytes
                     * (sign.cpp DummySignatureCreator(32,32)). Witness stack
                     * ser: count(1)+len(1)+71+len(1)+33; scriptSig same bytes. */
                    if (is_wit) est_wit_l=1+1+71+1+33; else est_ss_l+=1+71+1+33;
                }
                /* else: unhandled script -> next=updater, no "missing" */
            }
            /* Core (psbt.cpp SignPSBTInput): when the UTXO came from
             * witness_utxo ONLY, a witness signature is required
             * (require_witness_sig) and its `!sigdata.witness` early-return
             * fires BEFORE out_sigdata is filled -- so unless the script
             * resolved to a witness shape (P2WPKH, or P2WSH with its witness
             * script present, incl. behind P2SH), all "missing" info is
             * DROPPED and the input reports next=updater with no "missing".
             * Verified live: P2PKH / P2SH-no-redeem / P2WSH-no-wscript with
             * only a witness_utxo -> no missing; the same scripts via
             * non_witness_utxo -> missing reported. */
            if (wu && !nwu && !is_wit){
                role=APR_UPDATER; solvable=0;
                if (missing){ rj_free(missing); missing=NULL; }
            }
        }

        rj_obj_set(ia,"is_final", rj_bool(is_final));
        rj_obj_set(ia,"next", rj_str(apsbt_role(role)));
        if (missing) rj_obj_set(ia,"missing",missing);
        rj_arr_push(inputs,ia);
        if (role<psbt_next) psbt_next=role;
        if (is_wit) any_wit=1;
        if (!solvable) all_signable=0;
        est_base += 36 + apsbt_vilen((unsigned long)est_ss_l) + est_ss_l + 4;
        if (est_wit_l) est_wit += est_wit_l; else if (is_wit) est_wit += 1;
    }

    rj_obj_set(out,"inputs",inputs);
    if (all_utxo){
        long long fee = in_sum - out_sum;
        long long af = fee<0 ? -fee : fee; const char* sg = fee<0 ? "-" : "";
        if (all_signable){
            long weight = est_base*4 + (any_wit ? 2 + est_wit : 0);
            long vsize = (weight + 3) / 4;
            rj_obj_set(out,"estimated_vsize", rj_numf("%ld", vsize));
            /* CFeeRate: sat/kvB = floor(fee*1000 / vsize) toward -inf
             * (feefrac EvaluateFeeDown), then rendered as BTC/kvB. */
            long long num = fee*1000, spervk = num/vsize;
            if (num%vsize != 0 && (num<0)) spervk--;
            long long ar = spervk<0 ? -spervk : spervk; const char* sr = spervk<0 ? "-" : "";
            rj_obj_set(out,"estimated_feerate", rj_numf("%s%lld.%08lld", sr, ar/100000000LL, ar%100000000LL));
        }
        rj_obj_set(out,"fee", rj_numf("%s%lld.%08lld", sg, af/100000000LL, af%100000000LL));
    }
    rj_obj_set(out,"next", rj_str(apsbt_role(psbt_next)));
    *result=out;
    return 1;
}

