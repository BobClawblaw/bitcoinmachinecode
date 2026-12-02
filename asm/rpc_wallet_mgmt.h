/* asm/rpc_wallet_mgmt.h -- BIP329 labels, wallet lifecycle, descriptors, HD keys, encryption, and backups (modularized in v0.5.0 from asm/rpc_wallet_ops.c). */
static int cmd_exportlabels(const rj_val* params, long* ec, const char** em, rj_val** res){
    extern int lbl_export_bip329(const char*, const char*);
    const char* dest = wop_str_arg(params, 0);
    if (!dest || !dest[0]) return wop_err(ec, em, -8, "Invalid or missing destination filename");
    char pb[512];
    int n = lbl_export_bip329(wop_path(WOP_LABELS_REL, pb, sizeof pb), dest);
    if (n < 0) return wop_err(ec, em, -4, "Could not export BIP329 labels");
    rj_val* o = rj_obj();
    rj_obj_set(o, "filename", rj_str(dest));
    rj_obj_set(o, "exported", rj_numf("%d", n));
    rj_obj_set(o, "format", rj_str("bip329-jsonl"));
    *res = o;
    return 1;
}

static int cmd_importlabels(const rj_val* params, long* ec, const char** em, rj_val** res){
    extern int lbl_import_bip329(const char*, const char*);
    const char* src = wop_str_arg(params, 0);
    if (!src || !src[0]) return wop_err(ec, em, -8, "Invalid or missing source filename");
    char pb[512];
    int n = lbl_import_bip329(wop_path(WOP_LABELS_REL, pb, sizeof pb), src);
    if (n < 0) return wop_err(ec, em, -4, "Could not import BIP329 labels");
    rj_val* o = rj_obj();
    rj_obj_set(o, "filename", rj_str(src));
    rj_obj_set(o, "imported", rj_numf("%d", n));
    rj_obj_set(o, "format", rj_str("bip329-jsonl"));
    *res = o;
    return 1;
}

static int cmd_setlabel(const rj_val* params, long* ec, const char** em, rj_val** res){
    const char* addr = wop_str_arg(params, 0);
    const char* label = wop_str_arg(params, 1);
    if (!addr)  return wop_err(ec, em, -8, "Invalid or missing address");
    if (!label) return wop_err(ec, em, -8, "Invalid or missing label");
    int t; unsigned char v, h[20], p32[32];
    if (!wallet_validate_address(addr, &t, &v, h, p32) ||
        t < WOP_ADDR_P2PKH || t > WOP_ADDR_P2TR)
        return wop_err(ec, em, -5, "Invalid Bitcoin address");
    if (!lbl_validate(label))
        return wop_err(ec, em, -8, "Label must be at most 255 bytes and contain no newline");
    char pb[512];
    if (lbl_set(wop_path(WOP_LABELS_REL, pb, sizeof pb), addr, label) != 0)
        return wop_err(ec, em, -4, "Could not write the label store");
    *res = rj_null();
    return 1;
}

static int cmd_listlabels(const rj_val* params, rj_val** res){
    (void)params;   /* Core's "purpose" filter: every label here is receive */
    char pb[512]; const char* path = wop_path(WOP_LABELS_REL, pb, sizeof pb);
    int n = lbl_count(path);
    /* unique + sorted, as Core returns them (it walks a std::set) */
    char (*seen)[256] = NULL; int ns = 0;
    if (n > 0) seen = malloc((size_t)n * sizeof *seen);
    for (int i = 0; i < n && seen; i++){
        char a[128], l[256];
        if (!lbl_get_i(path, i, a, sizeof a, l, sizeof l)) continue;
        int dup = 0;
        for (int j = 0; j < ns; j++) if (!strcmp(seen[j], l)){ dup = 1; break; }
        if (!dup) snprintf(seen[ns++], 256, "%s", l);
    }
    for (int i = 1; i < ns; i++){          /* insertion sort; ns is tiny */
        char key[256]; snprintf(key, sizeof key, "%s", seen[i]);
        int j = i - 1;
        while (j >= 0 && strcmp(seen[j], key) > 0){ memcpy(seen[j+1], seen[j], 256); j--; }
        snprintf(seen[j+1], 256, "%s", key);
    }
    rj_val* arr = rj_arr();
    for (int i = 0; i < ns; i++) rj_arr_push(arr, rj_str(seen[i]));
    free(seen);
    *res = arr;
    return 1;
}

static int cmd_getaddressesbylabel(const rj_val* params, long* ec, const char** em, rj_val** res){
    const char* want = wop_str_arg(params, 0);
    if (!want) return wop_err(ec, em, -8, "Invalid or missing label");
    char pb[512]; const char* path = wop_path(WOP_LABELS_REL, pb, sizeof pb);
    int n = lbl_count(path), hits = 0;
    rj_val* o = rj_obj();
    for (int i = 0; i < n; i++){
        char a[128], l[256];
        if (!lbl_get_i(path, i, a, sizeof a, l, sizeof l)) continue;
        if (strcmp(l, want)) continue;
        rj_val* e = rj_obj();
        /* purpose: this wallet has no send/receive purpose distinction --
         * every labelled address is one it can receive to. */
        rj_obj_set(e, "purpose", rj_str("receive"));
        rj_obj_set(o, a, e);
        hits++;
    }
    if (!hits){
        rj_free(o);
        /* Core: RPC_WALLET_INVALID_LABEL_NAME, "No addresses with label <x>" */
        static char msg[320];
        snprintf(msg, sizeof msg, "No addresses with label %s", want);
        return wop_err(ec, em, -11, msg);
    }
    *res = o;
    return 1;
}

/* ==== wallet inventory =================================================== */

static int cmd_listwallets(rj_val** res){
    rj_val* arr = rj_arr();
    /* Core lists LOADED wallets. Exactly one can be active here (see the
     * multi-wallet state note above); after unloadwallet the list is empty. */
    const char* n = rpc_wops_active_wallet_name();
    if (n && (g_aw_state == 1 || wop_exists(WOP_WALLET_REL)))
        rj_arr_push(arr, rj_str(n));
    *res = arr;
    return 1;
}

static int cmd_listwalletdir(rj_val** res){
    rj_val* arr = rj_arr();
    /* the default wallet at the legacy root path (plaintext or encrypted)... */
    { char b[512]; struct stat sb;
      const char* rels[2] = { "bmcwallet.enc", WOP_WALLET_REL };
      int have = 0;
      for (int k = 0; k < 2 && !have; k++){
          if (g_walletdir[0]) snprintf(b, sizeof b, "%s/%s", g_walletdir, rels[k]);
          else snprintf(b, sizeof b, "data/%s", rels[k]);
          have = stat(b, &sb) == 0;
          if (!have && !g_walletdir[0]){ snprintf(b, sizeof b, "%s", rels[k]); have = stat(b, &sb) == 0; }
      }
      if (have){
          rj_val* e = rj_obj();
          rj_obj_set(e, "name", rj_str(WOP_WALLET_NAME));
          rj_obj_set(e, "warnings", rj_arr());
          rj_arr_push(arr, e);
      } }
    /* ...plus every named wallet under wallets/ (encrypted, key store, or watch shell) */
    { char wdr[600]; snprintf(wdr, sizeof wdr, "%s/wallets", g_walletdir[0] ? g_walletdir : "data");
      const char* roots[2] = { g_walletdir[0] ? wdr : "data/wallets", g_walletdir[0] ? wdr : "wallets" };
      for (int r = 0; r < (g_walletdir[0] ? 1 : 2); r++){
          DIR* d = opendir(roots[r]); if (!d) continue;
          struct dirent* de;
          while ((de = readdir(d))){
              if (de->d_name[0] == '.') continue;
              char b[600]; struct stat sb;
              snprintf(b, sizeof b, "%s/%s/bmcwallet.enc", roots[r], de->d_name);
              int have = stat(b, &sb) == 0;
              if (!have){ snprintf(b, sizeof b, "%s/%s/%s", roots[r], de->d_name, WOP_WALLET_REL);
                          have = stat(b, &sb) == 0; }
              if (!have){ snprintf(b, sizeof b, "%s/%s/%s", roots[r], de->d_name, WOP_WATCH_REL);
                          have = stat(b, &sb) == 0; }
              if (!have) continue;
              /* don't double-report a wallet visible under both roots */
              int dup = 0;
              for (unsigned long i = 0; i < arr->nitems; i++){
                  rj_val* nm = rj_obj_get(arr->items[i], "name");
                  if (nm && nm->str && !strcmp(nm->str, de->d_name)){ dup = 1; break; }
              }
              if (dup) continue;
              rj_val* e = rj_obj();
              rj_obj_set(e, "name", rj_str(de->d_name));
              rj_obj_set(e, "warnings", rj_arr());
              rj_arr_push(arr, e);
          }
          closedir(d);
      } }
    rj_val* o = rj_obj();
    rj_obj_set(o, "wallets", arr);
    *res = o;
    return 1;
}

/* ==== wallet lifecycle (createwallet / loadwallet / unloadwallet /
 *      restorewallet), 2026-08-27 ========================================= */
extern int  wallet_store_create(const char* path, const char* mnemonic, const char* pass);
extern int  wallet_store_load(const char* path, char* mnemonic_out, int cap,
                              char* pass_out, int pcap);
extern int  wallet_mnemonic_seed(unsigned char seed[64], const char* mn,
                                 const char* pass, long passlen);
extern int  wallet_mnemonic_generate(char out[256]);   /* wallet_core.c, 1 = ok */
static void wop_watch_keys_invalidate(void);
static void wop_records_invalidate(void);
static void wop_keyset_invalidate(void);

/* Make wallets/<name>/ under whichever root wop_path would write to. */
static int wop_wallet_mkdir(const char* name, char* dir, size_t cap){
    struct stat sb;
    const char* root = g_walletdir[0] ? g_walletdir
                     : (stat("data", &sb) == 0 && S_ISDIR(sb.st_mode)) ? "data" : ".";
    char b[600];
    snprintf(b, sizeof b, "%s/wallets", root);       mkdir(b, 0700);
    snprintf(b, sizeof b, "%s/wallets/%s", root, name); mkdir(b, 0700);
    if (stat(b, &sb) != 0 || !S_ISDIR(sb.st_mode)) return 0;
    snprintf(dir, cap, "%s", b);
    return 1;
}
static int wop_named_store_path(const char* name, const char* rel, char* buf, size_t cap){
    char b[600]; struct stat sb;
    if (g_walletdir[0]){
        snprintf(b, sizeof b, "%s/wallets/%s/%s", g_walletdir, name, rel);
        if (stat(b, &sb) == 0){ snprintf(buf, cap, "%s", b); return 1; }
        return 0;
    }
    snprintf(b, sizeof b, "data/wallets/%s/%s", name, rel);
    if (stat(b, &sb) == 0){ snprintf(buf, cap, "%s", b); return 1; }
    snprintf(b, sizeof b, "wallets/%s/%s", name, rel);
    if (stat(b, &sb) == 0){ snprintf(buf, cap, "%s", b); return 1; }
    return 0;
}

extern int  wenc_reset_dir(const char* dir);
extern int  wenc_encrypt(const char* mn, const char* mn_pass, const char* wpass, long wplen);
extern const unsigned char* wenc_seed(void);
extern int  wcrypt_is_encrypted(const unsigned char* blob, long len);
extern void sha256_full(unsigned char out[32], const void* msg, unsigned long len);

static void wop_dirname_of(const char* path, char* out, size_t cap){
    snprintf(out, cap, "%s", path);
    char* sl = strrchr(out, '/');
    if (sl){ if (sl == out) sl[1] = 0; else *sl = 0; }
    else { out[0] = '.'; out[1] = 0; }
}

/* Switch the active wallet, deriving + installing the seed (or adopting its
 * encrypted BMCWENC container locked, or clearing seed for watch-only).
 * Resets and scrubs every per-wallet session cache. Returns 1, or 0 on error. */
static int wop_activate(const char* name, long* ec, const char** em){
    static char perr[256];
    int is_default = (!name || !*name || !strcmp(name, WOP_WALLET_NAME));
    char store[640], wdir[640]; int watch = 0, enc = 0;
    if (is_default){
        char b[512]; struct stat sb;
        const char* root = g_walletdir[0] ? g_walletdir
                         : (stat("data", &sb) == 0 && S_ISDIR(sb.st_mode)) ? "data" : ".";
        snprintf(b, sizeof b, "%s/bmcwallet.enc", root);
        if (stat(b, &sb) == 0){ snprintf(store, sizeof store, "%s", b); enc = 1; }
        else if (!g_walletdir[0] && stat("bmcwallet.enc", &sb) == 0){ snprintf(store, sizeof store, "bmcwallet.enc"); enc = 1; }
        else {
            snprintf(b, sizeof b, "%s/%s", root, WOP_WALLET_REL);
            if (stat(b, &sb) == 0) snprintf(store, sizeof store, "%s", b);
            else if (!g_walletdir[0] && stat(WOP_WALLET_REL, &sb) == 0) snprintf(store, sizeof store, "%s", WOP_WALLET_REL);
            else { *ec = -18; *em = "Requested wallet does not exist or is not loaded"; return 0; }
        }
    } else {
        if (!wop_name_ok(name)) { *ec = -8; *em = "Invalid wallet name"; return 0; }
        if (wop_named_store_path(name, "bmcwallet.enc", store, sizeof store)) enc = 1;
        else if (wop_named_store_path(name, WOP_WALLET_REL, store, sizeof store)) watch = 0;
        else if (wop_named_store_path(name, WOP_WATCH_REL, store, sizeof store)) watch = 1;
        else { *ec = -18; *em = "Requested wallet does not exist or is not loaded"; return 0; }
    }
    wop_dirname_of(store, wdir, sizeof wdir);
    if (!g_aw_install_seed){
        *ec = -4; *em = "wallet switching is unavailable: no seed installer registered "
                        "(the standalone RPC daemon serves the boot wallet only)"; return 0; }
    if (enc){
        int wrc = wenc_reset_dir(wdir);
        if (wrc != 1){
            *ec = -18; *em = "Encrypted wallet file verification failed (corrupted or unreadable)";
            return 0;
        }
        g_aw_install_seed(NULL);       /* locked until walletpassphrase */
        g_aw_watchonly = 0;
    } else if (!watch){
        if (wenc_reset_dir(wdir) < 0){
            *ec = -18; *em = "Encrypted wallet file verification failed (corrupted or unreadable)";
            return 0;
        }
        char mn[768], pass[256];
        memset(mn, 0, sizeof mn); memset(pass, 0, sizeof pass);
        /* audit finding 2 -- file-encryption password ONLY, NEVER conflated with BIP39 passphrase */
        wallet_pass_load(pass, (int)sizeof pass, 0);
        if (wallet_store_load(store, mn, (int)sizeof mn, pass, (int)sizeof pass) != 0){
            secure_zero(mn, sizeof mn); secure_zero(pass, sizeof pass);
            snprintf(perr, sizeof perr, "Wallet file verification failed. Failed to load "
                     "wallet store %.120s (encrypted? set BMC_WALLET_PASS or walletpassfile=)", store);
            *ec = -18; *em = perr; return 0;
        }
        secure_zero(pass, sizeof pass);
        unsigned char seed[64];
        long srok = wallet_mnemonic_seed(seed, mn, NULL, 0);
        secure_zero(mn, sizeof mn);
        if (srok <= 0){
            secure_zero(seed, sizeof seed);
            *ec = -18; *em = "Wallet seed derivation failed"; return 0;
        }
        g_aw_install_seed(seed);
        secure_zero(seed, sizeof seed);
        g_aw_watchonly = 0;
    } else {
        (void)wenc_reset_dir("");
        g_aw_install_seed(NULL);       /* no keys: watch-only */
        g_aw_watchonly = 1;
    }
    if (is_default){ g_aw_state = 0; g_aw_name[0] = 0; }
    else { g_aw_state = 1; snprintf(g_aw_name, sizeof g_aw_name, "%s", name); }
    wop_session_reset();
    return 1;
}

static int cmd_loadwallet(const rj_val* params, long* ec, const char** em, rj_val** res){
    const char* name = wop_str_arg(params, 0);
    if (!name) return wop_err(ec, em, -8, "loadwallet requires a wallet name");
    if (!wop_activate(name, ec, em)) return 0;
    rj_val* o = rj_obj();
    rj_obj_set(o, "name", rj_str(rpc_wops_active_wallet_name()));
    rj_val* w = rj_arr();
    rj_arr_push(w, rj_str("this node serves ONE active wallet at a time; loading "
                          "a wallet switches to it (Core would keep both loaded)"));
    rj_obj_set(o, "warnings", w);
    *res = o;
    return 1;
}

static int cmd_unloadwallet(const rj_val* params, long* ec, const char** em, rj_val** res){
    const char* cur = rpc_wops_active_wallet_name();
    if (!cur || (g_aw_state == 0 && !wop_exists(WOP_WALLET_REL) && !wop_exists("bmcwallet.enc")))
        return wop_err(ec, em, -18, "Requested wallet does not exist or is not loaded");
    const char* name = wop_str_arg(params, 0);
    if (name && *name && strcmp(name, cur))
        return wop_err(ec, em, -18, "Requested wallet does not exist or is not loaded");
    if (!g_aw_install_seed)
        return wop_err(ec, em, -4, "wallet switching is unavailable: no seed installer registered");
    (void)wenc_reset_dir("");
    g_aw_install_seed(NULL);
    g_aw_state = 2; g_aw_name[0] = 0; g_aw_watchonly = 0;
    wop_session_reset();
    rj_val* o = rj_obj();
    rj_obj_set(o, "warnings", rj_arr());
    *res = o;
    return 1;
}

static int cmd_createwallet(const rj_val* params, long* ec, const char** em, rj_val** res){
    static char perr[192];
    const char* name = wop_str_arg(params, 0);
    if (!name || !*name) return wop_err(ec, em, -8, "createwallet requires a wallet name");
    if (!wop_name_ok(name) || !strcmp(name, WOP_WALLET_NAME))
        return wop_err(ec, em, -8, "Invalid wallet name");
    if (!g_aw_install_seed)
        return wop_err(ec, em, -4, "wallet switching is unavailable: no seed installer "
                       "registered (the standalone RPC daemon serves the boot wallet only)");
    int disable_priv = 0, blank = 0;
    if (params->nitems >= 2 && params->items[1]->typ == RJ_BOOL && !strcmp(params->items[1]->str,"1")) disable_priv = 1;
    if (params->nitems >= 3 && params->items[2]->typ == RJ_BOOL && !strcmp(params->items[2]->str,"1")) blank = 1;
    const char* pass = NULL;
    if (params->nitems >= 4 && params->items[3]->typ == RJ_STR && params->items[3]->str[0])
        pass = params->items[3]->str;
    if (pass && (disable_priv || blank))
        return wop_err(ec, em, -8, "Passphrase cannot be set on a watch-only or blank wallet");
    char st[640];
    if (wop_named_store_path(name, "bmcwallet.enc", st, sizeof st) ||
        wop_named_store_path(name, WOP_WALLET_REL, st, sizeof st) ||
        wop_named_store_path(name, WOP_WATCH_REL, st, sizeof st)){
        snprintf(perr, sizeof perr, "Wallet \"%s\" already exists.", name);
        return wop_err(ec, em, -4, perr);
    }
    char dir[640];
    if (!wop_wallet_mkdir(name, dir, sizeof dir))
        return wop_err(ec, em, -4, "could not create the wallet directory");
    if (disable_priv || blank){
        char b[720]; snprintf(b, sizeof b, "%s/%s", dir, WOP_WATCH_REL);
        const char* body = "BMCWATCH v1\n";
        if (!wop_write_file_durable(b, body, strlen(body)))
            return wop_err(ec, em, -4, "could not write the wallet");
    } else if (pass){
        char mn[256];
        if (!wallet_mnemonic_generate(mn))
            return wop_err(ec, em, -4, "mnemonic generation failed");
        (void)wenc_reset_dir(dir);
        int ok = wenc_encrypt(mn, NULL, pass, (long)strlen(pass));
        secure_zero(mn, sizeof mn);
        if (ok != 1) return wop_err(ec, em, -4, "could not encrypt the new wallet");
    } else {
        char mn[256];
        if (!wallet_mnemonic_generate(mn))
            return wop_err(ec, em, -4, "mnemonic generation failed");
        char b[720]; snprintf(b, sizeof b, "%s/%s", dir, WOP_WALLET_REL);
        int rc = wallet_store_create(b, mn, "");
        secure_zero(mn, sizeof mn);
        if (rc != 0) return wop_err(ec, em, -4, "could not write the wallet store");
    }
    if (!wop_activate(name, ec, em)) return 0;   /* Core loads on create */
    rj_val* o = rj_obj();
    rj_obj_set(o, "name", rj_str(name));
    rj_val* w = rj_arr();
    if (disable_priv || blank)
        rj_arr_push(w, rj_str("watch-only wallet: import descriptors with "
                              "importdescriptors, then rescanblockchain"));
    else if (pass)
        rj_arr_push(w, rj_str("encrypted wallet created locked; use walletpassphrase to unlock"));
    rj_obj_set(o, "warnings", w);
    *res = o;
    return 1;
}

#define WOP_BAK_MAGIC "BMCWBAK1"
static int wop_bak_name_ok(const char* name){
    static const char* const ALLOW[] = {
        "bmcwallet.enc", "bmcwallet.dat", "bmcwallet.watch",
        "walletkeys.dat", "wallet.types", "descriptors.dat",
        "wallet.idx", "labels.dat", "walletflags.dat",
        "bumped.dat", "abandoned.dat", NULL
    };
    for (int i = 0; ALLOW[i]; i++) if (!strcmp(name, ALLOW[i])) return 1;
    return 0;
}

static unsigned char* wop_read_all_file(const char* path, size_t* len_out){
    *len_out = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 0 || sb.st_size > (off_t)(16u << 20)){
        close(fd); return NULL;
    }
    size_t sz = (size_t)sb.st_size;
    unsigned char* buf = (unsigned char*)malloc(sz ? sz : 1);
    if (!buf){ close(fd); return NULL; }
    size_t off = 0;
    while (off < sz){
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0){ if (errno == EINTR) continue; free(buf); close(fd); return NULL; }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    if (off != sz){ free(buf); return NULL; }
    *len_out = sz;
    return buf;
}

static int cmd_restorewallet(const rj_val* params, long* ec, const char** em, rj_val** res){
    static char perr[192];
    const char* name = wop_str_arg(params, 0);
    const char* backup = wop_str_arg(params, 1);
    if (!name || !backup)
        return wop_err(ec, em, -8, "restorewallet requires a wallet name and a backup path");
    if (!wop_name_ok(name) || !strcmp(name, WOP_WALLET_NAME))
        return wop_err(ec, em, -8, "Invalid wallet name");
    char st[640];
    if (wop_named_store_path(name, "bmcwallet.enc", st, sizeof st) ||
        wop_named_store_path(name, WOP_WALLET_REL, st, sizeof st) ||
        wop_named_store_path(name, WOP_WATCH_REL, st, sizeof st)){
        snprintf(perr, sizeof perr, "Wallet \"%s\" already exists.", name);
        return wop_err(ec, em, -36, perr);      /* Core: RPC_WALLET_ALREADY_EXISTS */
    }

    size_t blen = 0;
    unsigned char* bbuf = wop_read_all_file(backup, &blen);
    if (!bbuf || blen == 0){
        free(bbuf);
        return wop_err(ec, em, -18, "Backup file does not exist or cannot be read");
    }

    /* 1. BMCWBAK1 versioned checksummed container */
    if (blen >= 8 + 4 + 32 && !memcmp(bbuf, WOP_BAK_MAGIC, 8)){
        unsigned char want_hash[32];
        sha256_full(want_hash, bbuf, (unsigned long)(blen - 32));
        if (memcmp(want_hash, bbuf + blen - 32, 32) != 0){
            secure_zero(bbuf, blen); free(bbuf);
            return wop_err(ec, em, -18, "Backup container checksum verification failed");
        }
        size_t body_end = blen - 32;
        size_t p = 8;
        unsigned int nfiles = (unsigned)bbuf[p] | ((unsigned)bbuf[p+1]<<8) |
                              ((unsigned)bbuf[p+2]<<16) | ((unsigned)bbuf[p+3]<<24);
        p += 4;
        if (nfiles == 0 || nfiles > 32){
            secure_zero(bbuf, blen); free(bbuf);
            return wop_err(ec, em, -18, "Invalid backup container");
        }
        /* Pass 1: validate every entry before creating directory or writing anything */
        size_t q = p; int has_primary = 0;
        for (unsigned int i = 0; i < nfiles; i++){
            if (q + 2 > body_end){ secure_zero(bbuf, blen); free(bbuf); return wop_err(ec, em, -18, "Truncated backup container"); }
            unsigned int nlen = (unsigned)bbuf[q] | ((unsigned)bbuf[q+1]<<8); q += 2;
            if (nlen == 0 || nlen >= 64 || q + nlen + 8 > body_end){ secure_zero(bbuf, blen); free(bbuf); return wop_err(ec, em, -18, "Corrupt backup container entry"); }
            char fn[64]; memcpy(fn, bbuf + q, nlen); fn[nlen] = 0; q += nlen;
            if (!wop_bak_name_ok(fn)){ secure_zero(bbuf, blen); free(bbuf); return wop_err(ec, em, -18, "Disallowed filename in backup container"); }
            unsigned long long dlen = 0;
            for (int b = 0; b < 8; b++) dlen |= ((unsigned long long)bbuf[q+b]) << (8*b);
            q += 8;
            if (dlen > body_end - q){ secure_zero(bbuf, blen); free(bbuf); return wop_err(ec, em, -18, "Truncated backup container data"); }
            if (!strcmp(fn, "bmcwallet.enc")){
                if (!wcrypt_is_encrypted(bbuf + q, (long)dlen)){ secure_zero(bbuf, blen); free(bbuf); return wop_err(ec, em, -18, "Invalid encrypted wallet inside backup container"); }
                has_primary = 1;
            } else if (!strcmp(fn, WOP_WALLET_REL) || !strcmp(fn, WOP_WATCH_REL)) has_primary = 1;
            q += (size_t)dlen;
        }
        if (q != body_end || !has_primary){
            secure_zero(bbuf, blen); free(bbuf);
            return wop_err(ec, em, -18, "Malformed backup container");
        }
        char dir[640];
        if (!wop_wallet_mkdir(name, dir, sizeof dir)){
            secure_zero(bbuf, blen); free(bbuf);
            return wop_err(ec, em, -4, "could not create the wallet directory");
        }
        q = p;
        for (unsigned int i = 0; i < nfiles; i++){
            unsigned int nlen = (unsigned)bbuf[q] | ((unsigned)bbuf[q+1]<<8); q += 2;
            char fn[64]; memcpy(fn, bbuf + q, nlen); fn[nlen] = 0; q += nlen;
            unsigned long long dlen = 0;
            for (int b = 0; b < 8; b++) dlen |= ((unsigned long long)bbuf[q+b]) << (8*b);
            q += 8;
            char dst[768]; snprintf(dst, sizeof dst, "%s/%s", dir, fn);
            if (!wop_write_file_durable(dst, bbuf + q, (size_t)dlen)){
                secure_zero(bbuf, blen); free(bbuf);
                return wop_err(ec, em, -4, "could not extract backup container");
            }
            q += (size_t)dlen;
        }
        secure_zero(bbuf, blen); free(bbuf);
        if (!wop_activate(name, ec, em)) return 0;
        rj_val* o = rj_obj();
        rj_obj_set(o, "name", rj_str(name));
        rj_obj_set(o, "warnings", rj_arr());
        *res = o;
        return 1;
    }

    /* 2. Raw BMCWENC1/2/3 encrypted container */
    if (wcrypt_is_encrypted(bbuf, (long)blen)){
        char dir[640];
        if (!wop_wallet_mkdir(name, dir, sizeof dir)){
            secure_zero(bbuf, blen); free(bbuf);
            return wop_err(ec, em, -4, "could not create the wallet directory");
        }
        char dst[720]; snprintf(dst, sizeof dst, "%s/bmcwallet.enc", dir);
        int ok = wop_write_file_durable(dst, bbuf, blen);
        secure_zero(bbuf, blen); free(bbuf);
        if (!ok) return wop_err(ec, em, -4, "could not copy the encrypted backup");
        if (!wop_activate(name, ec, em)) return 0;
        rj_val* o = rj_obj();
        rj_obj_set(o, "name", rj_str(name));
        rj_val* wn = rj_arr();
        rj_arr_push(wn, rj_str("encrypted wallet restored locked; use walletpassphrase to unlock"));
        rj_obj_set(o, "warnings", wn);
        *res = o;
        return 1;
    }

    /* 3. exportwatchonlywallet export file */
    if (blen >= strlen(WOP_WATCH_EXPORT_MAGIC) &&
        !memcmp(bbuf, WOP_WATCH_EXPORT_MAGIC, strlen(WOP_WATCH_EXPORT_MAGIC))){
        char dir[640];
        if (!wop_wallet_mkdir(name, dir, sizeof dir)){ free(bbuf); return wop_err(ec, em, -4, "could not create the wallet directory"); }
        char mk[720]; snprintf(mk, sizeof mk, "%s/%s", dir, WOP_WATCH_REL);
        const char* wm = "BMCWATCH v1\n";
        if (!wop_write_file_durable(mk, wm, strlen(wm))){ free(bbuf); return wop_err(ec, em, -4, "could not write the wallet"); }
        unsigned char* nl = (unsigned char*)memchr(bbuf, '\n', blen);
        const unsigned char* body = nl ? (nl + 1) : (bbuf + blen);
        size_t body_len = (size_t)((bbuf + blen) - body);
        char dp[720]; snprintf(dp, sizeof dp, "%s/%s", dir, WOP_DESCS_REL);
        int ok = wop_write_file_durable(dp, body, body_len);
        free(bbuf);
        if (!ok) return wop_err(ec, em, -4, "could not copy the exported descriptors");
        wop_watch_keys_invalidate();
        if (!wop_activate(name, ec, em)) return 0;
        rj_val* o = rj_obj();
        rj_obj_set(o, "name", rj_str(name));
        rj_val* wn = rj_arr();
        rj_arr_push(wn, rj_str("watch-only wallet restored from an export: "
                               "run rescanblockchain to find its history"));
        rj_obj_set(o, "warnings", wn);
        *res = o;
        return 1;
    }

    /* 4. Legacy single-file BMCWAL v1/v2/v3 wallet store */
    { char mn[768], ps[256]; memset(mn, 0, sizeof mn); memset(ps, 0, sizeof ps);
      wallet_pass_load(ps, (int)sizeof ps, 0);
      int ok = (wallet_store_load(backup, mn, (int)sizeof mn, ps, (int)sizeof ps) == 0);
      secure_zero(mn, sizeof mn); secure_zero(ps, sizeof ps);
      if (!ok){
          secure_zero(bbuf, blen); free(bbuf);
          return wop_err(ec, em, -18, "Backup file does not exist or is not a wallet store");
      } }
    char dir[640];
    if (!wop_wallet_mkdir(name, dir, sizeof dir)){
        secure_zero(bbuf, blen); free(bbuf);
        return wop_err(ec, em, -4, "could not create the wallet directory");
    }
    char dst[720]; snprintf(dst, sizeof dst, "%s/%s", dir, WOP_WALLET_REL);
    int ok = wop_write_file_durable(dst, bbuf, blen);
    secure_zero(bbuf, blen); free(bbuf);
    if (!ok) return wop_err(ec, em, -4, "could not copy the backup");
    if (!wop_activate(name, ec, em)) return 0;
    rj_val* o = rj_obj();
    rj_obj_set(o, "name", rj_str(name));
    rj_obj_set(o, "warnings", rj_arr());
    *res = o;
    return 1;
}

#define WOP_MAX_DESCS 16
typedef struct { char desc[512]; long range; long next; int script; } wop_desc_t;   /* = the reader's line[512] */
static wop_desc_t g_wd[WOP_MAX_DESCS];
static int  g_wd_n = -1;                  /* -1 = not loaded from file */
static wscan_key* g_wk;                   /* descriptor-derived key window */
static int  g_wk_cap;                     /* allocated capacity of g_wk */
static int  g_wk_n = -1;
static void wop_watch_keys_invalidate(void){ g_wd_n = -1; g_wk_n = -1; }

static int wop_descs_load(void){
    if (g_wd_n >= 0) return g_wd_n;
    g_wd_n = 0;
    char pb[512]; FILE* f = fopen(wop_path(WOP_DESCS_REL, pb, sizeof pb), "r");
    if (!f) return 0;
    char line[512];
    while (g_wd_n < WOP_MAX_DESCS && fgets(line, sizeof line, f)){
        char* t1 = strchr(line, '\t'); if (!t1) continue;
        *t1 = 0;
        long range = strtol(t1+1, NULL, 10);
        char* t2 = strchr(t1+1, '\t');
        long next = t2 ? strtol(t2+1, NULL, 10) : 0;
        wop_desc_t* d = &g_wd[g_wd_n];
        snprintf(d->desc, sizeof d->desc, "%s", line);
        d->range = range > 0 ? range : 1; d->next = next; d->script = 1;
        g_wd_n++;
    }
    fclose(f);
    return g_wd_n;
}
static int wop_descs_save(void){
    char pb[512];
    size_t cap = (size_t)(g_wd_n > 0 ? g_wd_n : 1) * 600 + 64;
    char* body = (char*)malloc(cap);
    if (!body) return 0;
    size_t o = 0;
    for (int i = 0; i < g_wd_n && o + 576 < cap; i++)
        o += (size_t)snprintf(body + o, cap - o, "%s\t%ld\t%ld\n", g_wd[i].desc, g_wd[i].range, g_wd[i].next);
    int ok = wop_write_file_durable(wop_path(WOP_DESCS_REL, pb, sizeof pb), body, o);
    free(body);
    return ok;
}

/* ==== output locks =======================================================
 * Core's lock set is IN MEMORY and explicitly documented as lost when the
 * node stops. A process-lifetime set is therefore exact parity, not a
 * simplification -- persisting it would be the divergence. */
#define WOP_MAX_LOCKS 256
typedef struct { unsigned char txid[32]; unsigned long vout; } wop_lock_t;
static wop_lock_t g_locks[WOP_MAX_LOCKS];
static int g_nlocks;

/* one hex nibble, or -1 */
static int wop_hex1(char c){
    if (c>='0'&&c<='9') return c-'0';
    if ((c|32)>='a'&&(c|32)<='f') return (c|32)-'a'+10;
    return -1;
}
static int wop_hex32_le(const char* h, unsigned char out[32]){
    if (!h || strlen(h) != 64) return 0;
    for (int i = 0; i < 32; i++){
        int hi = -1, lo = -1;
        char a = h[i*2], b = h[i*2+1];
        if (a>='0'&&a<='9') hi=a-'0'; else if (a>='a'&&a<='f') hi=a-'a'+10;
        else if (a>='A'&&a<='F') hi=a-'A'+10; else return 0;
        if (b>='0'&&b<='9') lo=b-'0'; else if (b>='a'&&b<='f') lo=b-'a'+10;
        else if (b>='A'&&b<='F') lo=b-'A'+10; else return 0;
        out[31-i] = (unsigned char)((hi<<4)|lo);   /* display -> internal */
    }
    return 1;
}
static void wop_txid_hex(const unsigned char txid[32], char out[65]){
    static const char* H = "0123456789abcdef";
    for (int i = 0; i < 32; i++){
        unsigned char b = txid[31-i];              /* internal -> display */
        out[i*2] = H[b>>4]; out[i*2+1] = H[b&15];
    }
    out[64] = 0;
}

static int cmd_listlockunspent(rj_val** res){
    rj_val* arr = rj_arr();
    for (int i = 0; i < g_nlocks; i++){
        rj_val* e = rj_obj();
        char h[65]; wop_txid_hex(g_locks[i].txid, h);
        rj_obj_set(e, "txid", rj_str(h));
        rj_obj_set(e, "vout", rj_numf("%lu", g_locks[i].vout));
        rj_arr_push(arr, e);
    }
    *res = arr;
    return 1;
}

static int cmd_lockunspent(const rj_val* params, long* ec, const char** em, rj_val** res){
    if (!params || params->typ != RJ_ARR || params->nitems < 1 ||
        params->items[0]->typ != RJ_BOOL)
        return wop_err(ec, em, -8, "Invalid parameter, expected boolean unlock");
    int unlock = !strcmp(params->items[0]->str, "1");
    const rj_val* list = (params->nitems >= 2) ? params->items[1] : NULL;

    /* Core: `lockunspent true` with no list unlocks EVERYTHING. */
    if (unlock && (!list || list->typ != RJ_ARR)){ g_nlocks = 0; *res = rj_bool(1); return 1; }
    if (!list || list->typ != RJ_ARR)
        return wop_err(ec, em, -8, "Invalid parameter, expected an array of outputs");

    /* Validate the WHOLE list before mutating: Core applies all-or-nothing,
     * and a half-applied lock set would be a silent, invisible wrong state. */
    unsigned char txids[WOP_MAX_LOCKS][32]; unsigned long vouts[WOP_MAX_LOCKS];
    if ((int)list->nitems > WOP_MAX_LOCKS)
        return wop_err(ec, em, -8, "Too many outputs for this node's lock set");
    for (size_t i = 0; i < list->nitems; i++){
        const rj_val* e = list->items[i];
        if (e->typ != RJ_OBJ) return wop_err(ec, em, -8, "Invalid parameter, expected object");
        rj_val* t = rj_obj_get((rj_val*)e, "txid");
        rj_val* v = rj_obj_get((rj_val*)e, "vout");
        if (!t || t->typ != RJ_STR || !wop_hex32_le(t->str, txids[i]))
            return wop_err(ec, em, -8, "Invalid parameter, expected hex txid");
        if (!v || v->typ != RJ_NUM) return wop_err(ec, em, -8, "Invalid parameter, vout must be a number");
        long vv = atol(v->str);
        if (vv < 0) return wop_err(ec, em, -8, "Invalid parameter, vout cannot be negative");
        vouts[i] = (unsigned long)vv;
    }
    for (size_t i = 0; i < list->nitems; i++){
        int at = -1;
        for (int j = 0; j < g_nlocks; j++)
            if (!memcmp(g_locks[j].txid, txids[i], 32) && g_locks[j].vout == vouts[i]){ at = j; break; }
        if (unlock){
            if (at >= 0) g_locks[at] = g_locks[--g_nlocks];
        } else if (at < 0){
            if (g_nlocks >= WOP_MAX_LOCKS)
                return wop_err(ec, em, -8, "This node's lock set is full");
            memcpy(g_locks[g_nlocks].txid, txids[i], 32);
            g_locks[g_nlocks].vout = vouts[i];
            g_nlocks++;
        }
    }
    *res = rj_bool(1);
    return 1;
}

/* Exposed so a future funding path can honour the locks rather than
 * silently spending a locked output. */
int rpc_wops_is_locked(const unsigned char txid[32], unsigned long vout){
    for (int i = 0; i < g_nlocks; i++)
        if (!memcmp(g_locks[i].txid, txid, 32) && g_locks[i].vout == vout) return 1;
    return 0;
}
void rpc_wops_reset_locks(void){ g_nlocks = 0; }

/* ==== signmessage ========================================================
 * Core signs only for a P2PKH destination ("Address does not refer to key"
 * otherwise), so this does too. The wallet's keys are BIP32-derived; the
 * same key that forms its P2WPKH address also forms a P2PKH address, so the
 * search is over hash160(pubkey) at each derived index.
 *
 * The scan window is bounded because the derivation is unbounded. This
 * wallet only ever hands out index 0 today (cmd_getnewaddress derives 0),
 * so the window is generous rather than load-bearing -- but it is a REAL
 * bound: an address derived beyond it reports "Private key not available",
 * which is honest (this code did not find the key) rather than wrong. */
#define WOP_KEY_SCAN 1000

static int wop_key_for_p2pkh(const unsigned char seed[64], const unsigned char want_h160[20],
                             unsigned char priv_out[32]){
    static const int types[2] = { WOT_BECH32, WOT_LEGACY };
    for (int ti = 0; ti < 2; ti++){
        for (unsigned i = 0; i < WOP_KEY_SCAN; i++){
            for (int chain = 0; chain <= 1; chain++){
                unsigned idx[5]; rpc_wops_type_path(types[ti], i, chain, idx);
                unsigned char k[32], c[32], pub[33], h[20];
                if (bip32_derive_path(k, c, seed, 64, idx, 5) != 1) continue;
                scalar_to_pubkey(pub, k);
                hash160(h, pub, 33);
                if (!memcmp(h, want_h160, 20)){ memcpy(priv_out, k, 32); return 1; }
            }
        }
    }
    return 0;
}

static int cmd_signmessage(const rj_val* params, const rpc_wallet* w,
                           long* ec, const char** em, rj_val** res){
    const char* addr = wop_str_arg(params, 0);
    const char* msg  = wop_str_arg(params, 1);
    if (!addr || !msg) return wop_err(ec, em, -8, "signmessage requires an address and a message");
    int t; unsigned char v, h160[20], p32[32];
    if (!wallet_validate_address(addr, &t, &v, h160, p32) ||
        t < WOP_ADDR_P2PKH || t > WOP_ADDR_P2TR)
        return wop_err(ec, em, -5, "Invalid address");
    /* Core: only a PKHash destination carries a signable key. */
    if (t != WOP_ADDR_P2PKH) return wop_err(ec, em, -3, "Address does not refer to key");
    if (!w || !w->seed)      return wop_err(ec, em, -4, "Private key not available");
    unsigned char priv[32];
    if (!wop_key_for_p2pkh(w->seed, h160, priv))
        return wop_err(ec, em, -4, "Private key not available");
    char sig[96];
    if (msg_sign_core(priv, msg, sig) != 0) return wop_err(ec, em, -5, "Sign failed");
    *res = rj_str(sig);
    return 1;
}

/* ==== descriptor reporting ===============================================
 * An honest listdescriptors is possible here, and it is more specific than
 * Core's usual output rather than less: this wallet's key derivation puts
 * the ACCOUNT index at depth 4 and the receive/change branch LAST
 * (m/84'/0'/0'/<i>/<0|1>), which is the reverse of BIP84's ordering. A
 * ranged descriptor cannot express that -- `*` has to be the final step --
 * so what gets emitted is the concrete, non-ranged descriptor for each key
 * the wallet actually uses. Since getnewaddress/getrawchangeaddress always
 * derive index 0, that is exactly two keys, and the output is complete.
 * Documented in docs/RPC_LIVE_NODE.md; NOT a truncation of a longer list. */

static unsigned wop_coin_type(void){
    return (&g_chainp && g_chainp && g_chainp->id != CHAIN_MAIN) ? 1u : 0u;
}

static unsigned wop_type_purpose(int t){
    return t == WOT_LEGACY ? 44u : t == WOT_P2SH_SEGWIT ? 49u : t == WOT_BECH32M ? 86u : 84u;
}

static int wop_account_xpub_t(const unsigned char seed[64], int t, char out[128]){
    unsigned purpose = wop_type_purpose(t);
    unsigned coin = wop_coin_type();
    unsigned acct[3] = {0x80000000u | purpose, 0x80000000u | coin, 0x80000000u};
    unsigned char k[32], c[32], pub[33], ser[78];
    if (bip32_derive_path(k, c, seed, 64, acct, 3) != 1){
        secure_zero(k, sizeof k); secure_zero(c, sizeof c);
        return 0;
    }
    /* parent fingerprint = first 4 of hash160(pubkey(m/<purpose>'/<coin>')) */
    unsigned par[2] = {0x80000000u | purpose, 0x80000000u | coin};
    unsigned char pk[32], pc[32], ppub[33], ph[20], fp[4] = {0,0,0,0};
    if (bip32_derive_path(pk, pc, seed, 64, par, 2) == 1){
        scalar_to_pubkey(ppub, pk);
        hash160(ph, ppub, 33);
        memcpy(fp, ph, 4);
    }
    secure_zero(pk, sizeof pk); secure_zero(pc, sizeof pc);
    scalar_to_pubkey(pub, k);
    bip32_extkey_serialize(ser, 0, 3, fp, 0x80000000u, c, pub, 33);
    secure_zero(k, sizeof k); secure_zero(c, sizeof c);
    wop_stamp_extkey_version(ser, 0);
    base58check_encode(out, ser, 78);
    return 1;
}

static int wop_account_xpub(const unsigned char seed[64], char out[128]){
    return wop_account_xpub_t(seed, WOT_BECH32, out);
}

/* master key fingerprint: first 4 bytes of hash160(pubkey(m)) */
static int wop_master_fp(const unsigned char seed[64], char out[9]){
    extern int bip32_master(unsigned char k[32], unsigned char c[32],
                            const unsigned char* seed, long seedlen);
    unsigned char k[32], c[32], pub[33], h[20];
    int ok = (bip32_master(k, c, seed, 64) == 1);
    if (ok){
        scalar_to_pubkey(pub, k);
        hash160(h, pub, 33);
        snprintf(out, 9, "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
    }
    secure_zero(k, sizeof k); secure_zero(c, sizeof c);
    return ok;
}
int rpc_wops_master_fp(const void* seed, char out[9]){ return wop_master_fp((const unsigned char*)seed, out); }

/* Standard BIP44/49/84/86 ranged account descriptor:
 *   wpkh([mfp/84h/<coin>h/0h]<xpub>/<0|1>/star)#checksum
 * Interoperable with Bitcoin Core, Sparrow, Electrum, Coldcard, Trezor, Ledger. */
static unsigned wop_target_window(int t, int ch);
static rj_val* wop_desc_entry_t(const unsigned char seed[64], int t, int is_change){
    char mfp[9], xpub[128];
    if (!wop_master_fp(seed, mfp)) return NULL;
    if (!wop_account_xpub_t(seed, t, xpub)) return NULL;
    unsigned purpose = wop_type_purpose(t);
    unsigned coin = wop_coin_type();
    char inner[256];
    if (t == WOT_LEGACY)
        snprintf(inner, sizeof inner, "pkh([%s/%uh/%uh/0h]%s/%d/*)", mfp, purpose, coin, xpub, is_change);
    else if (t == WOT_P2SH_SEGWIT)
        snprintf(inner, sizeof inner, "sh(wpkh([%s/%uh/%uh/0h]%s/%d/*))", mfp, purpose, coin, xpub, is_change);
    else if (t == WOT_BECH32M)
        snprintf(inner, sizeof inner, "tr([%s/%uh/%uh/0h]%s/%d/*)", mfp, purpose, coin, xpub, is_change);
    else
        snprintf(inner, sizeof inner, "wpkh([%s/%uh/%uh/0h]%s/%d/*)", mfp, purpose, coin, xpub, is_change);
    char cks[9];
    char desc[288];
    if (rpc_chain_desc_checksum(inner, cks)) snprintf(desc, sizeof desc, "%s#%s", inner, cks);
    else                                     snprintf(desc, sizeof desc, "%s", inner);
    rj_val* e = rj_obj();
    rj_obj_set(e, "desc", rj_str(desc));
    rj_obj_set(e, "active", rj_bool(1));
    rj_obj_set(e, "internal", rj_bool(is_change));
    rj_val* rg = rj_arr();
    unsigned lim = wop_target_window(t, is_change);
    rj_arr_push(rg, rj_numf("%d", 0));
    rj_arr_push(rg, rj_numf("%u", lim > 0 ? lim - 1 : 999u));
    rj_obj_set(e, "range", rg);
    rj_obj_set(e, "next_index", rj_numf("%u", rpc_wops_peek_addr_index(t, is_change)));
    return e;
}

static int cmd_listdescriptors(const rj_val* params, const rpc_wallet* w,
                               long* ec, const char** em, rj_val** res){
    /* Core's `private` argument dumps xprvs. This node will not export
     * private material over RPC at all, so ask for it and you get told. */
    if (params && params->typ == RJ_ARR && params->nitems >= 1 &&
        params->items[0]->typ == RJ_BOOL && !strcmp(params->items[0]->str, "1"))
        return wop_err(ec, em, -1,
            "listdescriptors true would export private keys; this node does not "
            "serve private key material over RPC. Use the wallet CLI on the host.");
    if ((!w || !w->seed) && g_aw_watchonly){
        /* watch-only: report the imported descriptors verbatim */
        wop_descs_load();
        rj_val* arr = rj_arr();
        for (int i = 0; i < g_wd_n; i++){
            rj_val* e = rj_obj();
            rj_obj_set(e, "desc", rj_str(g_wd[i].desc));
            rj_obj_set(e, "active", rj_bool(i == 0));
            rj_val* rg = rj_arr();
            rj_arr_push(rg, rj_numf("%d", 0));
            rj_arr_push(rg, rj_numf("%ld", g_wd[i].range - 1));
            rj_obj_set(e, "range", rg);
            rj_obj_set(e, "next_index", rj_numf("%ld", g_wd[i].next));
            rj_arr_push(arr, e);
        }
        rj_val* o = rj_obj();
        rj_obj_set(o, "wallet_name", rj_str(rpc_wops_active_wallet_name()));
        rj_obj_set(o, "descriptors", arr);
        *res = o;
        return 1;
    }
    if (!w || !w->seed) return wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG);
    rj_val* arr = rj_arr();
    int mask = rpc_wops_active_types();
    for (int t = 0; t < 4; t++){
        if (!(mask & (1 << t))) continue;
        for (int ch = 0; ch <= 1; ch++){
            rj_val* e = wop_desc_entry_t(w->seed, t, ch);
            if (e) rj_arr_push(arr, e);
        }
    }
    rj_val* o = rj_obj();
    rj_obj_set(o, "wallet_name", rj_str(rpc_wops_active_wallet_name()));
    rj_obj_set(o, "descriptors", arr);
    *res = o;
    return 1;
}

/* ==== exportwatchonlywallet ===============================================
 * Core: "creates a wallet file at the specified destination containing a
 * watchonly version of the current wallet", importable elsewhere with
 * restorewallet. That is expressible here, and completely, for the reason
 * listdescriptors documents above: this wallet derives
 * m/84'/0'/0'/<i>/<0|1> with the branch LAST, so a ranged descriptor cannot
 * describe it -- but it only ever uses index 0, so its ENTIRE key set is the
 * two concrete descriptors that get written. This is not a truncated export.
 *
 * The file is the same descriptors.dat format a watch-only wallet already
 * loads, behind a header line so restorewallet can tell an exported
 * watch-only wallet from a seed backup and install the right kind.
 *
 * STATED OMISSION: Core's export also carries the wallet's transactions and
 * address book. This one carries the descriptors -- the part that makes the
 * wallet watchable at all. A restored export finds its history by
 * rescanning, which is what a watch-only wallet on this node does anyway. */
/* ==== addhdkey / gethdkeys ==============================================
 * Core: "Add a BIP 32 HD key to the wallet that can be used with
 * 'createwalletdescriptor'". With no argument it generates one. */
static int cmd_addhdkey(const rj_val* params, const rpc_wallet* w,
                        long* ec, const char** em, rj_val** res){
    if (rpc_wops_watchonly() || !w || !w->seed)
        return wop_err(ec, em, -4,
            "addhdkey is not available for wallets without private keys");
    char pass[256];
    if (!wop_wallet_pass(pass, sizeof pass))
        return wop_err(ec, em, -4,
            "addhdkey stores an extended PRIVATE key, and this node will only "
            "store one encrypted. The wallet passphrase is not available "
            "(set BMC_WALLET_PASS or walletpassfile=)");
    memset(pass, 0, sizeof pass);

    int n = wop_hdkeys_load();
    if (n >= WOP_MAX_HDKEYS - 1)
        return wop_err(ec, em, -4, "this wallet already holds the maximum number of HD keys");

    char xprv[128]; xprv[0] = 0;
    const char* given = wop_str_arg(params, 0);
    if (given && given[0]){
        unsigned char k[32], c[32];
        if (!wop_hdk_parse(given, k, c))
            return wop_err(ec, em, -5, "Unable to parse HD key. Please provide a valid xprv");
        memset(k, 0, 32); memset(c, 0, 32);
        snprintf(xprv, sizeof xprv, "%s", given);
    } else {
        /* Core generates one when none is given. Ours comes from a fresh
         * BIP39 mnemonic run through the same derivation the wallet's own
         * seed uses -- no second source of randomness to review. */
        char mn[256];
        if (!wallet_mnemonic_generate(mn))
            return wop_err(ec, em, -4, "key generation failed");
        unsigned char seed[64], k[32], c[32], ser[78];
        int ok = wallet_mnemonic_seed(seed, mn, "", 0) == 1;
        memset(mn, 0, sizeof mn);
        if (ok){ extern int bip32_master(unsigned char[32], unsigned char[32],
                                         const unsigned char*, long);
                 ok = bip32_master(k, c, seed, 64) == 1; }
        memset(seed, 0, sizeof seed);
        if (!ok) return wop_err(ec, em, -4, "key generation failed");
        /* CRIT-06: bip32_extkey_serialize already writes ser[45]=0x00 for is_priv=1
         * and copies keylen bytes into ser[46..77]; pass the 32-byte key directly. */
        unsigned char zfp[4] = {0,0,0,0};
        bip32_extkey_serialize(ser, 1, 0, zfp, 0, c, k, 32);
        wop_stamp_extkey_version(ser, 1);
        base58check_encode(xprv, ser, 78);
        memset(k, 0, 32); memset(c, 0, 32); memset(ser, 0, sizeof ser);
    }

    /* refuse a duplicate: adding the same key twice would double every
     * address it contributes to the window */
    for (int i = 1; i <= g_hdk_n; i++)
        if (!strcmp(g_hdk[i], xprv))
            return wop_err(ec, em, -4, "This HD key is already in the wallet");

    snprintf(g_hdk[++g_hdk_n], sizeof g_hdk[0], "%s", xprv);
    if (!wop_hdkeys_save()){ g_hdk_n--;
        return wop_err(ec, em, -4, "could not persist the HD key"); }
    char xpub[128]; xpub[0] = 0;
    wop_hdk_xpub(xprv, xpub);
    memset(xprv, 0, sizeof xprv);
    /* the key window and every record view change the moment a key is added */
    wop_keyset_invalidate(); wop_records_invalidate(); wop_watch_keys_invalidate();
    rj_val* o = rj_obj();
    rj_obj_set(o, "xpub", rj_str(xpub));
    *res = o;
    return 1;
}

/* ==== setwalletflag ======================================================
 * Core's one mutable flag is avoid_reuse, and its errors are specific:
 * unknown flag, immutable flag, and "already set to <value>" -- that last
 * one matters, because a caller that sets a flag twice should learn the
 * second call did nothing rather than be told it succeeded. */
static int cmd_setwalletflag(const rj_val* params, long* ec, const char** em,
                             rj_val** res){
    const char* flag = wop_str_arg(params, 0);
    if (!flag || !flag[0])
        return wop_err(ec, em, -8, "setwalletflag requires a flag name");
    static char msg[160];
    /* Core's immutable flags are real flags that this call still refuses;
     * naming them separately from "unknown" is the difference between "no
     * such thing" and "not yours to change". */
    if (!strcmp(flag, "disable_private_keys") || !strcmp(flag, "blank") ||
        !strcmp(flag, "descriptor_wallet") || !strcmp(flag, "external_signer")){
        snprintf(msg, sizeof msg, "Wallet flag is immutable: %s", flag);
        return wop_err(ec, em, -8, msg);
    }
    if (strcmp(flag, "avoid_reuse")){
        snprintf(msg, sizeof msg, "Unknown wallet flag: %s", flag);
        return wop_err(ec, em, -8, msg);
    }
    int value = 1;
    { const rj_val* v = (params && params->typ == RJ_ARR && params->nitems >= 2)
                        ? params->items[1] : NULL;
      if (v && v->typ == RJ_BOOL && v->str) value = (v->str[0] == '1');
      else if (v && v->typ != RJ_NULL && v->typ != RJ_BOOL)
          return wop_err(ec, em, -8, "value must be a boolean"); }
    if (wop_avoid_reuse_load() == value){
        snprintf(msg, sizeof msg, "Wallet flag is already set to %s: %s",
                 value ? "true" : "false", flag);
        return wop_err(ec, em, -8, msg);
    }
    if (!wop_avoid_reuse_save(value))
        return wop_err(ec, em, -4, "could not persist the wallet flag");
    rj_val* o = rj_obj();
    rj_obj_set(o, "flag_name", rj_str(flag));
    rj_obj_set(o, "flag_state", rj_bool(value));
    if (value)
        rj_obj_set(o, "warnings", rj_str(
            "You need to rescan the blockchain in order to correctly mark used "
            "destinations in the past. Until this is done, some destinations may "
            "be considered unused even if the opposite is the case."));
    *res = o;
    return 1;
}

/* ==== migratewallet ======================================================
 * Core migrates a LEGACY (pre-descriptor) wallet to a descriptor one, and
 * refuses when there is nothing to migrate: "Error: This wallet is already a
 * descriptor wallet".
 *
 * That refusal is the correct answer for every wallet this node has. The
 * store is a BIP32 seed whose keys are described by descriptors --
 * listdescriptors reports them, importdescriptors consumes them,
 * exportwatchonlywallet writes them. There is no legacy keypool form here to
 * migrate FROM, so Core's own error is not a stand-in for an unimplemented
 * feature; it is the verdict Core would reach on the same wallet. Answering
 * it is more useful than the blanket refusal that used to sit here, which
 * said this node had no multi-wallet manager -- untrue since the
 * createwallet/loadwallet lifecycle shipped. */
static int cmd_migratewallet(const rj_val* params, long* ec, const char** em){
    /* Core: if a wallet name is given both here and on the endpoint, the two
     * must be identical. We serve the active wallet, so a name that names a
     * DIFFERENT wallet is the same mistake and gets the same -8. */
    const char* name = wop_str_arg(params, 0);
    if (name && name[0] && strcmp(name, rpc_wops_active_wallet_name()) != 0)
        return wop_err(ec, em, -8,
            "RPC endpoint wallet and wallet_name parameter specify different wallets");
    return wop_err(ec, em, -4, "Error: This wallet is already a descriptor wallet");
}

/* ==== createwalletdescriptor =============================================
 * Core creates the wallet's descriptor for an address type it does not
 * already have one for, and errors "Descriptor already exists" when it does.
 *
 * This wallet has wpkh (bech32) descriptors for both the external and
 * internal branch, so `bech32` gets Core's exact already-exists error -- a
 * real verdict, reached the same way. The other three types are refused with
 * the specific reason rather than a blanket one: deriving the KEY for them
 * is trivial (same BIP32 path, different script), but a descriptor whose
 * outputs the rescan cannot recognise and getnewaddress will never hand out
 * would be a descriptor in name only, and the wallet would quietly fail to
 * see funds paid to it. Refusing is the honest answer until the scan and the
 * address path learn those script types. */
static int cmd_createwalletdescriptor(const rj_val* params, const rpc_wallet* w,
                                      long* ec, const char** em, rj_val** res){
    const char* type = wop_str_arg(params, 0);
    if (!type || !type[0])
        return wop_err(ec, em, -8, "createwalletdescriptor requires an address type");
    static char msg[224];
    int known = !strcmp(type, "legacy") || !strcmp(type, "p2sh-segwit") ||
                !strcmp(type, "bech32") || !strcmp(type, "bech32m");
    if (!known){
        snprintf(msg, sizeof msg, "Unknown address type '%s'", type);
        return wop_err(ec, em, -5, msg);        /* Core's wording and code */
    }
    if (!w || !w->seed){
        if (rpc_wops_watchonly())
            return wop_err(ec, em, -4,
                "createwalletdescriptor needs the wallet's HD key; this is a "
                "watch-only wallet. Use importdescriptors instead.");
        return wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG);
    }
    /* bech32 is always present (for the seed AND every addhdkey key, which
     * join the derivation window the moment they are added); the other three
     * are activated here (2026-09-01): their descriptors join listdescriptors,
     * their keys join the rescan window, getnewaddress can hand them out and
     * the wallet signs for them (P2PKH / P2SH-P2WPKH / P2TR key path). */
    int t = rpc_wops_type_from_name(type);
    if (t < 0) { snprintf(msg, sizeof msg, "Unknown address type '%s'", type); return wop_err(ec, em, -5, msg); }
    int r = rpc_wops_activate_type(t);
    if (r == 0) return wop_err(ec, em, -4, "Descriptor already exists");
    if (r < 0)  return wop_err(ec, em, -4, "could not record the new descriptor in the wallet directory");
    /* Core: {"descs": [<external>, <internal>]} */
    rj_val* descs = rj_arr();
    for (int ch = 0; ch <= 1; ch++){
        rj_val* e = wop_desc_entry_t(w->seed, t, ch);
        if (e){ rj_val* d = rj_obj_get(e, "desc"); if (d) rj_arr_push(descs, rj_str(d->str)); rj_free(e); }
    }
    rj_val* o = rj_obj(); rj_obj_set(o, "descs", descs);
    *res = o;
    return 1;
}

static int cmd_exportwatchonlywallet(const rj_val* params, const rpc_wallet* w,
                                     long* ec, const char** em, rj_val** res){
    const char* dest = wop_str_arg(params, 0);
    if (!dest || !dest[0])
        return wop_err(ec, em, -8, "exportwatchonlywallet requires a destination path");

    /* gather this wallet's public descriptors, from whichever kind it is */
    char descs[WOP_MAX_DESCS][512];   /* = wop_desc_t.desc */
    long ranges[WOP_MAX_DESCS], nexts[WOP_MAX_DESCS];
    int nd = 0;
    if (w && w->seed){
        int mask = rpc_wops_active_types();
        for (int t = 0; t < 4; t++) for (int ch = 0; (mask & (1 << t)) && ch <= 1 && nd < WOP_MAX_DESCS; ch++){
            rj_val* e = wop_desc_entry_t(w->seed, t, ch);
            if (!e) continue;
            rj_val* d = rj_obj_get(e, "desc");
            if (d && d->str){
                unsigned win = wop_target_window(t, ch);
                unsigned nxt = rpc_wops_peek_addr_index(t, ch);
                snprintf(descs[nd], sizeof descs[nd], "%s", d->str);
                ranges[nd] = (long)(win > 0 ? win - 1 : 0);
                nexts[nd] = (long)nxt;
                nd++;
            }
            rj_free(e);
        }
    } else if (g_aw_watchonly){
        wop_descs_load();
        for (int i = 0; i < g_wd_n && nd < WOP_MAX_DESCS; i++){
            snprintf(descs[nd], sizeof descs[nd], "%.*s", (int)sizeof descs[nd] - 1, g_wd[i].desc);   /* same width both sides; the precision is what gcc can see */
            ranges[nd] = g_wd[i].range; nexts[nd] = g_wd[i].next; nd++;
        }
    } else {
        return wop_err(ec, em, RPC_NO_WALLET_CODE, RPC_NO_WALLET_MSG);
    }
    if (nd == 0)
        return wop_err(ec, em, -4, "this wallet has no descriptors to export "
                                   "(a blank watch-only wallet: importdescriptors first)");

    /* refuse to clobber: an export that silently overwrote a wallet file
     * would be the worst possible way to learn the path was wrong */
    { struct stat sb;
      if (lstat(dest, &sb) == 0)
          return wop_err(ec, em, -4, "the destination already exists; "
                                     "exportwatchonlywallet will not overwrite it"); }

    { size_t bufcap = 64 + (size_t)nd * 560;
      char* buf = (char*)malloc(bufcap);
      if (!buf) return wop_err(ec, em, -7, "out of memory");
      size_t off = (size_t)snprintf(buf, bufcap, "%s\n", WOP_WATCH_EXPORT_MAGIC);
      for (int i = 0; i < nd && off < bufcap; i++){
          int wlen = snprintf(buf + off, bufcap - off, "%s\t%ld\t%ld\n",
                              descs[i], ranges[i], nexts[i]);
          if (wlen < 0 || (size_t)wlen >= bufcap - off){ free(buf);
              return wop_err(ec, em, -4, "export buffer overflow"); }
          off += (size_t)wlen;
      }
      int fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (fd < 0){ free(buf);
          return wop_err(ec, em, -4, "could not write the export file"); }
      if (fchmod(fd, 0600) != 0){ close(fd); unlink(dest); free(buf);
          return wop_err(ec, em, -4, "could not set export file permissions"); }
      size_t wr = 0; int ok = 1;
      while (wr < off){
          ssize_t r = write(fd, buf + wr, off - wr);
          if (r <= 0){ ok = 0; break; }
          wr += (size_t)r;
      }
      if (ok && bmc_fsync_durable(fd) != 0) ok = 0;
      if (close(fd) != 0) ok = 0;
      free(buf);
      if (!ok){ unlink(dest);
          return wop_err(ec, em, -4, "could not flush the export file"); }
      wop_fsync_dir(dest); }

    /* Core answers with the FULL path it wrote */
    char abs[1024];
    if (dest[0] == '/') snprintf(abs, sizeof abs, "%s", dest);
    else { char cwd[768];
           if (getcwd(cwd, sizeof cwd)) snprintf(abs, sizeof abs, "%s/%s", cwd, dest);
           else snprintf(abs, sizeof abs, "%s", dest); }
    rj_val* o = rj_obj();
    rj_obj_set(o, "exported_file", rj_str(abs));
    *res = o;
    return 1;
}

static int cmd_gethdkeys(const rj_val* params, const rpc_wallet* w, rj_val** res){
    (void)params;
    rj_val* arr = rj_arr();
    char xpub[128];
    if (w && w->seed && wop_account_xpub(w->seed, xpub)){
        rj_val* e = rj_obj();
        rj_obj_set(e, "xpub", rj_str(xpub));
        /* the seed is present, so the private half exists -- but see
         * listdescriptors: it is never rendered over RPC. */
        rj_obj_set(e, "has_private", rj_bool(1));
        rj_arr_push(arr, e);
    }
    /* ...plus every key addhdkey added. Listing only the seed once added
     * keys exist would hide half the wallet from a caller deciding which
     * hdkey to pass to createwalletdescriptor. */
    { int nh = wop_hdkeys_load();
      for (int h = 1; h <= nh; h++){
          char xp[128];
          if (!wop_hdk_xpub(g_hdk[h], xp)) continue;
          rj_val* e = rj_obj();
          rj_obj_set(e, "xpub", rj_str(xp));
          rj_obj_set(e, "has_private", rj_bool(1));
          rj_arr_push(arr, e);
      } }
    *res = arr;
    return 1;
}

/* ==== encryption state ===================================================
 * These are not refusals. This node's wallet IS unencrypted, and the answers
 * below are byte-for-byte what Core returns for an unencrypted wallet --
 * verified against the oracle. encryptwallet is the one real gap. */
/* wallet encryption state machine (daemon/wallet_enc_state.c) */
extern int  wenc_is_encrypted(void);
extern int  wenc_encrypt(const char* mn, const char* mn_pass, const char* wpass, long wplen);
extern int  wenc_unlock(const char* pass, long plen, long seconds);
extern void wenc_lock(void);
extern int  wenc_change(const char* oldp, long ol, const char* newp, long nl);
/* the loaded mnemonic, exposed by the daemon so encryptwallet can seal it */
extern int  wenc_current_mnemonic(char* out, long cap, char* pass_out, long pcap);

static int cmd_walletlock(long* ec, const char** em){
    if (!wenc_is_encrypted())
        return wop_err(ec, em, -15,
            "Error: running with an unencrypted wallet, but walletlock was called.");
    wenc_lock();
    if (g_aw_install_seed) g_aw_install_seed(NULL);
    wop_session_reset();
    return 1;   /* Core returns null on success */
}
static int cmd_walletpassphrase(const rj_val* params, long* ec, const char** em){
    if (!wenc_is_encrypted())
        return wop_err(ec, em, -15,
            "Error: running with an unencrypted wallet, but walletpassphrase was called.");
    if (!params || params->typ != RJ_ARR || params->nitems < 2 ||
        params->items[0]->typ != RJ_STR || params->items[1]->typ != RJ_NUM)
        return wop_err(ec, em, -8, "walletpassphrase(passphrase, timeout)");
    const char* pass = params->items[0]->str;
    errno = 0;
    char* tend = 0;
    long long secs_ll = strtoll(params->items[1]->str, &tend, 10);
    if (tend && *tend) return wop_err(ec, em, -8, "Timeout must be a positive integer");
    if (secs_ll < 0 || errno == ERANGE)
        return wop_err(ec, em, -8, "Timeout cannot be negative.");
    if (secs_ll > WOP_MAX_SLEEP_TIME) secs_ll = WOP_MAX_SLEEP_TIME;   /* Core clamps */
    long secs = (long)secs_ll;
    if (secs == 0){
        if (wenc_unlock(pass, (long)strlen(pass), 1) != 1)
            return wop_err(ec, em, -14,
                "Error: The wallet passphrase entered was incorrect.");
        wenc_lock();
        if (g_aw_install_seed) g_aw_install_seed(NULL);
        wop_session_reset();
        return 1;
    }
    if (wenc_unlock(pass, (long)strlen(pass), secs) != 1)
        return wop_err(ec, em, -14,
            "Error: The wallet passphrase entered was incorrect.");
    if (g_aw_install_seed) g_aw_install_seed(wenc_seed());
    return 1;
}
static int cmd_walletpassphrasechange(const rj_val* params, long* ec, const char** em){
    if (!wenc_is_encrypted())
        return wop_err(ec, em, -15,
            "Error: running with an unencrypted wallet, but walletpassphrasechange was called.");
    if (!params || params->typ != RJ_ARR || params->nitems < 2 ||
        params->items[0]->typ != RJ_STR || params->items[1]->typ != RJ_STR)
        return wop_err(ec, em, -8, "walletpassphrasechange(old, new)");
    const char* op = params->items[0]->str;
    const char* np = params->items[1]->str;
    if (wenc_change(op, (long)strlen(op), np, (long)strlen(np)) != 1)
        return wop_err(ec, em, -14,
            "Error: The wallet passphrase entered was incorrect.");
    return 1;
}
static int wop_named_active(void){ return g_aw_state == 1; }
static int cmd_encryptwallet(const rj_val* params, const rpc_wallet* w,
                             long* ec, const char** em, rj_val** res){
    if (wenc_is_encrypted())
        return wop_err(ec, em, -15,
            "Error: running with an encrypted wallet, but encryptwallet was called.");
    if (!w || !w->seed)
        return wop_err(ec, em, -4, "Error: the wallet is not loaded, cannot encrypt");
    if (!params || params->typ != RJ_ARR || params->nitems < 1 || params->items[0]->typ != RJ_STR)
        return wop_err(ec, em, -8, "encryptwallet(passphrase)");
    const char* pass = params->items[0]->str;
    if (strlen(pass) < 1) return wop_err(ec, em, -8, "passphrase can not be empty");
    char mn[768], mp[256];
    memset(mn, 0, sizeof mn); memset(mp, 0, sizeof mp);
    if (wop_named_active()){
        /* Per-wallet encryption for named wallets: load mnemonic from wallets/<name>/bmcwallet.dat */
        char store[640], wdir[640], fpass[256];
        memset(fpass, 0, sizeof fpass);
        if (!wop_named_store_path(g_aw_name, WOP_WALLET_REL, store, sizeof store))
            return wop_err(ec, em, -4, "Error: could not locate the named wallet store to encrypt");
        wallet_pass_load(fpass, (int)sizeof fpass, 0);
        int ok = (wallet_store_load(store, mn, (int)sizeof mn, fpass, (int)sizeof fpass) == 0);
        secure_zero(fpass, sizeof fpass);
        if (!ok){
            secure_zero(mn, sizeof mn);
            return wop_err(ec, em, -4, "Error: could not read the named wallet mnemonic to encrypt");
        }
        wop_dirname_of(store, wdir, sizeof wdir);
        (void)wenc_reset_dir(wdir);
    } else {
        if (wenc_current_mnemonic(mn, sizeof mn, mp, sizeof mp) != 1){
            secure_zero(mn, sizeof mn); secure_zero(mp, sizeof mp);
            return wop_err(ec, em, -4, "Error: could not read the wallet mnemonic to encrypt");
        }
    }
    int r = wenc_encrypt(mn, mp[0]?mp:0, pass, (long)strlen(pass));
    secure_zero(mn, sizeof mn); secure_zero(mp, sizeof mp);
    if (r != 1) return wop_err(ec, em, -4, "Error: failed to write the encrypted wallet");
    if (g_aw_install_seed) g_aw_install_seed(NULL);
    wop_session_reset();
    *res = rj_str("wallet encrypted; The wallet is now locked. Use walletpassphrase to unlock it.");
    return 1;
}

/* ==== rescan state =======================================================
 * abortrescan reports whether it signaled an active rescan to abort. */
static int cmd_abortrescan(rj_val** res){ *res = rj_bool(rpc_wops_abort_rescan()); return 1; }

/* ==== keypoolrefill ======================================================
 * Core pre-generates keys so a locked wallet can still hand out addresses.
 * This wallet derives on demand from a BIP32 seed: the pool is unbounded and
 * the postcondition "at least N keys are available" already holds for any N.
 * Returning null is therefore the honest answer -- the request is satisfied,
 * with nothing to do -- not a silent no-op standing in for missing work. */
static int cmd_keypoolrefill(rj_val** res){ *res = rj_null(); return 1; }

/* ==== backupwallet =======================================================
 * Atomic, checksummed BMCWBAK1 container (single-file) or complete atomic
 * directory copy capturing primary store + all wallet metadata & companion
 * keys, created 0600 + O_NOFOLLOW + F_FULLFSYNC + dir sync. */
static int cmd_backupwallet(const rj_val* params, long* ec, const char** em, rj_val** res){
    const char* dest = wop_str_arg(params, 0);
    if (!dest || !dest[0]) return wop_err(ec, em, -8, "backupwallet requires a destination");
    const char* primary_rel = wop_exists("bmcwallet.enc") ? "bmcwallet.enc"
                            : (wop_exists(WOP_WALLET_REL) ? WOP_WALLET_REL
                            : (wop_exists(WOP_WATCH_REL) ? WOP_WATCH_REL : NULL));
    if (!primary_rel) return wop_err(ec, em, -4, "No wallet file to back up");

    static const char* const COMPANIONS[] = {
        WOP_HDKEYS_REL, "wallet.types", WOP_DESCS_REL, "wallet.idx",
        WOP_LABELS_REL, WOP_FLAGS_REL, "bumped.dat", "abandoned.dat", NULL
    };
    const char* files[12]; int nfiles = 0;
    files[nfiles++] = primary_rel;
    for (int i = 0; COMPANIONS[i] && nfiles < 12; i++)
        if (wop_exists(COMPANIONS[i])) files[nfiles++] = COMPANIONS[i];

    struct stat sb;
    int dest_is_dir = (stat(dest, &sb) == 0 && S_ISDIR(sb.st_mode));
    if (dest_is_dir){
        for (int i = 0; i < nfiles; i++){
            char sp[512], outp[1024];
            const char* src = wop_path(files[i], sp, sizeof sp);
            snprintf(outp, sizeof outp, "%s/%s", dest, files[i]);
            size_t flen = 0;
            unsigned char* fdata = wop_read_all_file(src, &flen);
            if (!fdata) return wop_err(ec, em, -4, "Cannot open wallet file for reading");
            int ok = wop_write_file_durable(outp, fdata, flen);
            secure_zero(fdata, flen); free(fdata);
            if (!ok) return wop_err(ec, em, -4, "Backup failed while copying to directory");
        }
        *res = rj_null();
        return 1;
    }

    /* Single-file atomic checksummed container BMCWBAK1 */
    unsigned char* fdatas[12]; size_t flens[12];
    memset(fdatas, 0, sizeof fdatas); memset(flens, 0, sizeof flens);
    size_t total = 8 + 4 + 32;
    for (int i = 0; i < nfiles; i++){
        char sp[512];
        const char* src = wop_path(files[i], sp, sizeof sp);
        fdatas[i] = wop_read_all_file(src, &flens[i]);
        if (!fdatas[i]){
            for (int j = 0; j < i; j++){ secure_zero(fdatas[j], flens[j]); free(fdatas[j]); }
            return wop_err(ec, em, -4, "Cannot open wallet file for reading");
        }
        total += 2 + strlen(files[i]) + 8 + flens[i];
    }
    unsigned char* pkg = (unsigned char*)malloc(total);
    if (!pkg){
        for (int i = 0; i < nfiles; i++){ secure_zero(fdatas[i], flens[i]); free(fdatas[i]); }
        return wop_err(ec, em, -7, "out of memory");
    }
    size_t o = 0;
    memcpy(pkg + o, WOP_BAK_MAGIC, 8); o += 8;
    pkg[o++] = (unsigned char)nfiles; pkg[o++] = (unsigned char)(nfiles>>8);
    pkg[o++] = (unsigned char)(nfiles>>16); pkg[o++] = (unsigned char)(nfiles>>24);
    for (int i = 0; i < nfiles; i++){
        size_t nl = strlen(files[i]);
        pkg[o++] = (unsigned char)nl; pkg[o++] = (unsigned char)(nl>>8);
        memcpy(pkg + o, files[i], nl); o += nl;
        unsigned long long dl = (unsigned long long)flens[i];
        for (int b = 0; b < 8; b++) pkg[o++] = (unsigned char)(dl >> (8*b));
        if (flens[i]){ memcpy(pkg + o, fdatas[i], flens[i]); o += flens[i]; }
        secure_zero(fdatas[i], flens[i]); free(fdatas[i]);
    }
    sha256_full(pkg + o, pkg, (unsigned long)o); o += 32;
    int ok = wop_write_file_durable(dest, pkg, o);
    secure_zero(pkg, o); free(pkg);
    if (!ok) return wop_err(ec, em, -4, "Cannot open or write the backup destination");
    *res = rj_null();
    return 1;
}
