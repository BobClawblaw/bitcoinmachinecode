/* bitcoind.S -- adapted from the verified arm-port (origin/arm-port
 * port/arm64/bitcoind.S) to Mach-O by adapt_armport.py, then hand-gated.
 * Exports: drain_txid_scratch, g_accept_version_hook, g_block_ctx_hook, g_cmpct_hook_blocktxn, g_cmpct_hook_cmpct, g_cmpct_hook_type, g_peer_sendcmpct, g_peer_version_len, g_peer_version_payload, g_peer_wants_addrv2, g_peer_wtxidrelay, g_sync_mp, ibd_txid_scratch, node_accept_handshake, node_drain, node_fetch_headers, node_handshake, node_ibd, node_ibd_blocks, node_ibd_blocks_s, node_ibd_blocks_x, node_ibd_headers, node_make_version, node_relay_flag, node_serve_block, node_serve_block_by_hash, node_services, node_sync, node_sync_multi, node_ua_buf, node_ua_len, sync_fail_code, sync_txid_scratch */
/* ============================================================================
 * bitcoind.S -- AArch64 (ARMv8-A) port of asm/bitcoind.asm
 * Node daemon orchestration: handshakes, headers-first sync/IBD, block serve,
 * per-peer drain loop. All network I/O via the ported bitcoin_net.S /
 * bitcoin_p2p.S / bitcoin_headers.S / bitcoin_store.S primitives and raw Linux
 * AArch64 syscalls (lseek=62 read=63).
 *
 * AAPCS64: SysV amd64 rdi..r9 -> x0..x5; extra args in x6,x7 then stack.
 *   _node_make_version(out=x0)                      -> len
 *   _node_handshake(fd=x0)                          -> 1/0
 *   _node_accept_handshake(fd=x0)                   -> 1/0
 *   _node_sync(x0..x5) -> b _node_sync_multi (tail)
 *   _node_sync_multi(fd,st,locator,count,buf,buflen,out_count=x6) -> 1/0
 *   _node_serve_block(st,height,out_buf,cap)        -> len/-1
 *   _node_serve_block_by_hash(st,hash32,out_buf,cap)-> len/-1
 *   _node_drain(fd,st,buf,buflen)                   -> #blocks/-1
 *   _node_fetch_headers(fd,locator,count,stop,out_buf,&cnt) -> 1/0
 *   _node_ibd_headers(fd,hst,locator32,page_buf,buflen)   -> total/-1
 *   _node_ibd_blocks(fd,st,hst,start_h,buf,buflen)        -> #blocks/-1
 *   _node_ibd_blocks_x(fd,st,hst,start,end,buf,buflen,scratch,scratch_cap) -> #/-1
 *   _node_ibd_blocks_s(fd,st,hst,lo_real,nloc,buf,buflen,scratch,scratch_cap) -> #/-1
 *   _node_ibd(fd,st,hst,buf,buflen)                 -> #blocks/-1
 *
 * Wire identity mirrors version.inc (the single source of truth): protocol
 * 70016, UA "/BitcoinMachineCode:0.0.1/" (len 24). Total version payload 110B.
 * ========================================================================== */

	.extern _p2p_write
	.extern _p2p_read
	.extern _p2p_getheaders
	.extern _p2p_getdata_block
	.extern _p2p_headers_count
	.extern _block_hash
	.extern _cons_verify
	.extern _store_append
	.extern _idxscan_append_locked
	.extern _store_get_at
	.extern _store_get_file_fd
	.extern _hst_append
	.extern _hst_get_at
	.extern _hst_count
	.extern _store_append_shared

	.text

	.equ SYNC_TXID_CAP, 80000

/* ============================================================================
 * .Lcmpeq(a=x0, b=x1, n=x2) -> x0 1/0. Leaf; clobbers x0..x5.
 * ========================================================================== */
.Lcmpeq:
	mov  x3, #0
1:	cmp  x3, x2
	b.hs 2f
	ldrb w4, [x0, x3]
	ldrb w5, [x1, x3]
	cmp  w4, w5
	b.ne 3f
	add  x3, x3, #1
	b    1b
2:	mov  x0, #1
	ret
3:	mov  x0, #0
	ret

/* ============================================================================
 * .Lcopy(dst=x0, src=x1, n=x2). Leaf; clobbers x3,x4.
 * ========================================================================== */
.Lcopy:
	mov  x3, #0
1:	cmp  x3, x2
	b.hs 2f
	ldrb w4, [x1, x3]
	strb w4, [x0, x3]
	add  x3, x3, #1
	b    1b
2:	ret

/* ============================================================================
 * _node_make_version(out=x0) -> len
 * ========================================================================== */
	.globl _node_make_version
_node_make_version:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	mov  x19, x0                     /* cursor base */
	/* protocol version 70016 = 0x11180 */
	movz w1, #0x1180
	movk w1, #0x1, lsl #16
	str  w1, [x19, #0]
	/* services -- _node_services is a plain u64 VALUE (x86: node_services dq 9;
	 * daemon/main.c ORs in NODE_P2P_V2/NODE_COMPACT_FILTERS directly on it).
	 * A first cut did a second ldr through it (pointer-style) -- C's write of
	 * the OR'd value then made that deref read address 0x809: SIGSEGV in the
	 * dl_catchup probe's node_handshake. Load the value, one level only. */
	adrp x2, _node_services@PAGE
	ldr  x2, [x2, _node_services@PAGEOFF]
	str  x2, [x19, #4]
	/* timestamp: the wall clock. x86 2026-09-09 (never ported): it was a
	 * fixed 1700000000, a November-2023 clock, on every version we sent --
	 * Core logs the offset and a peer's time-offset warning counts it. */
	mov  x0, #0
	bl   _time
	str  x0, [x19, #12]
	/* addr_recv[26] at +20: zeros then port at +44 (0x8d20 = bytes 20 8d) */
	mov  x4, x19
	add  x4, x4, #20
	mov  x5, #26
	mov  x0, x4
	mov  x1, x5
	/* zero 26 bytes */
	mov  w0, #0
1:	cmp  x5, #0
	b.eq 2f
	strb w0, [x4]
	add  x4, x4, #1
	sub  x5, x5, #1
	b    1b
2:	/* the port we listen on, big-endian, as the daemon set it from -port.
	 * x86 2026-09-09 (never ported): it was the constant 0x8d20 (8333). */
	adrp x6, _node_listen_port_be@PAGE
	ldrh w6, [x6, _node_listen_port_be@PAGEOFF]
	strh w6, [x19, #44]
	/* addr_from[26] at +46: zeros then port at +70 */
	mov  x4, x19
	add  x4, x4, #46
	mov  x5, #26
3:	cmp  x5, #0
	b.eq 4f
	strb w0, [x4]
	add  x4, x4, #1
	sub  x5, x5, #1
	b    3b
4:	strh w6, [x19, #70]
	/* nonce at +72: random per connection, as Core's. x86 2026-09-09 (never
	 * ported): it was the constant 0x1122334455667788 -- Core uses the nonce
	 * to detect a connection to itself, and one constant shared by every
	 * connection is the classic self-disconnect trap. arc4random_buf is
	 * Darwin's getrandom and cannot fail, so no fallback constant. */
	add  x0, x19, #72
	mov  x1, #8
	bl   _arc4random_buf
	/* user_agent varstr at +80: len byte + UA bytes. x86 2026-09-01 parity:
	 * the UA is read from _node_ua_buf/_node_ua_len at RUNTIME so daemon/main.c
	 * can append -uacomment (Core: "/Name:ver(c1; c2)/"). The buffer starts
	 * as the assembly string, so targets that never touch it keep the
	 * assembly-time identity. Max 255 bytes (one-byte varstr length). */
	adrp x8, _node_ua_len@PAGE
	ldr  x8, [x8, _node_ua_len@PAGEOFF]
	adrp x9, _node_ua_buf@PAGE
	add  x9, x9, _node_ua_buf@PAGEOFF
	strb w8, [x19, #80]
	add  x0, x19, #81                 /* dst = out+81 */
	mov  x1, x9                       /* src = _node_ua_buf */
	mov  x2, x8
	bl   .Lcopy
	/* start_height u32 then relay byte, CURSOR-RELATIVE (past the UA) */
	add  x1, x19, #81
	add  x1, x1, x8
	/* our tip, as the daemon set it before dialling. x86 2026-09-09 (never
	 * ported): it was 0 at 966k. */
	adrp x2, _node_start_height@PAGE
	ldr  w2, [x2, _node_start_height@PAGEOFF]
	str  w2, [x1], #4
	adrp x2, _node_relay_flag@PAGE
	ldrb w2, [x2, _node_relay_flag@PAGEOFF]
	strb w2, [x1]
	/* total length = 81 + ua_len + 5 -- derived, no hardcoded total */
	add  x0, x8, #86
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_handshake(fd=x0) -> 1/0
 * ========================================================================== */
	.globl _node_handshake
_node_handshake:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	sub  sp, sp, #704
	/* locals: ver_payload@0 (128), plen@144(4), cmd@160(12), payload@192(512)
	 * NET-13 (audit 2026-09-03): the payload cap was 256, so a version
	 * message of 257..512 bytes failed the WHOLE handshake (_p2p_read -2 ->
	 * .NHfail) -- Core allows a 256-byte UA alone, i.e. ~350-byte versions,
	 * so we silently refused those peers. 192+512=704, so this frame grew
	 * 432 -> 704 to hold the wider buffer (the x86 fills the gap to cmd
	 * instead: same cap, different frame shape). */
	mov  x19, x0                     /* fd */
	/* BIP155: per-handshake reset -- peer has not asked for addrv2 yet */
	adrp x10, _g_peer_wants_addrv2@PAGE
	add  x10, x10, _g_peer_wants_addrv2@PAGEOFF
	str  xzr, [x10]
	/* BIP339: nor sent wtxidrelay */
	adrp x10, _g_peer_wtxidrelay@PAGE
	add  x10, x10, _g_peer_wtxidrelay@PAGEOFF
	str  xzr, [x10]
	/* build + send version */
	mov  x0, sp
	bl   _node_make_version
	mov  x20, x0                     /* len */
	mov  x0, x19
	adrp x1, _version@PAGE
	add  x1, x1, _version@PAGEOFF
	mov  x2, #7
	mov  x3, sp
	mov  x4, x20
	bl   _p2p_write
	cmp  x0, #24
	b.lt .NHfail
	/* BIP339 wtxidrelay: sent with sendaddrv2 once the peer's version is in
	 * (below), as bitcoind.asm does since 2026-10-03; the relay announces by
	 * wtxid (MSG_WTX) to a peer that negotiated it. */
.LNHread:
	mov  x0, x19
	add  x1, sp, #160                /* cmd */
	add  x2, sp, #192                /* payload */
	mov  x3, #512                    /* NET-13: was 256 */
	add  x4, sp, #144                /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .NHfail
	/* is it "version"? */
	add  x0, sp, #160
	adrp x1, _version@PAGE
	add  x1, x1, _version@PAGEOFF
	mov  x2, #7
	bl   .Lcmpeq
	cbz  x0, .LNH_not_version
	/* capture peer payload (side-effect only). NET-13: the cap compare rose
	 * to 512 with the read cap; the saturation stays 256 exactly as the x86
	 * left it -- dead in practice (_p2p_read never reports plen > cap=512). */
	ldr  w0, [sp, #144]
	cmp  x0, #512
	b.ls 5f
	mov  x0, #256
5:	adrp x1, _g_peer_version_len@PAGE
	add  x1, x1, _g_peer_version_len@PAGEOFF
	str  x0, [x1]
	mov  x2, x0                        /* n = capped plen */
	adrp x1, _g_peer_version_payload@PAGE
	add  x1, x1, _g_peer_version_payload@PAGEOFF
	mov  x0, x1                        /* dst = payload */
	add  x1, sp, #192                  /* src */
	bl   .Lcopy
	/* BIP155 offer: if peer proto >= 70016, send sendaddrv2 (mirrors
	 * bitcoind.asm's post-version offer; withheld from older peers) */
	ldr  w10, [sp, #192]
	mov  w11, #0x1180
	movk w11, #0x0001, lsl #16
	cmp  w10, w11
	b.lt .LNH_av2_skip
	/* BIP339 wtxidrelay first, as Core orders them; same >= 70016 gate */
	mov  x0, x19
	adrp x1, _wtxidrelay@PAGE
	add  x1, x1, _wtxidrelay@PAGEOFF
	mov  x2, #10
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
	mov  x0, x19
	adrp x1, _sendaddrv2@PAGE
	add  x1, x1, _sendaddrv2@PAGEOFF
	mov  x2, #10
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
.LNH_av2_skip:
.LNH_not_version:
	/* is it "verack"? */
	add  x0, sp, #160
	adrp x1, _verack@PAGE
	add  x1, x1, _verack@PAGEOFF
	mov  x2, #6
	bl   .Lcmpeq
	cbnz x0, .LNH_send_verack
	/* is it "ping"? */
	add  x0, sp, #160
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNH_neg
	/* echo pong */
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	add  x3, sp, #192
	mov  x4, #8
	bl   _p2p_write
	b    .LNHread
.LNH_neg:
	/* Not ping: if it's one of the post-handshake negotiation messages Core
	 * sends (sendheaders/sendaddrv2/wtxidrelay/sendcmpct), ECHO it back 0-len,
	 * exactly as paribd.c connect_handshake does. Without the ack Core v31
	 * drops our block getdata (no block/notfound reply). */
	add  x0, sp, #160
	adrp x1, _sendheaders@PAGE
	add  x1, x1, _sendheaders@PAGEOFF
	mov  x2, #11
	bl   .Lcmpeq
	cbz  x0, 1f
	mov  x2, #11
	b    .LNH_echo
1:	add  x0, sp, #160
	adrp x1, _sendaddrv2@PAGE
	add  x1, x1, _sendaddrv2@PAGEOFF
	mov  x2, #10
	bl   .Lcmpeq
	cbz  x0, 2f
	/* BIP155: peer wants addrv2 from us -- remember it, DON'T echo */
	adrp x10, _g_peer_wants_addrv2@PAGE
	add  x10, x10, _g_peer_wants_addrv2@PAGEOFF
	mov  x11, #1
	str  x11, [x10]
	b    .LNHread
2:	add  x0, sp, #160
	adrp x1, _wtxidrelay@PAGE
	add  x1, x1, _wtxidrelay@PAGEOFF
	mov  x2, #10
	bl   .Lcmpeq
	cbz  x0, 3f
	/* BIP339 negotiated: remember it per leg, DON'T echo (ours went out
	 * with the version reply above) */
	adrp x10, _g_peer_wtxidrelay@PAGE
	add  x10, x10, _g_peer_wtxidrelay@PAGEOFF
	mov  x11, #1
	str  x11, [x10]
	b    .LNHread
3:	add  x0, sp, #160
	adrp x1, _sendcmpct@PAGE
	add  x1, x1, _sendcmpct@PAGEOFF
	mov  x2, #9
	bl   .Lcmpeq
	cbz  x0, .LNHread
	mov  x2, #9
.LNH_echo:
	/* echo the received cmd (0-len payload): _p2p_write(fd,&cmd[sp+160],len,0,0) */
	mov  x0, x19
	add  x1, sp, #160
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
	b    .LNHread
.LNH_send_verack:
	mov  x0, x19
	adrp x1, _verack@PAGE
	add  x1, x1, _verack@PAGEOFF
	mov  x2, #6
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
	mov  w0, #1
	b    .NHret
.NHfail:
	mov  w0, #0
.NHret:
	add  sp, sp, #704
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_accept_handshake(fd=x0) -> 1/0 (inbound/server role)
 * ========================================================================== */
	.globl _node_accept_handshake
_node_accept_handshake:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	sub  sp, sp, #1024
	/* cmd@0 (12), plen@16(4), ourver@32(128), recv@192(512)
	 * NET-13: recv cap was 256 -- 192+512=704 still fits the 1024 frame
	 * (x86 grew the same buffer at rbp-0x300 to 512). */
	mov  x19, x0                     /* fd */
	/* BIP155: per-handshake reset (see _node_handshake) */
	adrp x10, _g_peer_wants_addrv2@PAGE
	add  x10, x10, _g_peer_wants_addrv2@PAGEOFF
	str  xzr, [x10]
	adrp x10, _g_peer_wtxidrelay@PAGE      /* likewise (BIP339) */
	add  x10, x10, _g_peer_wtxidrelay@PAGEOFF
	str  xzr, [x10]
.LAHloop:
	mov  x0, x19
	add  x1, sp, #0                  /* cmd */
	add  x2, sp, #192                /* recv */
	mov  x3, #512                    /* NET-13: was 256 */
	add  x4, sp, #16                 /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .LAHfail
	add  x0, sp, #0
	adrp x1, _version@PAGE
	add  x1, x1, _version@PAGEOFF
	mov  x2, #7
	bl   .Lcmpeq
	cbnz x0, .LAH_got_version
	add  x0, sp, #0
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LAHloop
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	add  x3, sp, #192
	mov  x4, #8
	bl   _p2p_write
	b    .LAHloop
.LAH_got_version:
	ldr  w0, [sp, #16]
	cmp  x0, #512                    /* NET-13: cap compare rose with the cap */
	b.ls 6f
	mov  x0, #256                    /* saturation stays 256, x86 shape */
6:	adrp x1, _g_peer_version_len@PAGE
	add  x1, x1, _g_peer_version_len@PAGEOFF
	str  x0, [x1]
	mov  x2, x0                        /* n = capped plen */
	adrp x1, _g_peer_version_payload@PAGE
	add  x1, x1, _g_peer_version_payload@PAGEOFF
	mov  x0, x1                        /* dst = payload */
	add  x1, sp, #192                  /* src */
	bl   .Lcopy
	/* relay policy hook (C): decides fRelay for THIS peer from its version +
	 * permissions (x86 2026-09-01; main.c installs serve_on_peer_version). */
	adrp x9, _g_accept_version_hook@PAGE
	ldr  x9, [x9, _g_accept_version_hook@PAGEOFF]
	cbz  x9, .LAH_no_avh
	blr  x9
.LAH_no_avh:
	/* build + send our version reply */
	add  x0, sp, #32
	bl   _node_make_version
	mov  x20, x0
	mov  x0, x19
	adrp x1, _version@PAGE
	add  x1, x1, _version@PAGEOFF
	mov  x2, #7
	add  x3, sp, #32
	mov  x4, x20
	bl   _p2p_write
	cmp  x0, #24
	b.lt .LAHfail
	/* BIP339 wtxidrelay then BIP155 sendaddrv2 -- both before verack, gated
	 * on the peer's version >= 70016 (mirrors bitcoind.asm
	 * _node_accept_handshake since 2026-10-03) */
	ldr  w10, [sp, #192]
	mov  w11, #0x1180
	movk w11, #0x0001, lsl #16
	cmp  w10, w11
	b.lt .LAH_av2_skip
	mov  x0, x19
	adrp x1, _wtxidrelay@PAGE
	add  x1, x1, _wtxidrelay@PAGEOFF
	mov  x2, #10
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
	mov  x0, x19
	adrp x1, _sendaddrv2@PAGE
	add  x1, x1, _sendaddrv2@PAGEOFF
	mov  x2, #10
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
.LAH_av2_skip:
	/* send our verack */
	mov  x0, x19
	adrp x1, _verack@PAGE
	add  x1, x1, _verack@PAGEOFF
	mov  x2, #6
	mov  x3, #0
	mov  x4, #0
	bl   _p2p_write
.LAHread_verack:
	mov  x0, x19
	add  x1, sp, #0
	add  x2, sp, #192
	mov  x3, #512                    /* NET-13: the post-verack drain, same cap */
	add  x4, sp, #16
	bl   _p2p_read
	cmp  x0, #0
	b.le .LAHfail
	add  x0, sp, #0
	adrp x1, _verack@PAGE
	add  x1, x1, _verack@PAGEOFF
	mov  x2, #6
	bl   .Lcmpeq
	cbnz x0, .LAHok
	/* BIP155: peer wants addrv2 from us -- remember, keep waiting for verack */
	add  x0, sp, #0
	adrp x1, _sendaddrv2@PAGE
	add  x1, x1, _sendaddrv2@PAGEOFF
	mov  x2, #10
	bl   .Lcmpeq
	cbz  x0, .LAH_not_sendaddrv2
	adrp x10, _g_peer_wants_addrv2@PAGE
	add  x10, x10, _g_peer_wants_addrv2@PAGEOFF
	mov  x11, #1
	str  x11, [x10]
	b    .LAHread_verack
.LAH_not_sendaddrv2:
	/* "wtxidrelay"? BIP339 negotiated (ours went out before our verack) */
	add  x0, sp, #0
	adrp x1, _wtxidrelay@PAGE
	add  x1, x1, _wtxidrelay@PAGEOFF
	mov  x2, #11          /* with the NUL: names compare the terminator */
	bl   .Lcmpeq
	cbz  x0, .LAH_not_wtxidrelay
	adrp x10, _g_peer_wtxidrelay@PAGE
	add  x10, x10, _g_peer_wtxidrelay@PAGEOFF
	mov  x11, #1
	str  x11, [x10]
	b    .LAHread_verack
.LAH_not_wtxidrelay:
	add  x0, sp, #0
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LAHread_verack
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	add  x3, sp, #192
	mov  x4, #8
	bl   _p2p_write
	b    .LAHread_verack
.LAHok:
	mov  w0, #1
	b    .LAHret
.LAHfail:
	mov  w0, #0
.LAHret:
	add  sp, sp, #1024
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_sync(fd, st, locator, buf, buflen, out_count) -> tail-call _node_sync_multi
 * ========================================================================== */
	.globl _node_sync
_node_sync:
	/* x0=fd x1=st x2=locator x3=buf x4=buflen x5=out_count
	   _node_sync_multi: x0=fd x1=st x2=locator x3=loc_count x4=buf x5=buflen x6=out_count */
	mov  x6, x5
	mov  x5, x4
	mov  x4, x3
	mov  x3, #1
	b    _node_sync_multi

/* ============================================================================
 * _node_sync_multi(fd, st, locator, loc_count, buf, buflen, out_count) -> 1/0
 * ========================================================================== */
	.globl _node_sync_multi
_node_sync_multi:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	stp  x25, x26, [sp, #-16]!
	sub  sp, sp, #4096
	/* locals: buflen@8, out_count@16, hcount@24(dw), hcount_real@28,
	   plen@32(dw), varint@36(dw), getdata_len@40(dw), loop_i@44(dw),
	   loc_count@48(qw), hdr_retry@56(dw), blk_retry@60(dw),
	   stop[32]@64, cmd[12]@96, blockhash[32]@128, getdata[40]@176,
	   prehash[64*32]@224, getheaders[1061]@2304, cmpct flags@3376/3380,
	   unrequested-block count@3384(dw), its hash[32]@3392 (P2P-1) */
	mov  x19, x0                     /* fd */
	mov  x20, x1                     /* st */
	mov  x21, x2                     /* locator */
	mov  x22, x4                     /* buf */
	str  x5, [sp, #8]                /* buflen */
	str  x6, [sp, #16]               /* out_count ptr */
	/* clamp loc_count to [1,32] */
	mov  x9, x3
	cmp  x9, #1
	b.ge 7f
	mov  x9, #1
7:	cmp  x9, #32
	b.le 8f
	mov  x9, #32
8:	str  x9, [sp, #48]               /* loc_count */
	ldr  x10, [sp, #16]
	str  xzr, [x10]                  /* *out_count = 0 */
	str  wzr, [sp, #44]              /* loop_i = 0 */
	/* zero stop[32] */
	add  x0, sp, #64
	mov  x1, #0
	mov  x2, #32
9:	cmp  x2, #0
	b.eq 10f
	strb w1, [x0]
	add  x0, x0, #1
	sub  x2, x2, #1
	b    9b
10:
.LNS_sync_loop:
	/* ---- request headers ---- */
	add  x0, sp, #2304               /* getheaders payload out */
	mov  x1, x21                     /* locator */
	ldr  w2, [sp, #48]               /* loc_count */
	add  x3, sp, #64                 /* stop */
	bl   _p2p_getheaders
	cmp  x0, #0
	b.gt 11f
	mov  w1, #1
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
11:	mov  x4, x0                     /* plen */
	mov  x0, x19
	adrp x1, _getheaders@PAGE
	add  x1, x1, _getheaders@PAGEOFF
	mov  x2, #10
	add  x3, sp, #2304
	bl   _p2p_write
	cmp  x0, #24
	b.ge 12f
	mov  w1, #2
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
12:	mov  w0, #0
	str  w0, [sp, #56]               /* hdr_retry = 0 */
.LNShdr_drain:
	mov  x0, x19
	add  x1, sp, #96                 /* cmd */
	mov  x2, x22                     /* buf */
	ldr  w3, [sp, #8]                /* cap = buflen */
	add  x4, sp, #32                 /* plen */
	bl   _p2p_read
	cmp  x0, #-1
	b.ne .LNShdr_not_timeout
	ldr  w1, [sp, #56]
	add  w1, w1, #1
	str  w1, [sp, #56]
	cmp  w1, #8
	b.lo .LNShdr_drain
	mov  w1, #3
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
.LNShdr_not_timeout:
	cmp  x0, #0
	b.gt 13f
	mov  w1, #4
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
13:	add  x0, sp, #96
	adrp x1, _headers@PAGE
	add  x1, x1, _headers@PAGEOFF
	mov  x2, #7
	bl   .Lcmpeq
	cbnz x0, .LNS_have_headers
	/* not headers: pong if ping else re-read */
	add  x0, sp, #96
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNShdr_drain
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNShdr_drain
.LNS_have_headers:
	mov  x0, x22                     /* buf */
	ldr  w1, [sp, #32]               /* plen */
	bl   _p2p_headers_count
	str  w0, [sp, #24]               /* hcount */
	str  w0, [sp, #28]               /* hcount_real */
	cmp  w0, #0
	b.le .LNS_done                   /* H-09: reject -1 (malformed) as well as 0 */
	/* varint = plen - hcount_real*81 */
	ldr  w1, [sp, #28]
	mov  w9, w1
	mov  x10, #81
	mul  x9, x9, x10
	ldr  w11, [sp, #32]
	sub  x11, x11, x9
	str  w11, [sp, #36]              /* varint */
	/* clamp hcount to 64 */
	ldr  w0, [sp, #24]
	cmp  w0, #64
	b.ls 14f
	mov  w0, #64
	str  w0, [sp, #24]
14:	str  wzr, [sp, #44]             /* loop_i = 0 */
.LNS_prehash:
	ldr  w0, [sp, #44]
	ldr  w1, [sp, #24]
	cmp  w0, w1
	b.hs .LNS_prehash_done
	/* src = buf + varint + i*81 ; _block_hash(dst@prehash+i*32, src) */
	ldr  w2, [sp, #36]               /* varint */
	mov  w9, w0
	mov  x10, #81
	mul  x9, x9, x10
	add  x9, x9, x2
	add  x9, x9, x22                 /* src */
	mov  w10, w0
	mov  x11, #32
	mul  x10, x10, x11
	add  x10, x10, #224
	add  x0, sp, x10                 /* dst */
	mov  x1, x9
	bl   _block_hash
	ldr  w1, [sp, #44]
	add  w1, w1, #1
	str  w1, [sp, #44]
	b    .LNS_prehash
.LNS_prehash_done:
	str  wzr, [sp, #44]
.LNS_header_loop:
	ldr  w0, [sp, #44]
	ldr  w1, [sp, #24]
	cmp  w0, w1
	b.hs .LNS_sync_loop_next
	/* copy prehash+i*32 -> blockhash@128 (32 bytes) */
	mov  w9, w0
	mov  x10, #32
	mul  x9, x9, x10
	add  x9, x9, #224
	add  x0, sp, #128
	add  x1, sp, x9
	mov  x2, #32
	bl   .Lcopy
	/* 2026-09-25, x86 74ee984e (2026-09-09), never ported: one request per
	 * block across the legs -- ask the daemon (block_fetch_gate) whether
	 * to fetch this hash. 0 = already stored or another leg holds it: this
	 * pass ends with what it has (ok=1), as x86's `jz .done`. Without it a
	 * header naming a stored block (a sibling leg landed it; a new leg's
	 * getheaders-from-pprev reply) was fetched again and failed the append
	 * (where=9/10), costing the leg a strike. */
	adrp x9, _g_block_fetch_hook@PAGE
	ldr  x9, [x9, _g_block_fetch_hook@PAGEOFF]
	cbz  x9, 17f
	add  x0, sp, #128                /* blockhash */
	blr  x9
	cbz  x0, .LNS_done
17:
	/* getdata build */
	add  x0, sp, #176                /* getdata */
	add  x1, sp, #128                /* blockhash */
	bl   _p2p_getdata_block
	str  w0, [sp, #40]               /* getdata_len */
	/* CC-2 (x86 2026-09-09, never ported): MSG_CMPCT_BLOCK when this leg's
	 * peer sent sendcmpct, else the MSG_WITNESS_BLOCK p2p_getdata_block
	 * wrote -- the type is the u32 at getdata+1. */
	adrp x9, _g_cmpct_hook_type@PAGE
	ldr  x9, [x9, _g_cmpct_hook_type@PAGEOFF]
	cbz  x9, 18f
	adrp x0, _g_peer_sendcmpct@PAGE
	ldr  x0, [x0, _g_peer_sendcmpct@PAGEOFF]
	blr  x9
	str  w0, [sp, #177]              /* unaligned u32 store: fine on normal memory */
18:	ldr  w4, [sp, #40]               /* getdata_len (the hook clobbered x4) */
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #176
	bl   _p2p_write
	cmp  x0, #24
	b.ge 15f
	mov  w1, #5
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
15:	mov  w0, #0
	str  w0, [sp, #60]               /* blk_retry = 0 */
	str  wzr, [sp, #3376]            /* this block not assembled from a compact block (yet) */
	str  wzr, [sp, #3380]            /* no full-block fallback sent for it (yet) */
	str  wzr, [sp, #3384]            /* P2P-1: `block` replies that were not the block requested */
.LNSblk_drain:
	mov  x0, x19
	add  x1, sp, #96                 /* cmd */
	mov  x2, x22
	ldr  w3, [sp, #8]
	add  x4, sp, #32
	bl   _p2p_read
	cmp  x0, #-1
	b.ne .LNSblk_not_timeout
	ldr  w1, [sp, #60]
	add  w1, w1, #1
	str  w1, [sp, #60]
	cmp  w1, #20
	b.lo .LNSblk_drain
	mov  w1, #6
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
.LNSblk_not_timeout:
	cmp  x0, #0
	b.gt 16f
	mov  w1, #7
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
16:	add  x0, sp, #96
	adrp x1, _block@PAGE
	add  x1, x1, _block@PAGEOFF
	mov  x2, #6                      /* "block" AND its NUL: 5 bytes matched "blocktxn" (x86 2026-09-09) */
	bl   .Lcmpeq
	cbnz x0, .LNS_have_block
	/* CC-2: a compact block for the block we asked for.
	 * cmpct_recv_cmpctblock(fd, mp, payload, plen, out, cap, want_hash):
	 *   > 0 the full block is in buf (in place) -> validate it
	 *   0   getblocktxn or a full getdata was sent -> keep draining
	 *   -1  not ours / disabled -> ignore */
	add  x0, sp, #96
	adrp x1, _cmpctblock@PAGE
	add  x1, x1, _cmpctblock@PAGEOFF
	mov  x2, #11
	bl   .Lcmpeq
	cbz  x0, 19f
	adrp x9, _g_cmpct_hook_cmpct@PAGE
	ldr  x9, [x9, _g_cmpct_hook_cmpct@PAGEOFF]
	cbz  x9, .LNSblk_drain           /* receive not installed: ignore, as before */
	mov  x0, x19                     /* fd */
	adrp x1, _g_sync_mp@PAGE
	ldr  x1, [x1, _g_sync_mp@PAGEOFF]
	mov  x2, x22                     /* payload */
	ldr  w3, [sp, #32]               /* plen */
	mov  x4, x22                     /* out (in place) */
	ldr  x5, [sp, #8]                /* cap = buflen */
	add  x6, sp, #128                /* the hash we asked for */
	blr  x9
	cmn  x0, #2                      /* P2P-3: CMPCT_INVALID, Core's READ_STATUS_INVALID */
	b.ne 24f
	mov  w1, #14                     /* bogus compact-block indexes: the peer is scored */
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
24:	cmp  x0, #0
	b.le .LNSblk_drain
	str  w0, [sp, #32]               /* plen = the assembled block */
	mov  w1, #1
	str  w1, [sp, #3376]             /* from a compact block: a verification failure falls back */
	b    .LNS_have_block
19:	add  x0, sp, #96
	adrp x1, _blocktxn@PAGE
	add  x1, x1, _blocktxn@PAGEOFF
	mov  x2, #9
	bl   .Lcmpeq
	cbz  x0, 20f
	adrp x9, _g_cmpct_hook_blocktxn@PAGE
	ldr  x9, [x9, _g_cmpct_hook_blocktxn@PAGEOFF]
	cbz  x9, .LNSblk_drain
	mov  x0, x19                     /* cmpct_recv_blocktxn(fd, pl, plen, out, cap, want) */
	mov  x1, x22
	ldr  w2, [sp, #32]
	mov  x3, x22
	ldr  x4, [sp, #8]
	add  x5, sp, #128                /* P2P-1: the block this pass asked for */
	blr  x9
	cmp  x0, #0
	b.le .LNSblk_drain
	str  w0, [sp, #32]
	mov  w1, #1
	str  w1, [sp, #3376]
	b    .LNS_have_block
20:	add  x0, sp, #96
	adrp x1, _sendcmpct@PAGE
	add  x1, x1, _sendcmpct@PAGEOFF
	mov  x2, #10
	bl   .Lcmpeq
	cbz  x0, 21f
	mov  x9, #1
	adrp x10, _g_peer_sendcmpct@PAGE
	str  x9, [x10, _g_peer_sendcmpct@PAGEOFF]
	b    .LNSblk_drain
21:	add  x0, sp, #96
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNSblk_drain
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNSblk_drain
.LNS_have_block:
	/* ---- P2P-1 (audit 2026-10-23): is this the block we asked for? ----
	 * blockhash@128 is the hash of the header the peer's own `headers`
	 * reply named, and the block is filed under it below. Until this check
	 * whatever `block` came back was stored under it (idxscan_append_locked
	 * asks only that the body extend our tip; cons_verify checks PoW against
	 * the body's OWN nBits), and the applier, which compares the two,
	 * stopped at that height for good. A `block` that is not the one asked
	 * for is passed over like any unrelated message; 16 of them end the
	 * pass (where=11). Too short to hold a header: a bad block (where=8). */
	ldr  w9, [sp, #32]
	cmp  w9, #81
	b.lo .LNS_fail8
	add  x0, sp, #3392
	mov  x1, x22
	bl   _block_hash
	add  x13, sp, #3392
	ldp  x9, x10, [x13]
	ldp  x11, x12, [sp, #128]
	cmp  x9, x11
	ccmp x10, x12, #0, eq
	ldp  x9, x10, [x13, #16]
	ldp  x11, x12, [sp, #144]
	ccmp x9, x11, #0, eq
	ccmp x10, x12, #0, eq
	b.eq 25f
	str  wzr, [sp, #3376]            /* whatever path assembled it, it is not ours */
	ldr  w1, [sp, #3384]
	add  w1, w1, #1
	str  w1, [sp, #3384]
	cmp  w1, #16
	b.lo .LNSblk_drain
	mov  w1, #11
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
25:	/* ---- P2P-1: Core's header acceptance before any of the body's work.
	 * g_block_ctx_hook(st, hdr80) -> 1 accept, else the fail code: 12 a
	 * header Core refuses as invalid (the peer is scored), 13 refused but
	 * not the peer's fault (time-too-new). NULL (hermetic suites) skips. */
	adrp x9, _g_block_ctx_hook@PAGE
	ldr  x9, [x9, _g_block_ctx_hook@PAGEOFF]
	cbz  x9, 26f
	mov  x0, x20                     /* st */
	mov  x1, x22                     /* the block's header */
	blr  x9
	cmp  w0, #1
	b.eq 26f
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w0, [x2]
	b    .NSfail
26:
	/* validate */
	mov  x0, x22
	ldr  w1, [sp, #32]               /* plen */
	adrp x2, _sync_txid_scratch@PAGE
	add  x2, x2, _sync_txid_scratch@PAGEOFF
	movz x3, #0x3880
	movk x3, #0x1, lsl #16
	bl   _cons_verify
	cbnz w0, 22f
	/* x86 2026-09-09: a block ASSEMBLED FROM A COMPACT BLOCK that fails
	 * verification is re-requested in full, once, and the drain continues
	 * -- Core's PartiallyDownloadedBlock fallback. */
	ldr  w1, [sp, #3376]
	cbz  w1, .LNS_fail8
	ldr  w1, [sp, #3380]
	cbnz w1, .LNS_fail8              /* the full block failed too: genuinely bad */
	mov  w1, #1
	str  w1, [sp, #3380]
	str  wzr, [sp, #3376]
	add  x0, sp, #176
	add  x1, sp, #128
	bl   _p2p_getdata_block          /* MSG_WITNESS_BLOCK: the full block */
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #176
	bl   _p2p_write
	cmp  x0, #24
	b.lt .LNS_fail8
	adrp x9, _g_cmpct_hook_fallback@PAGE
	ldr  x9, [x9, _g_cmpct_hook_fallback@PAGEOFF]
	cbz  x9, 23f
	blr  x9                          /* cmpct_recv_note_fallback: the stats line */
23:	str  wzr, [sp, #60]              /* a fresh block-drain patience for the full block */
	b    .LNSblk_drain
22:
	/* store */
	mov  x0, x20
	add  x1, sp, #128                /* blockhash */
	mov  x2, x22
	ldr  w3, [sp, #32]
	bl   _idxscan_append_locked
	cmp  x0, #-1
	b.eq .LNS_fail9
	cmp  x0, #-2
	b.eq .LNS_fail10
	/* locator = stored block hash ; loc_count = 1 ; *out_count++ */
	mov  x0, x21                     /* locator */
	add  x1, sp, #128
	mov  x2, #32
	bl   .Lcopy
	mov  x9, #1
	str  x9, [sp, #48]
	ldr  x10, [sp, #16]
	ldr  x11, [x10]
	add  x11, x11, #1
	str  x11, [x10]
	ldr  w1, [sp, #44]
	add  w1, w1, #1
	str  w1, [sp, #44]
	b    .LNS_header_loop
.LNS_fail8:
	mov  w1, #8
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
.LNS_fail9:
	mov  w1, #9
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .NSfail
.LNS_fail10:
	/* -2: not tip-linked -- a sibling leg stored this block first, or the
	 * peer served a stale one. x86 2026-09-09 (never ported): the pass ends
	 * WELL; the code stays set for the log and the next rotation rebuilds
	 * the locator from the true tip. Failing here closed legs as
	 * "sync-failed-3x ... where=10" for another leg's success. */
	mov  w1, #10
	adrp x2, _sync_fail_code@PAGE
	add  x2, x2, _sync_fail_code@PAGEOFF
	str  w1, [x2]
	b    .LNS_done
.LNS_sync_loop_next:
	b    .LNS_sync_loop
.LNS_done:
	mov  w0, #1
	b    .NSret
.NSfail:
	mov  w0, #0
.NSret:
	add  sp, sp, #4096
	ldp  x25, x26, [sp], #16
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_serve_block(st, height, out_buf, cap) -> len / -1
 * ========================================================================== */
	.globl _node_serve_block
_node_serve_block:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	sub  sp, sp, #80
	mov  x19, x0                     /* st */
	mov  x20, x2                     /* out_buf */
	mov  x21, x3                     /* cap */
	/* meta[24]@sp ; saved pos@48 size@56 */
	/* _store_get_at(st, height, &meta) */
	mov  x4, x0
	mov  x5, x1
	mov  x0, x19
	mov  x1, x5                      /* height */
	add  x2, sp, #0                  /* meta */
	bl   _store_get_at
	cmp  x0, #1
	b.ne .SBfail
	ldr  x23, [sp, #0]               /* data_pos */
	ldr  x24, [sp, #8]               /* data_size */
	ldr  w22, [sp, #16]              /* file_no */
	cmp  x24, x21                    /* size > cap ? */
	b.hi .SBfail
	/* _store_get_file_fd(st, file_no) -> fd */
	mov  x0, x19
	mov  x1, x22
	bl   _store_get_file_fd
	cmp  x0, #0
	b.lt .SBfail
	str  x0, [sp, #64]               /* fd: the lseek svc overwrites x0 with its
	                                  * return, and x1 becomes the OFFSET arg --
	                                  * the fd can only live on the stack across
	                                  * the syscall (x86 keeps it in callee-saved
	                                  * rbx; every x19-x24 here is already in
	                                  * use). Keeping it in x1 made read() get
	                                  * called with the offset as its fd. */
	/* lseek(fd, pos+8, SEEK_SET) -- fd is already in x0 */
	add  x1, x23, #8
	mov  x2, #0
	mov x16, #199
	svc #0x80
	b.cs .SBfail
	/* read(fd, out_buf, size) */
	ldr  x0, [sp, #64]
	mov  x1, x20
	mov  x2, x24
	mov x16, #3
	svc #0x80
	cmp  x0, x24
	b.ne .SBfail
	mov  x0, x24
	b    .SBret
.SBfail:
	movn x0, #0                      /* -1 */
.SBret:
	add  sp, sp, #80
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_serve_block_by_hash(st, hash32, out_buf, cap) -> len / -1
 * ========================================================================== */
	.globl _node_serve_block_by_hash
_node_serve_block_by_hash:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	sub  sp, sp, #96
	mov  x19, x0                     /* st */
	mov  x20, x1                     /* hash32 */
	mov  x21, x2                     /* out_buf */
	mov  x22, x3                     /* cap */
	/* tip = *(int*)(st+24) */
	ldr  w23, [x19, #24]
	cmp  w23, #0
	b.lt .SBHnomatch
	/* loop index i (x24) from 0..tip */
	mov  x24, #0
.LSBHloop:
	cmp  x24, x23
	b.hi .SBHnomatch
	mov  x0, x19
	mov  x1, x24
	mov  x2, x21
	mov  x3, x22
	bl   _node_serve_block
	cmp  x0, #0
	b.le .LSBHnext
	/* _block_hash(hashbuf@32, out_buf) */
	add  x0, sp, #32
	mov  x1, x21
	bl   _block_hash
	/* compare hashbuf vs hash32 (32) */
	add  x0, sp, #32
	mov  x1, x20
	mov  x2, #32
	bl   .Lcmpeq
	cbnz x0, .LSBHmatched
.LSBHnext:
	add  x24, x24, #1
	b    .LSBHloop
.LSBHmatched:
	mov  x0, x19
	mov  x1, x24
	mov  x2, x21
	mov  x3, x22
	bl   _node_serve_block
	cmp  x0, #0
	b.le .SBHnomatch
	b    .SBHret
.SBHnomatch:
	movn x0, #0
.SBHret:
	add  sp, sp, #96
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_drain(fd, st, buf, buflen) -> #blocks stored or -1
 * ========================================================================== */
	.globl _node_drain
_node_drain:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	sub  sp, sp, #320
	/* buflen@0(dw), plen@4(dw), idx@8(dw), cmd@16(12), getdata@32(37),
	   blockhash@80(32) */
	mov  x19, x0                     /* fd */
	mov  x20, x1                     /* st */
	mov  x21, x2                     /* buf */
	str  w3, [sp, #0]                /* buflen */
	mov  x23, #0                     /* block count */
.LND_drain_loop:
	mov  x0, x19
	add  x1, sp, #16                 /* cmd */
	mov  x2, x21
	ldr  w3, [sp, #0]
	add  x4, sp, #4                  /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .LND_done
	add  x0, sp, #16
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LND_not_ping
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x21
	mov  x4, #8
	bl   _p2p_write
	b    .LND_drain_loop
.LND_not_ping:
	add  x0, sp, #16
	adrp x1, _inv@PAGE
	add  x1, x1, _inv@PAGEOFF
	mov  x2, #3
	bl   .Lcmpeq
	cbz  x0, .LND_drain_loop
	/* inv: count = payload[0] ; items at buf+1 step 36 */
	ldr  w0, [sp, #4]                /* plen */
	cmp  w0, #5
	b.lt .LND_drain_loop
	ldrb w15, [x21]                  /* item count */
	mov  w24, w15
	cmp  w24, #1
	b.lo .LND_drain_loop
	str  wzr, [sp, #8]               /* idx = 0 */
.LND_inv_loop:
	ldr  w0, [sp, #8]
	cmp  w0, w24
	b.hs .LND_drain_loop
	/* item ptr = buf + 1 + idx*36 */
	mov  x9, x21
	add  x9, x9, #1
	mov  w10, w0
	mov  x11, #36
	mul  x10, x10, x11
	add  x9, x9, x10                  /* item */
	ldr  w1, [x9]                     /* type */
	cmp  w1, #2                       /* MSG_BLOCK */
	b.ne .LND_inv_next
	/* build getdata for hash at item+4 */
	add  x0, sp, #32
	add  x1, x9, #4
	bl   _p2p_getdata_block
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #32
	bl   _p2p_write
	/* receive `block` into buf */
	mov  x0, x19
	add  x1, sp, #16
	mov  x2, x21
	ldr  w3, [sp, #0]
	add  x4, sp, #4
	bl   _p2p_read
	cmp  x0, #0
	b.le .LND_inv_next
	add  x0, sp, #16
	adrp x1, _block@PAGE
	add  x1, x1, _block@PAGEOFF
	mov  x2, #5
	bl   .Lcmpeq
	cbz  x0, .LND_inv_next
	/* validate */
	mov  x0, x21
	ldr  w1, [sp, #4]
	adrp x2, _drain_txid_scratch@PAGE
	add  x2, x2, _drain_txid_scratch@PAGEOFF
	movz x3, #0x3880
	movk x3, #0x1, lsl #16
	bl   _cons_verify
	cbz  w0, .LND_inv_next
	/* _block_hash(blockhash@80, buf) */
	add  x0, sp, #80
	mov  x1, x21
	bl   _block_hash
	/* _store_append(st, blockhash, buf, plen) */
	mov  x0, x20
	add  x1, sp, #80
	mov  x2, x21
	ldr  w3, [sp, #4]
	bl   _store_append
	cmp  x0, #-1
	b.eq .LND_inv_next
	add  x23, x23, #1                /* block stored */
.LND_inv_next:
	ldr  w1, [sp, #8]
	add  w1, w1, #1
	str  w1, [sp, #8]
	b    .LND_inv_loop
.LND_done:
	mov  x0, x23
	add  sp, sp, #320
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_fetch_headers(fd, locator32, count, stop32, out_buf, &out_count) -> 1/0
 * ========================================================================== */
	.globl _node_fetch_headers
_node_fetch_headers:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	sub  sp, sp, #1200
	/* CRIT-04: locator@0, count@8(dw), stop@16, out_buf@24, out_count@32,
	   budget@40(qw), cmd@48(12), plen@64(4), getheaders@80(1061, up to 32 hashes) */
	mov  x19, x0                     /* fd */
	str  x1, [sp, #0]                /* locator32 */
	cmp  w2, #32
	b.ls 1f
	mov  w2, #32
1:	str  w2, [sp, #8]                /* count (clamped <= 32) */
	str  x3, [sp, #16]               /* stop32 */
	mov  x22, x4                     /* out_buf */
	mov  x23, x5                     /* out_count */
	/* build + send getheaders */
	add  x0, sp, #80
	ldr  x1, [sp, #0]
	ldr  w2, [sp, #8]
	ldr  x3, [sp, #16]
	bl   _p2p_getheaders
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getheaders@PAGE
	add  x1, x1, _getheaders@PAGEOFF
	mov  x2, #10
	add  x3, sp, #80
	bl   _p2p_write
	cmp  x0, #24
	b.lt .NFHfail
	mov  x9, #64
	str  x9, [sp, #40]               /* budget */
.LNFHdo_read:
	ldr  x9, [sp, #40]
	sub  x9, x9, #1
	str  x9, [sp, #40]
	cmp  x9, #0
	b.lt .NFHfail
	mov  x0, x19
	add  x1, sp, #48                 /* cmd */
	mov  x2, x22                     /* out_buf */
	movz x3, #0x8480
	movk x3, #0x1e, lsl #16
                /* cap */
	add  x4, sp, #64                 /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .NFHfail
	add  x0, sp, #48
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNFH_not_ping
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNFHdo_read
.LNFH_not_ping:
	add  x0, sp, #48
	adrp x1, _headers@PAGE
	add  x1, x1, _headers@PAGEOFF
	mov  x2, #7
	bl   .Lcmpeq
	cbz  x0, .LNFHdo_read
	/* got headers: report count */
	mov  x0, x22
	ldr  w1, [sp, #64]
	bl   _p2p_headers_count
	cmp  x0, #0
	b.lt .NFHfail
	str  x0, [x23]
	mov  w0, #1
	b    .NFHret
.NFHfail:
	mov  w0, #0
.NFHret:
	add  sp, sp, #1200
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_ibd_headers(fd, hst, locator32, page_buf, buflen) -> total / -1
 * ========================================================================== */
	.globl _node_ibd_headers
_node_ibd_headers:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	stp  x25, x26, [sp, #-16]!
	sub  sp, sp, #192
	/* last_hash@0(32), hout@32(32), pgcount@64(qw), entoff@72(qw),
	   total@80(qw), i@88(qw), pages@96(qw), stop[32]@104 */
	mov  x19, x0                     /* fd */
	mov  x20, x1                     /* hst */
	mov  x21, x2                     /* locator32 */
	mov  x22, x3                     /* page_buf */
	mov  x23, x4                     /* buflen */
	str  xzr, [sp, #80]              /* total = 0 */
	str  xzr, [sp, #64]              /* pgcount = 0 */
	str  xzr, [sp, #96]              /* pages = 0 */
	/* zero stop[32] and last_hash seed */
	add  x0, sp, #104
	mov  x1, #0
	mov  x2, #32
17:	cmp  x2, #0
	b.eq 18f
	strb w1, [x0]
	add  x0, x0, #1
	sub  x2, x2, #1
	b    17b
18:	/* last_hash = locator (32) */
	add  x0, sp, #0
	mov  x1, x21
	mov  x2, #32
	bl   .Lcopy
.LNIH_page_loop:
	ldr  x9, [sp, #96]
	add  x9, x9, #1
	str  x9, [sp, #96]               /* pages++ */
	cmp  x9, #4096
	b.gt .LNIH_done
	/* _node_fetch_headers(fd, locator, 1, stop, page_buf, &pgcount) */
	mov  x0, x19
	mov  x1, x21
	mov  w2, #1
	add  x3, sp, #104                /* stop */
	mov  x4, x22
	add  x5, sp, #64                  /* &pgcount */
	bl   _node_fetch_headers
	cbz  w0, .LNIH_done
	ldr  x9, [sp, #64]
	cbz  x9, .LNIH_done
	str  xzr, [sp, #88]              /* i = 0 */
	/* entoff from count varint */
	ldrb w0, [x22]
	mov  x9, #1
	str  x9, [sp, #72]
	cmp  w0, #0xfd
	b.eq 19f
	cmp  w0, #0xfe
	b.eq 20f
	cmp  w0, #0xff
	b.eq 21f
	b    22f
19:	mov  x9, #3
	str  x9, [sp, #72]
	b    22f
20:	mov  x9, #5
	str  x9, [sp, #72]
	b    22f
21:	mov  x9, #9
	str  x9, [sp, #72]
22:
.LNIH_entry_loop:
	ldr  x0, [sp, #88]
	ldr  x1, [sp, #64]
	cmp  x0, x1
	b.hs .LNIH_page_done
	/* hdr = page_buf + entoff + i*81 */
	ldr  x1, [sp, #72]
	mov  x2, #81
	mul  x2, x0, x2
	add  x1, x1, x2
	add  x1, x1, x22                  /* hdr */
	mov  x24, x1                      /* hdr (callee-saved across _block_hash) */
	/* continuity unless total==0 && i==0 */
	ldr  x3, [sp, #80]
	cbnz x3, .LNIH_do_cont
	ldr  x3, [sp, #88]
	cbz  x3, .LNIH_skip_cont
.LNIH_do_cont:
	add  x0, x24, #4
	add  x1, sp, #0                   /* last_hash */
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIH_fail
.LNIH_skip_cont:
	/* _block_hash(hout@32, hdr) */
	add  x0, sp, #32
	mov  x1, x24
	bl   _block_hash
	/* _hst_append(hst, hdr, hout) */
	mov  x0, x20
	mov  x1, x24
	add  x2, sp, #32
	bl   _hst_append
	cmp  x0, #0
	b.lt .LNIH_fail
	ldr  x9, [sp, #80]
	add  x9, x9, #1
	str  x9, [sp, #80]               /* total++ */
	/* last_hash = hout */
	add  x0, sp, #0
	add  x1, sp, #32
	mov  x2, #32
	bl   .Lcopy
	ldr  x9, [sp, #88]
	add  x9, x9, #1
	str  x9, [sp, #88]               /* i++ */
	b    .LNIH_entry_loop
.LNIH_page_done:
	/* locator = last_hash */
	mov  x0, x21
	add  x1, sp, #0
	mov  x2, #32
	bl   .Lcopy
	/* short page (<2000) -> tip */
	ldr  x9, [sp, #64]
	cmp  x9, #2000
	b.lt .LNIH_done
	b    .LNIH_page_loop
.LNIH_done:
	ldr  x0, [sp, #80]
	b    .LNIH_ret
.LNIH_fail:
	movn x0, #0
.LNIH_ret:
	add  sp, sp, #192
	ldp  x25, x26, [sp], #16
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_ibd_blocks(fd, st, hst, start_h, buf, buflen) -> #blocks / -1
 * ========================================================================== */
	.globl _node_ibd_blocks
_node_ibd_blocks:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	stp  x25, x26, [sp, #-16]!
	sub  sp, sp, #832
	/* hst@0, i@8(qw), count@16(qw), total@24(qw), plen@32(dw),
	   cmd@36(12), getdata@48(37), blockhash@96(32), rec[112]@128 */
	mov  x19, x0                     /* fd */
	mov  x20, x1                     /* st */
	str  x2, [sp, #0]                /* hst */
	str  x3, [sp, #8]                /* i = start_h */
	mov  x22, x4                     /* buf */
	mov  x23, x5                     /* buflen */
	str  xzr, [sp, #24]              /* total = 0 */
	/* count = _hst_count(hst) */
	ldr  x0, [sp, #0]
	bl   _hst_count
	str  x0, [sp, #16]               /* count */
.LNIB_block_loop:
	ldr  x0, [sp, #8]
	ldr  x1, [sp, #16]
	cmp  x0, x1
	b.hs .LNIB_done
	/* _hst_get_at(hst, i, rec@128) */
	ldr  x0, [sp, #0]
	mov  x1, x0                      /* reload hst */
	ldr  x1, [sp, #8]
	add  x2, sp, #128
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIB_fail
	/* getdata(_block_hash = rec+80) */
	add  x0, sp, #48
	add  x1, sp, #208                /* rec+80 */
	bl   _p2p_getdata_block
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #48
	bl   _p2p_write
	cmp  x0, #24
	b.lt .LNIB_fail
.LNIB_receive:
	mov  x0, x19
	add  x1, sp, #36                 /* cmd */
	mov  x2, x22
	mov  x3, x23
	add  x4, sp, #32                 /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .LNIB_fail
	add  x0, sp, #36
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNIB_not_ping
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNIB_receive
.LNIB_not_ping:
	add  x0, sp, #36
	adrp x1, _block@PAGE
	add  x1, x1, _block@PAGEOFF
	mov  x2, #5
	bl   .Lcmpeq
	cbz  x0, .LNIB_receive
	/* validate */
	mov  x0, x22
	ldr  w1, [sp, #32]
	adrp x2, _ibd_txid_scratch@PAGE
	add  x2, x2, _ibd_txid_scratch@PAGEOFF
	movz x3, #0x3880
	movk x3, #0x1, lsl #16
	bl   _cons_verify
	cbz  w0, .LNIB_fail
	/* _block_hash(blockhash@96, buf) */
	add  x0, sp, #96
	mov  x1, x22
	bl   _block_hash
	/* require == rec+80 */
	add  x0, sp, #96
	add  x1, sp, #208
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIB_fail
	/* _store_append(st, blockhash, buf, plen) */
	mov  x0, x20
	add  x1, sp, #96
	mov  x2, x22
	ldr  w3, [sp, #32]
	bl   _store_append
	cmp  x0, #-1
	b.eq .LNIB_fail
	ldr  x9, [sp, #24]
	add  x9, x9, #1
	str  x9, [sp, #24]               /* total++ */
	ldr  x9, [sp, #8]
	add  x9, x9, #1
	str  x9, [sp, #8]                /* i++ */
	b    .LNIB_block_loop
.LNIB_done:
	ldr  x0, [sp, #24]
	b    .LNIB_ret
.LNIB_fail:
	movn x0, #0
.LNIB_ret:
	add  sp, sp, #832
	ldp  x25, x26, [sp], #16
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_ibd_blocks_x(fd,st,hst,start_h,end_h,buf,buflen,scratch,scratch_cap) -> #/-1
 * ========================================================================== */
	.globl _node_ibd_blocks_x
_node_ibd_blocks_x:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	stp  x25, x26, [sp, #-16]!
	sub  sp, sp, #832
	/* hst@0, start_h@8, end_h@16, i@24, total@32, scratch@40,
	   scratch_cap@48(dw), plen@52(dw), skipbudget@56(qw),
	   cmd@64(12), getdata@80(40), blockhash@128(32), rec[112]@160,
	   prevrec[112]@272 */
	mov  x19, x0                     /* fd */
	mov  x20, x1                     /* st */
	str  x2, [sp, #0]                /* hst */
	str  x3, [sp, #8]                /* start_h */
	str  x4, [sp, #16]               /* end_h */
	mov  x22, x5                     /* buf */
	str  x6, [sp, #24]               /* buflen -> i slot, will overwrite */
	str  x7, [sp, #40]               /* scratch */
	ldr  w0, [sp, #912]              /* scratch_cap (entry stack arg; =sp+912) */
	str  w0, [sp, #48]
	str  x6, [sp, #24]               /* i (reuse; overwrite scratch? no: buflen) */
	/* fix: we need buflen and i separately */
	str  xzr, [sp, #32]              /* total = 0 */
	str  xzr, [sp, #56]              /* skipbudget = 0 */
	/* i = start_h */
	ldr  x9, [sp, #8]
	str  x9, [sp, #24]
	/* H-20: store 64-bit buflen in non-overlapping free slot sp+480 */
	str  x6, [sp, #480]
.LNIBX_block_loop:
	ldr  x0, [sp, #24]
	ldr  x1, [sp, #16]
	cmp  x0, x1
	b.hi .LNIBX_done
	ldr  x0, [sp, #0]
	mov  x1, x0
	ldr  x1, [sp, #24]
	add  x2, sp, #160
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIBX_done
	add  x0, sp, #80
	add  x1, sp, #240                /* rec+80 */
	bl   _p2p_getdata_block
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #80
	bl   _p2p_write
	cmp  x0, #24
	b.lt .LNIBX_fail
.LNIBX_receive:
	mov  x0, x19
	add  x1, sp, #64                 /* cmd */
	mov  x2, x22
	ldr  x3, [sp, #480]              /* buflen */
	add  x4, sp, #52                 /* plen */
	bl   _p2p_read
	cmp  x0, #0
	b.le .LNIBX_fail
	add  x0, sp, #64
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNIBX_not_ping
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNIBX_receive
.LNIBX_not_ping:
	add  x0, sp, #64
	adrp x1, _block@PAGE
	add  x1, x1, _block@PAGEOFF
	mov  x2, #5
	bl   .Lcmpeq
	cbz  x0, .LNIBX_receive
	/* validate with caller scratch */
	mov  x0, x22
	ldr  w1, [sp, #52]
	ldr  x2, [sp, #40]
	ldr  w3, [sp, #48]
	bl   _cons_verify
	cbz  w0, .LNIBX_fail
	add  x0, sp, #128
	mov  x1, x22
	bl   _block_hash
	add  x0, sp, #128
	add  x1, sp, #240
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIBX_skip
	/* chain-link guard (i != start_h) */
	ldr  x0, [sp, #24]
	ldr  x1, [sp, #8]
	cmp  x0, x1
	b.eq .LNIBX_chain_ok
	ldr  x0, [sp, #0]
	sub  x1, x0, #0
	ldr  x1, [sp, #24]
	sub  x1, x1, #1
	add  x2, sp, #272                /* prevrec */
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIBX_fail
	add  x0, x22, #4
	add  x1, sp, #352                /* prevrec+80 */
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIBX_fail
.LNIBX_chain_ok:
	mov  x0, x20
	add  x1, sp, #128
	mov  x2, x22
	ldr  w3, [sp, #52]
	bl   _store_append
	cmp  x0, #-1
	b.eq .LNIBX_fail
	ldr  x9, [sp, #32]
	add  x9, x9, #1
	str  x9, [sp, #32]
	ldr  x9, [sp, #24]
	add  x9, x9, #1
	str  x9, [sp, #24]
	b    .LNIBX_block_loop
.LNIBX_skip:
	ldr  x9, [sp, #56]
	add  x9, x9, #1
	str  x9, [sp, #56]
	cmp  x9, #64
	b.hi .LNIBX_fail
	b    .LNIBX_receive
.LNIBX_done:
	ldr  x0, [sp, #32]
	b    .LNIBX_ret
.LNIBX_fail:
	movn x0, #0
.LNIBX_ret:
	add  sp, sp, #832
	ldp  x25, x26, [sp], #16
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_ibd_blocks_s(fd,st,hst,lo_real,nloc,buf,buflen,scratch,scratch_cap) -> #/-1
 * ========================================================================== */
	.globl _node_ibd_blocks_s
_node_ibd_blocks_s:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	stp  x25, x26, [sp, #-16]!
	sub  sp, sp, #832
	/* hst@0, lo_real@8, nloc@16, i@24, total@32, scratch@40,
	   scratch_cap@48(dw), plen@52(dw), skipbudget@56(qw), buflen@60,
	   cmd@64(12), getdata@80(40), blockhash@128(32), rec[112]@160,
	   prevrec[112]@272 */
	mov  x19, x0
	mov  x20, x1
	str  x2, [sp, #0]                /* hst */
	str  x3, [sp, #8]                /* lo_real */
	str  x4, [sp, #16]               /* nloc */
	mov  x22, x5                     /* buf */
	str  x6, [sp, #480]              /* H-20: non-overlapping buflen slot */
	str  x7, [sp, #40]               /* scratch */
	ldr  w0, [sp, #912]              /* scratch_cap (entry stack arg; =sp+912) */
	str  w0, [sp, #48]               /* scratch_cap */
	str  xzr, [sp, #24]              /* i = 0 */
	str  xzr, [sp, #32]              /* total = 0 */
	str  xzr, [sp, #56]              /* skipbudget = 0 */
	/* paribd-style SETTLE: do a getheaders round-trip on this connection so Core
	 * marks the peer block-servable. Core v31 silently DROPS a block `getdata`
	 * sent on an unsettled connection (verack bundled with getdata); the working
	 * x86 reference paribd always does a getheaders round-trip first. */
	ldr  x0, [sp, #0]                /* hst */
	mov  x1, #0
	add  x2, sp, #160                /* rec */
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIBS_fail
	/* zero stop32 at sp+392..455 */
	stp  xzr, xzr, [sp, #392]
	stp  xzr, xzr, [sp, #408]
	stp  xzr, xzr, [sp, #424]
	stp  xzr, xzr, [sp, #440]
	mov  x0, x19                     /* fd */
	add  x1, sp, #240                /* locator32 = hash of record 0 */
	mov  x2, #1                      /* locator count */
	add  x3, sp, #392                /* stop32 (zeros) */
	mov  x4, x22                     /* out_buf = caller download buffer */
	add  x5, sp, #464                /* out_count (_free footer word) */
	bl   _node_fetch_headers
.LNIBS_loop:
	ldr  x0, [sp, #24]
	ldr  x1, [sp, #16]
	cmp  x0, x1
	b.hs .LNIBS_done
	ldr  x0, [sp, #0]
	mov  x1, x0
	ldr  x1, [sp, #24]
	add  x2, sp, #160
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIBS_done
	add  x0, sp, #80
	add  x1, sp, #240
	bl   _p2p_getdata_block
	mov  x4, x0
	mov  x0, x19
	adrp x1, _getdata@PAGE
	add  x1, x1, _getdata@PAGEOFF
	mov  x2, #7
	add  x3, sp, #80
	bl   _p2p_write
	cmp  x0, #24
	b.lt .LNIBS_fail
.LNIBS_receive:
	mov  x0, x19
	add  x1, sp, #64
	mov  x2, x22
	ldr  x3, [sp, #480]              /* H-20: caller buflen, not hardcoded 64MB */
	add  x4, sp, #52
	bl   _p2p_read
	cmp  x0, #0
	b.le .LNIBS_fail
	add  x0, sp, #64
	adrp x1, _ping@PAGE
	add  x1, x1, _ping@PAGEOFF
	mov  x2, #4
	bl   .Lcmpeq
	cbz  x0, .LNIBS_not_ping
	mov  x0, x19
	adrp x1, _pong@PAGE
	add  x1, x1, _pong@PAGEOFF
	mov  x2, #4
	mov  x3, x22
	mov  x4, #8
	bl   _p2p_write
	b    .LNIBS_receive
.LNIBS_not_ping:
	add  x0, sp, #64
	adrp x1, _block@PAGE
	add  x1, x1, _block@PAGEOFF
	mov  x2, #5
	bl   .Lcmpeq
	cbz  x0, .LNIBS_receive
	mov  x0, x22
	ldr  w1, [sp, #52]
	ldr  x2, [sp, #40]
	ldr  w3, [sp, #48]
	bl   _cons_verify
	cbz  w0, .LNIBS_fail
	add  x0, sp, #128
	mov  x1, x22
	bl   _block_hash
	add  x0, sp, #128
	add  x1, sp, #240
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIBS_skip
	/* chain-link guard if i>0 */
	ldr  x0, [sp, #24]
	cbz  x0, .LNIBS_chain_ok
	ldr  x0, [sp, #0]
	ldr  x1, [sp, #24]
	sub  x1, x1, #1
	add  x2, sp, #272
	bl   _hst_get_at
	cmp  x0, #0
	b.le .LNIBS_fail
	add  x0, x22, #4
	add  x1, sp, #352
	mov  x2, #32
	bl   .Lcmpeq
	cbz  x0, .LNIBS_fail
.LNIBS_chain_ok:
	/* _store_append_shared(st, lo_real+i, blockhash, buf, plen) */
	ldr  x1, [sp, #8]
	ldr  x9, [sp, #24]
	add  x1, x1, x9
	mov  x0, x20
	add  x2, sp, #128
	mov  x3, x22
	ldr  w4, [sp, #52]
	bl   _store_append_shared
	cmp  x0, #-1
	b.eq .LNIBS_fail
	ldr  x9, [sp, #32]
	add  x9, x9, #1
	str  x9, [sp, #32]
	ldr  x9, [sp, #24]
	add  x9, x9, #1
	str  x9, [sp, #24]
	b    .LNIBS_loop
.LNIBS_skip:
	ldr  x9, [sp, #56]
	add  x9, x9, #1
	str  x9, [sp, #56]
	cmp  x9, #64
	b.hi .LNIBS_fail
	b    .LNIBS_receive
.LNIBS_done:
	ldr  x0, [sp, #32]
	b    .LNIBS_ret
.LNIBS_fail:
	movn x0, #0
.LNIBS_ret:
	add  sp, sp, #832
	ldp  x25, x26, [sp], #16
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ============================================================================
 * _node_ibd(fd, st, hst, buf, buflen) -> #blocks / -1
 * ========================================================================== */
	.globl _node_ibd
_node_ibd:
	stp  x29, x30, [sp, #-16]!
	mov  x29, sp
	stp  x19, x20, [sp, #-16]!
	stp  x21, x22, [sp, #-16]!
	stp  x23, x24, [sp, #-16]!
	sub  sp, sp, #128
	/* st@0, hst@8, loc[32]@16 */
	mov  x19, x0                     /* fd */
	str  x1, [sp, #0]                /* st */
	str  x2, [sp, #8]                /* hst */
	mov  x21, x3                     /* buf */
	mov  x22, x4                     /* buflen */
	/* zero genesis locator */
	add  x0, sp, #16
	mov  x1, #0
	mov  x2, #32
45:	cmp  x2, #0
	b.eq 46f
	strb w1, [x0]
	add  x0, x0, #1
	sub  x2, x2, #1
	b    45b
46:
	/* _node_ibd_headers(fd, hst, loc, buf, buflen) */
	mov  x0, x19
	ldr  x1, [sp, #8]
	add  x2, sp, #16
	mov  x3, x21
	mov  x4, x22
	bl   _node_ibd_headers
	cmp  x0, #-1
	b.eq .NIBD_fail
	/* _node_ibd_blocks(fd, st, hst, 0, buf, buflen) */
	mov  x0, x19
	ldr  x1, [sp, #0]
	ldr  x2, [sp, #8]
	mov  x3, #0
	mov  x4, x21
	mov  x5, x22
	bl   _node_ibd_blocks
	b    .NIBD_done
.NIBD_fail:
	movn x0, #0
.NIBD_done:
	add  sp, sp, #128
	ldp  x23, x24, [sp], #16
	ldp  x21, x22, [sp], #16
	ldp  x19, x20, [sp], #16
	ldp  x29, x30, [sp], #16
	ret

/* ---- BSS: _cons_verify scratch arenas + fail code ---- */
        .section __DATA,__bss
	.align 5
	.globl _sync_txid_scratch
_sync_txid_scratch:
	.zero SYNC_TXID_CAP*32
	.globl _drain_txid_scratch
_drain_txid_scratch:
	.zero SYNC_TXID_CAP*32
	.globl _ibd_txid_scratch
_ibd_txid_scratch:
	.zero SYNC_TXID_CAP*32
	.globl _sync_fail_code
_sync_fail_code:
	.zero 4

/* ---- BSS: last-seen peer version payload capture ---- */
	.globl _g_peer_version_payload
	/* NET-13 (audit 2026-09-03): 512, matching the read caps. Raising a cap
	 * WITHOUT growing this would have turned a connectivity bug into a .bss
	 * overrun on the inbound serve path -- the copy below moves
	 * _g_peer_version_len bytes in here. */
_g_peer_version_payload:
	.zero 512
	.globl _g_peer_version_len
_g_peer_version_len:
	.zero 8
/* BIP155: peer sent `sendaddrv2` before verack? 1/0, reset at the start of
 * every handshake in both roles. Read by bitcoin_serve.S (getaddr reply
 * encoding) and snapshotted per outbound leg by daemon/main.c (self-
 * announcement encoding). Mirrors asm/bitcoind.asm's _g_peer_wants_addrv2. */
	.globl _g_peer_wants_addrv2
_g_peer_wants_addrv2:
	.zero 8
/* BIP339: the peer sent `wtxidrelay` before verack (per handshake, both
 * roles); snapshotted per leg by daemon/main.c like addrv2. */
	.globl _g_peer_wtxidrelay
_g_peer_wtxidrelay:
	.zero 8

/* ---- RO data: wire command names + user-agent ---- */
        .section __TEXT,__const
_version:	.ascii "version\0"
_verack:	.ascii "verack\0"
_ping:		.ascii "ping\0"
_pong:		.ascii "pong\0"
_getheaders:	.ascii "getheaders\0"
_headers:	.ascii "headers\0"
_getdata:	.ascii "getdata\0"
_block:		.ascii "block\0"
_inv:		.ascii "inv\0"
_sendheaders:	.ascii "sendheaders\0"
_sendaddrv2:	.ascii "sendaddrv2\0"
_wtxidrelay:	.ascii "wtxidrelay\0"
_sendcmpct:	.ascii "sendcmpct\0"
_cmpctblock:	.ascii "cmpctblock\0"   /* CC-2 */
_blocktxn:	.ascii "blocktxn\0"
ua_str:		.ascii "/BitcoinMachineCode:0.0.1/"

/* ---- runtime UA + relay byte + accept hook (x86 2026-09-01 parity) ----
 * main.c _memcpy's a -uacomment into _node_ua_buf and sets _node_relay_flag /
 * _g_accept_version_hook per-peer from the relay policy. The buffer starts as
 * the assembly string so targets that never touch it keep the identity. */
	.globl _node_ua_buf
	.globl _node_ua_len
	.globl _node_relay_flag
	.globl _g_accept_version_hook
        .section __DATA,__data
	.align 3
_node_ua_buf:		.ascii "/BitcoinMachineCode:0.0.1/"
			.zero 256-26
	.align 3
_node_ua_len:		.quad 26
_node_relay_flag:	.byte 1
			.zero 7
	.align 3
_g_accept_version_hook:	.quad 0

/* ---- the services we advertise in our own `version` ----
 * NODE_NETWORK(1)|NODE_WITNESS(8) by default. daemon/main.c ORs in
 * NODE_P2P_V2 (1<<11) at boot when -v2transport is on (like Core's
 * g_local_services in init.cpp). Lives here so bitcoind.asm/S is linkable
 * into targets that don't link the config. */
        .section __DATA,__data
	.align 3
	.globl _node_services
_node_services:
	.quad 9

/* CC-2 hook table (asm/bitcoind.asm's data symbols, ARM twin). The ARM
 * mux does not yet CALL these (the sendcmpct announcement and the
 * hook-selected getdata type are queued in port/PORT_ROADMAP.md) -- but
 * main.c sets them at boot, so the symbols must exist for the daemon to
 * link. Zero-initialized: with no caller the wire stream is unchanged. */
	.align 3
	.globl _g_peer_sendcmpct
_g_peer_sendcmpct:
	.quad 0
	.globl _g_sync_mp
_g_sync_mp:
	.quad 0
	.globl _g_cmpct_hook_type
_g_cmpct_hook_type:
	.quad 0
	.globl _g_cmpct_hook_cmpct
_g_cmpct_hook_cmpct:
	.quad 0
	.globl _g_cmpct_hook_blocktxn
_g_cmpct_hook_blocktxn:
	.quad 0

/* 2026-09-12 merge from main: two more hook slots and the version-truth
 * data (bitcoind.asm ~line 2335). main.c sets the hooks at boot and
 * version_tell_the_truth() writes start_height + the big-endian port;
 * with no asm caller the defaults below are the x86 defaults. */
	.align 3
	.globl _g_cmpct_hook_fallback
_g_cmpct_hook_fallback:
	.quad 0
	.globl _g_block_fetch_hook
_g_block_fetch_hook:
	.quad 0
	.globl _g_block_ctx_hook
_g_block_ctx_hook:		/* int (*)(void* st, const u8 hdr80[80]): 1 accept, else the fail code (P2P-1, 2026-10-23) */
	.quad 0
	.align 2
	.globl _node_start_height
_node_start_height:
	.long 0
	.globl _node_listen_port_be
_node_listen_port_be:
	.short 0x8d20

