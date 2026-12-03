#!/usr/bin/env python3
"""gen_seeds.py -- Generate initial adversarial seed corpus for fuzz/ targets."""
import os
import struct

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def write_seed(sub, name, data: bytes):
    d = os.path.join(ROOT, sub)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(data)


def main():
    # 1. Transactions: valid legacy, valid segwit, hostile CompactSize 0xff wraps
    tx_legacy = (
        struct.pack("<I", 1) + b"\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff"
        + b"\x04\x51\x02\x00\x1d" + b"\xff\xff\xff\xff"
        + b"\x01" + struct.pack("<Q", 50 * 10**8) + b"\x01\x51" + struct.pack("<I", 0)
    )
    tx_segwit = (
        struct.pack("<I", 2) + b"\x00\x01" + b"\x01" + b"\xaa" * 32 + b"\x00\x00\x00\x00"
        + b"\x01\x51" + b"\xff\xff\xff\xff" + b"\x01" + struct.pack("<Q", 1000)
        + b"\x01\x51" + b"\x02\x01\x51\x01\x52" + struct.pack("<I", 0)
    )
    tx_wrap = struct.pack("<I", 2) + b"\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00" + b"\xff" + b"\xff" * 8
    tx_bad_sw_flag = struct.pack("<I", 2) + b"\x00\x02\x01" + b"\x00" * 40
    # Regression for ARM64 _tx_txid x9 clobber bug caught by fuzz_tx_asm (0xff scriptlen <= 0x02000000)
    tx_ff_scriptlen = (
        struct.pack("<I", 1) + b"\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00"
        + b"\xff" + struct.pack("<Q", 4) + b"\x51\x51\x51\x51" + b"\xff\xff\xff\xff"
        + b"\x01" + struct.pack("<Q", 1000) + b"\xff" + struct.pack("<Q", 1) + b"\x51"
        + struct.pack("<I", 0)
    )
    write_seed("tx", "01_legacy.bin", tx_legacy)
    write_seed("tx", "02_segwit.bin", tx_segwit)
    write_seed("tx", "03_compactsize_wrap.bin", tx_wrap)
    write_seed("tx", "04_bad_segwit_flag.bin", tx_bad_sw_flag)
    write_seed("tx", "05_ff_scriptlen_arm64_clobber.bin", tx_ff_scriptlen)

    # 2. Scripts: 18-byte structured header + script bytecode
    hdr_base = struct.pack("<IIIIBB", 0x0003ffff, 2, 500000, 0x00000001, 0, 0)
    hdr_wit  = struct.pack("<IIIIBB", 0x0003ffff, 2, 500000, 0x00400001, 1, 2) + b"\x01\x01"
    hdr_tap  = struct.pack("<IIIIBB", 0x0003ffff, 2, 0, 0xffffffff, 2, 0)
    write_seed("script", "01_arith_cltv.bin", hdr_base + b"\x51\x52\x93\x53\x87\x63\x51\x67\x00\x68")
    write_seed("script", "02_csv_witness.bin", hdr_wit + b"\x51\xb2\x75\x51")
    write_seed("script", "03_tapscript_op_success.bin", hdr_tap + b"\x51\x50\xba\x51")
    write_seed("script", "04_nested_if_roll.bin", hdr_base + b"\x51\x63" * 20 + b"\x51" + b"\x68" * 20)

    # 3. Blocks (cons_verify): minimal 80-byte header + tx count + coinbase
    blk_hdr = b"\x01\x00\x00\x00" + b"\x00" * 32 + b"\x11" * 32 + struct.pack("<III", 1231006505, 0x1d00ffff, 0)
    write_seed("cons", "01_single_tx_blk.bin", blk_hdr + b"\x01" + tx_legacy)
    write_seed("cons", "02_hostile_varint_blk.bin", blk_hdr + b"\xff" + b"\xff" * 8)
    write_seed("cons", "03_truncated_hdr.bin", blk_hdr[:40])

    # 4. Miniscript: byte0 bit0=tapscript, bit1=decode_mode
    write_seed("miniscript", "01_p2wsh_and_v.bin", b"\x00and_v(v:pk(k1),older(10))")
    write_seed("miniscript", "02_tap_thresh_large.bin",
               b"\x01thresh(2," + b",".join(f"pk(k{i})".encode() for i in range(16)) + b")")
    write_seed("miniscript", "03_p2wsh_multi.bin", b"\x00multi(2,k1,k2,k3)")
    write_seed("miniscript", "04_decode_script.bin", b"\x02\x21" + b"\x02" + b"\x11" * 32 + b"\xac")

    # 5. Wallet addresses (CRIT-08 P2TR/P2WSH + legacy/bech32)
    write_seed("wallet_addr", "01_p2tr_bip350.txt", b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    write_seed("wallet_addr", "02_p2wsh.txt", b"bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3")
    write_seed("wallet_addr", "03_p2wpkh.txt", b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    write_seed("wallet_addr", "04_p2pkh.txt", b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    write_seed("wallet_addr", "05_malformed.txt", b"bc1p" + b"q" * 90)

    # 6. JSON-RPC payloads
    write_seed("rpc_json", "01_valid_rpc.bin", b'\x00{"jsonrpc":"2.0","id":1,"method":"getblock","params":["00",2]}')
    write_seed("rpc_json", "02_arena_nested.bin", b'\x01' + b'[' * 64 + b'1' + b']' * 64)
    write_seed("rpc_json", "03_escapes.bin", b'\x03{"a":"\\u0000\\n\\t\\"\\\\","b":-1e309,"c":[true,false,null]}')

    # 7. PSBT Updater regression seed (BMC-GAUNTLET ASan heap-OOB in psbt_update.c:input_spk)
    import base64
    write_seed(
        "psbt_descriptor",
        "01_witness_utxo_ff_oob.bin",
        base64.b64decode(
            "cHNidP8BADPuYgIAAQAAAAAAAAAAAAAAAACAAACFAAAAAAAAAAD//////////eYLAAAAAAALAIYCigAAAQEK/t+/7////wH/iwA="
        ),
    )

    # 8. Wallet Crypter (BMCWENC1 / BMCWENC2 / BMCWENC3 + Argon2id)
    write_seed("wallet_crypter", "01_bmcwenc1.bin", b"\x00\x04passBMCWENC1" + b"\x11" * 8 + struct.pack("<IH", 2, 48) + b"\x22" * 80)
    write_seed("wallet_crypter", "02_bmcwenc2.bin", b"\x00\x04passBMCWENC2" + b"\x33" * 16 + struct.pack("<I", 2) + b"\x44" * 96)
    write_seed("wallet_crypter", "03_bmcwenc3.bin", b"\x00\x04passBMCWENC3" + b"\x55" * 16 + struct.pack("<III", 32, 1, 1) + b"\x66" * 96)
    write_seed("wallet_crypter", "04_argon2id.bin", b"\x02\x08testpass" + b"\xaa" * 16)

    # 9. Undo v3 / v2 / CRC32C / CompressAmount / CompressScript
    write_seed("undo_v3", "01_amount.bin", b"\x00" + struct.pack("<Q", 5000000000))
    write_seed("undo_v3", "02_script_p2wpkh.bin", b"\x01\x02" + b"\x11" * 20)
    write_seed("undo_v3", "03_v3_stream.bin", b"\x02\x02\x05\x80\x02\x02" + b"\x22" * 20 + b"\x00\x01CRC3\x00\x00\x00\x00")
    write_seed("undo_v3", "04_crc32c.bin", b"\x03123456789abcdef")

    # 10. Pre-auth HTTP/1.1 + RPC ACL
    write_seed("rpc_http", "01_post_json.bin", b"\x00POST / HTTP/1.1\r\nHost: 127.0.0.1:8332\r\nContent-Length: 2\r\n\r\n{}")
    write_seed("rpc_http", "02_reply_ok.bin", b'\x02{"result":123,"error":null,"id":1}')
    write_seed("rpc_http", "03_acl_cidr.bin", b"\x0310.0.0.0/810.1.2.3")

    print(f"SEED CORPUS READY under {ROOT}")


if __name__ == "__main__":
    main()
