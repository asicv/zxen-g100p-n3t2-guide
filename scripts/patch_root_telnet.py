#!/usr/bin/env python3
"""Decrypt, patch TelnetCfg, re-encrypt, and verify ZXEN G100P-N3T2 config.bin.

Tested on:
  - Device: ZXEN G100P-N3T2 (G100P-N3T2-XE)
  - Firmware: V2.0.0P6N15 (XML config version 4, big-endian AES-CBC + zlib blocks)

Always keep a backup of the original exported config.bin before restoring any
modified configuration to your ONT.
"""
import argparse
import hashlib
import re
import struct
import sys
import zlib
from pathlib import Path

from Crypto.Cipher import AES

DEFAULT_IV_SEED = b"667b02a85c61c786def4521b060265e8"
ENC_OFFSET = 215  # 128-byte file header + 87-byte model/encryption header on G100P-N3T2
OUTER_BLOCK_SIZE = 0x10000
INNER_MAGIC = 0x01020304


def derive_key_iv(key_material: bytes, iv_seed: bytes = DEFAULT_IV_SEED):
    md5_hex = hashlib.md5(key_material + b"\x00").hexdigest().encode("ascii")
    key = hashlib.sha256(md5_hex[:31]).digest()
    iv = hashlib.sha256(iv_seed[:31]).digest()[:16]
    return key, iv


def decrypt_config(raw: bytes, key: bytes, iv: bytes, enc_offset: int = ENC_OFFSET):
    off = enc_offset
    stream = bytearray()
    while True:
        if off + 12 > len(raw):
            raise RuntimeError(f"Truncated outer block header at offset {off}")
        plen, clen, nxt = struct.unpack(">III", raw[off : off + 12])
        ct = raw[off + 12 : off + 12 + clen]
        if len(ct) != clen or clen % 16 != 0:
            raise RuntimeError(f"Invalid outer block at offset {off}: plen={plen}, clen={clen}")
        stream.extend(AES.new(key, AES.MODE_CBC, iv).decrypt(ct)[:plen])
        if not nxt:
            break
        off += 12 + clen

    stream_bytes = bytes(stream)
    magic, _, total, _, split, crc, hcrc = struct.unpack(">7I", stream_bytes[:28])
    if magic != INNER_MAGIC or split == 0:
        raise RuntimeError(f"Unexpected inner stream header: magic={hex(magic)}, split={split}")
    if (zlib.crc32(stream_bytes[:24]) & 0xFFFFFFFF) != hcrc:
        raise RuntimeError("Inner stream header CRC32 mismatch")

    off = 60
    xml = bytearray()
    comp = bytearray()
    while True:
        size, csize, nxt = struct.unpack(">III", stream_bytes[off : off + 12])
        chunk = stream_bytes[off + 12 : off + 12 + csize]
        xml.extend(zlib.decompress(chunk))
        comp.extend(chunk)
        if not nxt:
            break
        off = nxt

    if len(xml) != total or (zlib.crc32(comp) & 0xFFFFFFFF) != crc:
        raise RuntimeError(
            f"Inner XML checksum/length mismatch: len={len(xml)} expected={total}"
        )
    return stream_bytes[:60], split, bytes(xml)


def encrypt_config(orig_raw: bytes, inner_hdr_orig: bytes, split: int, xml: bytes, key: bytes, iv: bytes, enc_offset: int = ENC_OFFSET) -> bytes:
    recs = []
    cdata = bytearray()
    for start in range(0, len(xml), split):
        chunk = xml[start : start + split]
        c = zlib.compress(chunk, 9)
        recs.append((len(chunk), c))
        cdata.extend(c)

    hdr = bytearray(inner_hdr_orig)
    struct.pack_into(">I", hdr, 8, len(xml))
    struct.pack_into(">I", hdr, 12, 60 + sum(12 + len(c) for _, c in recs[:-1]))
    struct.pack_into(">I", hdr, 20, zlib.crc32(cdata) & 0xFFFFFFFF)
    struct.pack_into(">I", hdr, 24, zlib.crc32(hdr[:24]) & 0xFFFFFFFF)

    inner = bytearray(hdr)
    cursor = 60
    for i, (size, c) in enumerate(recs):
        nxt = cursor + 12 + len(c) if i + 1 < len(recs) else 0
        inner.extend(struct.pack(">III", size, len(c), nxt))
        inner.extend(c)
        cursor += 12 + len(c)

    enc = bytearray()
    for start in range(0, len(inner), OUTER_BLOCK_SIZE):
        p = bytes(inner[start : start + OUTER_BLOCK_SIZE])
        pad = 16 - (len(p) % 16)
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(p + bytes([pad]) * pad)
        enc.extend(struct.pack(">III", len(p), len(ct), 1 if start + len(p) < len(inner) else 0))
        enc.extend(ct)

    fh = bytearray(orig_raw[:128])
    model_and_enc_hdr_len = enc_offset - 128
    struct.pack_into("<I", fh, 72, model_and_enc_hdr_len + len(enc))
    return bytes(fh) + orig_raw[128:enc_offset] + bytes(enc)


def patch_telnet_cfg(xml: bytes, user: bytes, password: bytes, max_con: int = 999, exit_time: int = 999, init_sec_lvl: int = 3) -> bytes:
    tm = re.compile(rb'(<Tbl name="TelnetCfg" RowCount="1">.*?</Tbl>)', re.S)
    m = tm.search(xml)
    if not m:
        raise RuntimeError("TelnetCfg table not found in decrypted XML")
    tbl = m.group(1)

    # Update BOTH TS_* and TSLan_* so credentials match regardless of SepMode (0 or 1).
    changes = {
        b"Wan_Enable": b"0",
        b"Lan_Enable": b"1",
        b"TS_UName": user,
        b"TS_UPwd": password,
        b"TSLan_UName": user,
        b"TSLan_UPwd": password,
        b"Max_Con_Num": str(max_con).encode("ascii"),
        b"ExitTime": str(exit_time).encode("ascii"),
        b"InitSecLvl": str(init_sec_lvl).encode("ascii"),
    }
    for name, val in changes.items():
        pat = re.compile(rb'(<DM name="' + name + rb'" val=")[^"]*("/>)')
        tbl, cnt = pat.subn(rb"\g<1>" + val + rb"\g<2>", tbl, count=1)
        if cnt != 1:
            raise RuntimeError(f"Expected exactly 1 row for TelnetCfg/{name.decode()}, found {cnt}")

    return xml[: m.start()] + tbl + xml[m.end() :]


def main():
    parser = argparse.ArgumentParser(
        description="Decrypt and patch TelnetCfg in ZXEN G100P-N3T2 config.bin."
    )
    parser.add_argument("-i", "--input", required=True, type=Path, help="Original exported config.bin")
    parser.add_argument("-o", "--output", type=Path, help="Output patched config_root_telnet.bin")
    parser.add_argument("-k", "--key", required=True, help="32-byte key material extracted from /tagparam/paramtag")
    parser.add_argument("--user", default="root", help="Persistent Telnet username (default: root)")
    parser.add_argument("--password", help="Persistent Telnet password (required unless --decrypt-only)")
    parser.add_argument("--dump-xml", type=Path, help="Optional path to save decrypted XML")
    parser.add_argument("--decrypt-only", action="store_true", help="Only decrypt and print TelnetCfg without patching")
    parser.add_argument("--enc-offset", type=int, default=ENC_OFFSET, help=f"Outer AES block offset (default: {ENC_OFFSET})")
    args = parser.parse_args()

    raw = args.input.read_bytes()
    key, iv = derive_key_iv(args.key.encode("ascii"))
    inner_hdr, split, xml = decrypt_config(raw, key, iv, enc_offset=args.enc_offset)
    print(f"Decrypted OK: xml={len(xml)} bytes, block_size={split}")

    if args.dump_xml:
        args.dump_xml.write_bytes(xml)
        print(f"Saved decrypted XML to {args.dump_xml}")

    if args.decrypt_only:
        m = re.search(rb'<Tbl name="TelnetCfg"[^>]*>.*?</Tbl>', xml, re.S)
        print(m.group(0).decode("utf-8", "replace") if m else "TelnetCfg not found")
        return

    if not args.output or not args.password:
        parser.error("--output and --password are required when patching config.bin")

    xml2 = patch_telnet_cfg(xml, args.user.encode("ascii"), args.password.encode("ascii"))
    out_bytes = encrypt_config(raw, inner_hdr, split, xml2, key, iv, enc_offset=args.enc_offset)
    args.output.write_bytes(out_bytes)

    # Round-trip self-verification
    _, _, xml_verify = decrypt_config(out_bytes, key, iv, enc_offset=args.enc_offset)
    if xml_verify != xml2:
        raise RuntimeError("Round-trip verification failed!")
    print(f"Patched & verified OK: {args.output} ({len(out_bytes)} bytes)")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
