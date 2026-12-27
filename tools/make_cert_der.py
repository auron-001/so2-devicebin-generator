#!/usr/bin/env python3
"""Вытаскивает сертификат ПОДПИСИ APK (v2/v3 signing block) в wsl_harness/cert_der.h.
SHA1(cert) должен совпасть с apk_hash настоящих device_bin.

Запуск:  python tools/make_cert_der.py <path/to/base.apk>
base.apk тянется с эмулятора:  adb pull //data/app/<...>com.axlebolt.standoff2<...>/base.apk
"""
import sys, os, struct, hashlib, base64

MAGIC = b"APK Sig Block 42"
ID_V2 = 0x7109871a
ID_V3 = 0xf05368c0


def find_sig_block(data: bytes) -> bytes:
    # EOCD -> central directory offset
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise SystemExit("не APK: нет EOCD")
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    # перед CD: [uint64 size][block][uint64 size][MAGIC]
    if data[cd_off - 16:cd_off] != MAGIC:
        raise SystemExit("нет APK Signing Block (неподписанный v2/v3?)")
    size_end = struct.unpack_from("<Q", data, cd_off - 24)[0]
    block_start = cd_off - 8 - size_end
    return data[block_start + 8: cd_off - 24]  # только id-value пары


def iter_pairs(block: bytes):
    off = 0
    while off < len(block):
        (plen,) = struct.unpack_from("<Q", block, off); off += 8
        pid = struct.unpack_from("<I", block, off)[0]
        val = block[off + 4: off + plen]
        off += plen
        yield pid, val


def lp_seq(buf: bytes):
    """Итератор по length-prefixed (uint32 LE) элементам."""
    off = 0
    while off + 4 <= len(buf):
        (ln,) = struct.unpack_from("<I", buf, off); off += 4
        yield buf[off: off + ln]; off += ln


def first_cert(value: bytes) -> bytes:
    # value = lp(signers); signer = lp -> [signed_data, signatures, public_key]
    for signer in lp_seq(next(lp_seq(value))):   # внешний lp = весь список signers
        parts = list(lp_seq(signer))
        if not parts:
            continue
        signed_data = parts[0]
        sd = list(lp_seq(signed_data))           # [digests, certificates, attrs]
        if len(sd) >= 2:
            for cert in lp_seq(sd[1]):           # certificates
                return cert
    raise SystemExit("сертификат не найден в signing block")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: python tools/make_cert_der.py <base.apk>")
    data = open(sys.argv[1], "rb").read()
    block = find_sig_block(data)
    der = None
    pairs = dict(iter_pairs(block))
    for pid in (ID_V2, ID_V3):
        if pid in pairs:
            try:
                der = first_cert(pairs[pid]); break
            except SystemExit:
                continue
    if der is None:
        raise SystemExit("v2/v3 сертификат не извлечён")
    sha1 = base64.b64encode(hashlib.sha1(der).digest()).decode()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "wsl_harness", "cert_der.h")
    with open(os.path.normpath(out), "w") as f:
        f.write("static const unsigned char SIGN_CERT[%d]={" % len(der))
        f.write(",".join(str(b) for b in der))
        f.write("};\nstatic const int SIGN_CERT_LEN=%d;\n" % len(der))
    print("cert_der.h записан (%d байт). apk_hash (SHA1,b64) = %s" % (len(der), sha1))
    print("сверь с apk_hash в настоящих бинах (должно совпасть).")


if __name__ == "__main__":
    main()
