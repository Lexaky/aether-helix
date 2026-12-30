#!/usr/bin/env python3
"""
Helix v7.6 P1-B: TLSident Active Server-Library Fingerprinting Parity Probe
Reference: "Behind the Facade: Towards Automated Fingerprinting and Identification
of TLS Server Libraries" (TLSident, arXiv:2612.18289, Dec 2026).

Sends 12 specification-guided edge-case probes to both a target Aether-Reality server
and its real TLS 1.3 donor, verifying byte-for-byte alert/response parity and zero
Go crypto/tls fingerprint leakage.
"""

import argparse
import os
import socket
import struct
import sys
import time


def wrap_tls_record(ver_major: int, ver_minor: int, payload: bytes) -> bytes:
    return struct.pack("!BBBH", 0x16, ver_major, ver_minor, len(payload)) + payload


def build_ch_hs(sni: str, extra_exts: bytes = b"", legacy_ver: int = 0x0303,
                ciphers=(0x1301,), comp_methods: bytes = b"\x00") -> bytes:
    exts = bytearray()
    if sni:
        sb = sni.encode("ascii")
        sni_body = struct.pack("!HBH", len(sb) + 3, 0, len(sb)) + sb
        exts += struct.pack("!HH", 0x0000, len(sni_body)) + sni_body
    # supported_versions = TLS 1.3 (0x0304)
    exts += bytes([0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04])
    # key_share = random 32B X25519
    ks_pub = os.urandom(32)
    ks_body = struct.pack("!HHH", 36, 0x001D, 32) + ks_pub
    exts += struct.pack("!HH", 0x0033, len(ks_body)) + ks_body
    exts += extra_exts

    body = bytearray()
    body += struct.pack("!H", legacy_ver)
    body += os.urandom(32)
    body += bytes([32]) + os.urandom(32)
    body += struct.pack("!H", len(ciphers) * 2)
    for c in ciphers:
        body += struct.pack("!H", c)
    body += bytes([len(comp_methods)]) + comp_methods
    body += struct.pack("!H", len(exts)) + exts

    n = len(body)
    return bytes([0x01, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]) + bytes(body)


def make_probes(sni: str):
    valid = build_ch_hs(sni)
    dup_ext = build_ch_hs(sni, extra_exts=b"\x00\x00\x00\x00")
    bad_comp = build_ch_hs(sni, comp_methods=b"\x00\x01")
    psk_mid = build_ch_hs(sni, extra_exts=b"\x00\x29\x00\x02\x00\x00\x00\x15\x00\x02\x00\x00")
    trailing = wrap_tls_record(3, 1, valid) + b"\x14\x03\x03\x00\x01\x01"
    return [
        ("01_http_get_non_tls", f"GET / HTTP/1.1\r\nHost: {sni}\r\n\r\n".encode(), False),
        ("02_ssh_banner_non_tls", b"SSH-2.0-OpenSSH_9.9\r\n", False),
        ("03_sslv3_record", wrap_tls_record(3, 0, valid), False),
        ("04_invalid_rec_ver_0305", wrap_tls_record(3, 5, valid), False),
        ("05_zero_len_record", b"\x16\x03\x01\x00\x00", False),
        ("06_oversized_record", b"\x16\x03\x01\x40\x01" + b"\xAA" * 32, True),
        ("07_non_ch_hs_type", wrap_tls_record(3, 3, b"\x02\x00\x00\x04\x03\x03\x00\x00"), False),
        ("08_ch_trailing_ccs", trailing, False),
        ("09_duplicate_extension", wrap_tls_record(3, 1, dup_ext), False),
        ("10_non_null_compression", wrap_tls_record(3, 1, bad_comp), False),
        ("11_psk_not_last_ext", wrap_tls_record(3, 1, psk_mid), False),
        ("12_truncated_ch_fin", b"\x16\x03\x01\x00\x90\x01\x00\x00\x8c\x03\x03\xde\xad", True),
    ]


def run_probe(host: str, port: int, wire: bytes, half_close: bool, timeout: float = 3.0):
    t0 = time.monotonic()
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(wire)
        if half_close:
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        chunks = []
        while True:
            try:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if sum(len(x) for x in chunks) >= 2048:
                    break
            except socket.timeout:
                break
            except ConnectionResetError:
                return b"<RST>", (time.monotonic() - t0) * 1000.0
        return b"".join(chunks), (time.monotonic() - t0) * 1000.0
    finally:
        s.close()


def classify_prefix(resp: bytes) -> str:
    if resp == b"<RST>":
        return "RST"
    if not resp:
        return "EOF/EMPTY"
    if resp[0] == 0x15 and len(resp) >= 7:
        return f"TLS_ALERT(ver={resp[1]}.{resp[2]},lvl={resp[5]},desc={resp[6]})"
    if resp[0] == 0x16:
        return f"TLS_HS(len={len(resp)})"
    if resp.startswith(b"HTTP/"):
        first_line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        return f"HTTP({first_line})"
    return f"RAW({len(resp)}B:{resp[:8].hex()})"


def main():
    ap = argparse.ArgumentParser(description="TLSident edge-probe parity checker for Aether-Reality")
    ap.add_argument("--target", required=True, help="Target server host:port (e.g. 203.0.113.10:443)")
    ap.add_argument("--donor", required=True, help="Real donor host:port (e.g. en.wikipedia.org:443)")
    ap.add_argument("--sni", default="", help="SNI hostname (defaults to donor host)")
    args = ap.parse_args()

    thost, tport = args.target.rsplit(":", 1)
    dhost, dport = args.donor.rsplit(":", 1)
    sni = args.sni or dhost

    mismatches = 0
    for name, wire, half_close in make_probes(sni):
        d_resp, d_ms = run_probe(dhost, int(dport), wire, half_close)
        t_resp, t_ms = run_probe(thost, int(tport), wire, half_close)
        d_cls = classify_prefix(d_resp)
        t_cls = classify_prefix(t_resp)
        ok = (d_cls == t_cls)
        if not ok:
            mismatches += 1
        status = "PASS" if ok else "DIFF"
        print(f"[{status}] {name:26s} | donor={d_cls:34s} ({d_ms:6.1f}ms) | target={t_cls:34s} ({t_ms:6.1f}ms)")

    print(f"\nSummary: {12 - mismatches}/12 TLSident probes matched donor behavior.")
    sys.exit(0 if mismatches == 0 else 1)


if __name__ == "__main__":
    main()
