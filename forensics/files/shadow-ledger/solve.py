#!/usr/bin/env python3
import base64
import re
import sys
import zipfile
from pathlib import Path

DOMAIN = "exfil.shadow-ledger.local"


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def dns_names_from_pcap(data):
    names = []
    i = 24
    while i + 16 <= len(data):
        incl_len = int.from_bytes(data[i + 8:i + 12], "little")
        pkt = data[i + 16:i + 16 + incl_len]
        i += 16 + incl_len
        if len(pkt) < 42:
            continue
        eth_type = int.from_bytes(pkt[12:14], "big")
        if eth_type != 0x0800:
            continue
        ihl = (pkt[14] & 0x0F) * 4
        proto = pkt[23]
        if proto != 17:
            continue
        udp_start = 14 + ihl
        if len(pkt) < udp_start + 20:
            continue
        dst_port = int.from_bytes(pkt[udp_start + 2:udp_start + 4], "big")
        if dst_port != 53:
            continue
        q = udp_start + 8 + 12
        labels = []
        while q < len(pkt):
            length = pkt[q]
            q += 1
            if length == 0:
                break
            if q + length > len(pkt):
                labels = []
                break
            labels.append(pkt[q:q + length].decode("ascii", errors="ignore"))
            q += length
        if labels:
            names.append(".".join(labels))
    return names


def solve(path):
    with zipfile.ZipFile(path) as z:
        pcap = z.read("network/workstation_dns.pcap")
        auth = z.read("host/auth.log").decode()

    key_match = re.search(r"--phrase\s+([a-zA-Z0-9_-]+)", auth)
    if not key_match:
        raise RuntimeError("could not find packing phrase")
    key = key_match.group(1).encode()

    chunks = []
    for name in dns_names_from_pcap(pcap):
        if name.endswith(DOMAIN):
            labels = name.split(".")
            chunks.append((int(labels[0]), labels[1]))
    if not chunks:
        raise RuntimeError("no exfiltration chunks found")

    joined = "".join(chunk for _, chunk in sorted(chunks))
    joined += "=" * ((8 - len(joined) % 8) % 8)
    encrypted = base64.b32decode(joined.upper())
    flag = xor(encrypted, key).decode()
    print(flag)
    if not flag.startswith("GCTF26{"):
        raise RuntimeError("decoded data does not look like a flag")


def main():
    if len(sys.argv) != 2:
        default = Path(__file__).resolve().parents[1] / "dist" / "evidence.zip"
        path = default
    else:
        path = Path(sys.argv[1])
    solve(path)


if __name__ == "__main__":
    main()
