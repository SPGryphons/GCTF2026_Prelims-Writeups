#!/usr/bin/env python3
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path


def H(q, R, msg):
    h = hashlib.sha256()
    rb = R.to_bytes((R.bit_length() + 7) // 8 or 1, "big")
    mb = msg.encode()
    h.update(len(rb).to_bytes(4, "big"))
    h.update(rb)
    h.update(len(mb).to_bytes(4, "big"))
    h.update(mb)
    return int.from_bytes(h.digest(), "big") % q


def stream(key, n):
    out = bytearray()
    counter = 0
    while len(out) < n:
        out.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:n])


def solve(path):
    data = json.loads(Path(path).read_text())
    q = int(data["group"]["q"], 16)
    y = int(data["public_key"], 16)
    g = int(data["group"]["g"], 16)
    p = int(data["group"]["p"], 16)

    by_R = defaultdict(list)
    for sig in data["signatures"]:
        by_R[sig["R"]].append(sig)

    pair = None
    for sigs in by_R.values():
        if len(sigs) >= 2:
            pair = sigs[:2]
            break
    if pair is None:
        raise RuntimeError("no repeated commitment found")

    s1, s2 = pair
    R = int(s1["R"], 16)
    z1 = int(s1["z"], 16)
    z2 = int(s2["z"], 16)
    e1 = H(q, R, s1["message"])
    e2 = H(q, R, s2["message"])
    x = ((z1 - z2) * pow((e1 - e2) % q, -1, q)) % q

    if pow(g, x, p) != y:
        raise RuntimeError("recovered key does not match public key")

    encrypted = bytes.fromhex(data["encrypted_flag"][2:])
    key = hashlib.sha256(str(x).encode()).digest()
    flag = bytes(a ^ b for a, b in zip(encrypted, stream(key, len(encrypted)))).decode()
    print(flag)
    if not flag.startswith("GCTF26{"):
        raise RuntimeError("decrypted text does not look like a flag")


def main():
    if len(sys.argv) == 2:
        path = sys.argv[1]
    else:
        path = Path(__file__).resolve().parents[1] / "dist" / "transcript.json"
    solve(path)


if __name__ == "__main__":
    main()
