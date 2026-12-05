#!/usr/bin/env sage
import json
import hashlib
from itertools import combinations
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
fleet = json.loads((ROOT / "dist" / "fleet.json").read_text())
capsule = json.loads((ROOT / "dist" / "capsule.json").read_text())


def parse_hex(value):
    """Parse JSON hexadecimal strings with or without Python's 0x prefix."""
    return Integer(value[2:] if value.startswith("0x") else value, 16)

g = Integer(65537)
profile_primes = list(prime_range(2, 168))
M = prod(profile_primes)
unknown_bits = Integer(fleet["unknown_cycle_bits"])


def subgroup_order(base, modulus):
    return Integer(Mod(base, modulus).multiplicative_order())


def has_fingerprint(modulus):
    # This is the classic per-small-prime ROCA fingerprint. A normal RSA
    # modulus almost certainly fails at least one subgroup-membership test.
    for prime in profile_primes:
        order = subgroup_order(g, prime)
        if power_mod(Integer(modulus) % prime, order, prime) != 1:
            return False
    return True


candidates = [
    device for device in fleet["devices"] if has_fingerprint(parse_hex(device["n"]))
]
if len(candidates) != 2:
    raise RuntimeError(f"expected two fingerprinted devices, found {len(candidates)}")


def recover_page(device):
    shards = device["diagnostic_shards"]
    required = Integer(fleet["diagnostic_shards_required"])
    bound = parse_hex(fleet["diagnostic_page_bound"])
    answers = set()
    for subset in combinations(shards, required):
        residues = [Integer(item["residue"]) for item in subset]
        moduli = [Integer(item["modulus"]) for item in subset]
        page = Integer(CRT_list(residues, moduli))
        agreements = sum(page % item["modulus"] == item["residue"] for item in shards)
        if page < bound and agreements >= required:
            answers.add(page)
    if len(answers) != 1:
        raise RuntimeError(f"ambiguous diagnostic reconstruction: {answers}")
    return answers.pop()


def factor_device(device):
    N = parse_hex(device["n"])
    page = recover_page(device)
    start_cycle = page << unknown_bits
    X = ceil(2 * sqrt(N) / M)
    inverse_M = inverse_mod(M, N)
    R.<x> = PolynomialRing(Zmod(N))
    residue = power_mod(g, start_cycle, M)
    for low in range(1 << unknown_bits):
        polynomial = x + Integer(residue) * inverse_M
        roots = polynomial.small_roots(X=X, beta=0.5, epsilon=0.15)
        for root in roots:
            candidate = Integer(root) * M + Integer(residue)
            divisor = gcd(candidate, N)
            if 1 < divisor < N:
                return divisor, N // divisor, start_cycle + low
        residue = (residue * g) % M
    raise RuntimeError(f"factor not recovered for {device['serial']}")


for device in candidates:
    N = parse_hex(device["n"])
    p, q, cycle = factor_device(device)
    d = inverse_mod(Integer(device["e"]), (p - 1) * (q - 1))
    message = power_mod(parse_hex(capsule["ciphertext"]), d, N)
    plaintext = int(message).to_bytes((int(message).bit_length() + 7) // 8, "big")
    if not plaintext.startswith(b"ROT2\x00") or len(plaintext) < 23:
        continue
    flag_length = int.from_bytes(plaintext[5:7], "big")
    prefix = plaintext[:7 + flag_length]
    if hashlib.sha256(prefix).digest()[:16] != plaintext[7 + flag_length:23 + flag_length]:
        continue
    print(f"serial: {device['serial']}")
    print(f"cycle: {cycle}")
    print(prefix[7:].decode())
    break
else:
    raise RuntimeError("no factored key authenticated the capsule")
