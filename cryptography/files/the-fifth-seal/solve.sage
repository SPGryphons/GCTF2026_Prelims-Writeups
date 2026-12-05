#!/usr/bin/env sage
import hashlib
import json
from itertools import permutations
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
data = json.loads((ROOT / "dist" / "archive.json").read_text())


def parse_hex(value):
    """Parse JSON hexadecimal strings with or without Python's 0x prefix."""
    return Integer(value[2:] if value.startswith("0x") else value, 16)


N = parse_hex(data["rsa"]["n"])
e = Integer(data["rsa"]["e"])
X = Integer(1) << Integer(data["maximum_shared_epoch_bits"])
archive_id = data["archive_id"]


def multiplier(revision_id):
    material = f"FIFTH-SEAL|{archive_id}|{revision_id}".encode()
    return Integer(int.from_bytes(hashlib.sha256(material).digest(), "big")) % N


def clock_map(revision_id):
    material = f"FIFTH-SEAL-CLOCK|{archive_id}|{revision_id}".encode()
    digest = hashlib.sha512(material).digest()
    return Integer(1 + int.from_bytes(digest[:2], "big")), Integer(
        int.from_bytes(digest[2:14], "big")
    )


def monic_mod(poly):
    ring = poly.parent()
    lead = Integer(poly.leading_coefficient())
    return ring(poly * inverse_mod(lead, N))


def composite_gcd(left, right):
    """Euclidean GCD in Z/NZ[x], valid when encountered leads are units."""
    while right:
        lead = Integer(right.leading_coefficient())
        if gcd(lead, N) != 1:
            raise ArithmeticError("non-unit leading coefficient")
        right = monic_mod(right)
        left, right = right, left % right
    return monic_mod(left)


Ry.<yy> = PolynomialRing(Zmod(N))


def division_free_determinant(rows):
    """Leibniz determinant over a commutative ring, without any division."""
    size = len(rows)
    total = Ry.zero()
    for permutation in permutations(range(size)):
        inversions = sum(
            permutation[i] > permutation[j]
            for i in range(size)
            for j in range(i + 1, size)
        )
        term = Ry.one()
        for row in range(size):
            term *= rows[row][permutation[row]]
        total += -term if inversions % 2 else term
    return total


def elimination_polynomial(a1, alpha1, beta1, c1, a2, alpha2, beta2, c2):
    """Eliminate the first revised message without a composite-ring resultant."""
    degree = int(e)
    ratio = Integer(a2 * inverse_mod(a1, N)) % N
    slope = Integer(alpha2 - ratio * alpha1) % N
    offset = Integer(beta2 - ratio * beta1) % N
    correction = Ry(slope) * yy + Ry(offset)

    # Let u = a1*m + alpha1*y + beta1.  In the quotient u^e = c1, the
    # second equation reduces to a polynomial of degree below e in u.
    coefficients = [
        Ry(binomial(degree, power))
        * Ry(ratio) ** power
        * correction ** (degree - power)
        for power in range(degree)
    ]
    coefficients[0] += Ry(power_mod(ratio, degree, N) * c1 - c2)

    # Multiplication by that reduced polynomial on the basis
    # 1,u,...,u^(e-1).  Its determinant is Res_u(u^e-c1, reduced_second).
    rows = [[Ry.zero() for _ in range(degree)] for _ in range(degree)]
    for column in range(degree):
        for power, coefficient in enumerate(coefficients):
            exponent = column + power
            if exponent >= degree:
                rows[exponent - degree][column] += coefficient * Ry(c1)
            else:
                rows[exponent][column] += coefficient
    return division_free_determinant(rows)

found = None
for left_index in range(len(data["revisions"])):
  for right_index in range(left_index + 1, len(data["revisions"])):
    left = data["revisions"][left_index]
    right = data["revisions"][right_index]
    a1 = multiplier(left["revision_id"])
    a2 = multiplier(right["revision_id"])
    alpha1, beta1 = clock_map(left["revision_id"])
    alpha2, beta2 = clock_map(right["revision_id"])
    c1 = parse_hex(left["ciphertext"])
    c2 = parse_hex(right["ciphertext"])
    try:
        h = monic_mod(
            elimination_polynomial(
                a1, alpha1, beta1, c1, a2, alpha2, beta2, c2
            )
        )
    except (ArithmeticError, ZeroDivisionError):
        continue

    # A genuine pair's elimination polynomial has the small shared epoch root.
    roots = h.small_roots(X=X, beta=1.0, epsilon=0.02)
    for root in roots:
        epoch = Integer(root)
        b1 = alpha1 * epoch + beta1
        b2 = alpha2 * epoch + beta2
        Rx.<z> = PolynomialRing(Zmod(N))
        f = (a1*z + b1)^e - c1
        g = (a2*z + b2)^e - c2
        common = composite_gcd(f, g)
        if common.degree() != 1:
            continue
        m = Integer(-common[0] * inverse_mod(Integer(common[1]), N)) % N
        raw = int(m).to_bytes(int(data["record_bytes"]), "big")
        if raw[:8] != b"FSEALv1\x00":
            continue
        if hashlib.sha256(raw[:-32]).digest() != raw[-32:]:
            continue
        found = (left["revision_id"], right["revision_id"], epoch, raw)
        break
    if found:
        break
  if found:
    break

if not found:
    raise RuntimeError("no valid archive record recovered")

left_id, right_id, epoch, record = found
flag_length = int.from_bytes(record[32:34], "big")
flag = record[34:34 + flag_length].decode()
print(f"genuine pair: {left_id}, {right_id}")
print(f"shared epoch: {epoch}")
print(f"flag: {flag}")
