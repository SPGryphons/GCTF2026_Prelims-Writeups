# The Fifth Seal

| | |
|---|---|
| **Category** | Cryptography |
| **Difficulty** | Medium |
| **Author** | Ray Water |
| **Phase** | Wave 1 |

**Challenge Description:**

> The original RSA seal is gone, leaving seven transformed revision seals and incomplete volatile timing metadata. Recover the archived record from the damaged journal.

---

## 1. Model pairs, not individual revisions

There is no original ciphertext. For revision `i`, derive the public values

```text
a_i     = OS2IP(SHA256("FIFTH-SEAL|A|R_i")) mod N
alpha_i = 1 + OS2IP(SHA512("FIFTH-SEAL-CLOCK|A|R_i")[0:2])
beta_i  = OS2IP(SHA512("FIFTH-SEAL-CLOCK|A|R_i")[2:14])
```

A genuine revision obeys

```text
c_i = (a_i*m + alpha_i*t + beta_i)^5 mod N
```

for the common record `m` and 36-bit volatile epoch `t`. Three of seven entries
share these unknowns; artefacts use unrelated records and large epochs.

## 2. Eliminate the record

For every unordered revision pair, put

```text
u = a_1*m + alpha_1*y + beta_1
r = a_2/a_1 mod N
```

The first equation is `u^5-c_1`. Rewrite the second equation in `u` and `y`,
then reduce it modulo `u^5-c_1`, leaving a polynomial `q(u,y)` of degree below
five in `u`.

Sage's multivariate `resultant` is not implemented over a composite ring such
as `Z/NZ`. Instead, build the 5-by-5 matrix for multiplication by `q` on the
quotient basis `1,u,...,u^4`. Its division-free determinant is exactly
`Res_u(u^5-c_1,q)` and is a univariate polynomial in `y`. For a genuine pair,
its small root is the shared epoch. Normalize it to monic modulo `N`; if the
leading coefficient is not invertible, reject that artefact pair.

## 3. Recover the small epoch

Apply univariate Coppersmith with

```text
X = 2^maximum_shared_epoch_bits
beta = 1.0
epsilon = 0.02
```

Pairs involving migration artefacts do not produce an authenticated record.
For each returned root, derive both corrections

```text
b_i = alpha_i*t + beta_i
```

and continue to the related-message step.

## 4. Generalized Franklin–Reiter recovery

With `t` known, both RSA plaintexts are known affine transforms of the same
unknown `m`. In `(Z/NZ)[z]`, compute the Euclidean GCD of

```text
(a_1*z + b_1)^5 - c_1
(a_2*z + b_2)^5 - c_2
```

A genuine pair yields a linear polynomial `u*z+v`; recover

```text
m = -v/u mod N
```

Decode exactly `record_bytes`, verify `FSEALv1\0` and the final SHA-256 digest,
then read the two-byte flag length. The recovered flag is

```text
GCTF26{th3_f1fth_53al_c0uld_n0t_h1d3_th3_r3l4t10n}
```

The reference implementation is [`solve.sage`](files/the-fifth-seal/solve.sage).
