# Grimace needs help!

| | |
|---|---|
| **Category** | Cryptography |
| **Difficulty** | Easy |
| **Author** | Sebastian |
| **Phase** | Wave 1 |

**Challenge Description:**

> Grimace's evil twin changed his bank password and encrypted it with some strange pair arithmetic. Recover the password before the bills are due.

---

## The mistake

The program stores each special number as a pair `(a,b)`. Multiplication is

\[
(a,b)(c,d)=(ac,ad+bc)\pmod p.
\]

The second part behaves strangely when a pair is raised to a power. Start with
the square and cube:

\[
(a,b)^2=(a^2,2ab),
\]

\[
(a,b)^3=(a^3,3a^2b).
\]

The pattern is

\[
(a,b)^n=(a^n,n a^{n-1}b).
\]

This can be checked by multiplying the right-hand side by `(a,b)`. The result
is

\[
(a^{n+1},(n+1)a^nb),
\]

which is the same formula with `n+1` in place of `n`.

## Finding the private number

Write the published base as `g=(a,b)` and the public key as `h=(u,v)`. The
program made the public key by raising `g` to a private number `s`. The formula
above gives

\[
u=a^s,
\qquad
v=s a^{s-1}b.
\]

Multiplying the second equation by `a` gives

\[
va=s(a^s)b=s\cdot u\cdot b.
\]

All calculations are modulo `p`, so division means multiplying by a modular
inverse. Therefore

\[
s=va(ub)^{-1}\pmod p.
\]

In Python this is one line:

```python
secret = v * a * pow(u * b, -1, p) % p
```

The generator never chooses zero for `a` or `b`, so the inverse exists.

## Getting the password back

Every encrypted block contains `c1=g^k`. Once `s` is known, calculate

\[
c_1^s=(g^k)^s=g^{ks}.
\]

The sender calculated `h^k=(g^s)^k`, which gives the same pair. If the first
number in that pair is `r`, the stored value is

\[
c_2=mr\pmod p,
\]

where `m` is one part of the password. Remove the mask with

\[
m=c_2r^{-1}\pmod p.
\]

The `length` value says how many bytes belong to that block. Restore each block
to that length and join the blocks in their original order.

The recovered password is

```text
GCTF26{grimace_got_his_password_back}
```

## Hints

1. Calculate `(a,b)^2` and `(a,b)^3` by hand.
2. Use both parts of the public key. The second part contains the private
   number as a multiplier.
3. After finding the private number, calculate `c1^s` for each block.

## Other approaches

A contestant could try to solve a discrete logarithm using only the first
numbers in `g` and `h`. That is much harder than necessary. The second numbers
give `s` directly.

The answer does not depend on guessing a password or searching a word list.
The pair rule alone reveals the private number. The generator also avoids zero
values that would make the required inverse fail.
