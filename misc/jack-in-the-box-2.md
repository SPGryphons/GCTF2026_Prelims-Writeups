# Jack In The Box 2

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Medium |
| **Author** | LR |
| **Phase** | Wave 1 |

**Challenge Description:**

> Now that you have gained access, work your way up to the final benefactor of Jack In The Box.
> Continue on the same SSH instance as Part 1.
> Flag Format: GCTF26{...}

---

Part 2 continues on the **same SSH box deployed by Part 1**. The player already
has the `guest` credentials (`guest` / `password123`) from Part 1, and escalates
guest -> joshua -> jack.

## 1. Guest

```
ssh guest@<HOST> -p <PORT>        # password123 (from Part 1)
ls                                # flag.txt, memo.enc, mail/
```

- Jack's email lists the Enigma cipher settings: rotors I, II, III; rings A A A;
  reflector B; no plugboard; start positions P O P.
- Decrypt `memo.enc` with CyberChef "Enigma" -> `CLOCKWORK` = Joshua's password.

## 2. Joshua

```
cat flag.txt                      # GCTF26{th3_b3n3fact0r_
scp -P <PORT> joshua@<HOST>:id_rsa .
scp -P <PORT> joshua@<HOST>:toybox.txt .
```

- Use john with the given wordlist:

```
ssh2john id_rsa > hash.txt        # strip the "id_rsa:" prefix (see hint)
john --wordlist=toybox.txt hash.txt   # -> popgoestheweasel
```

- To find the username, simply `cat /etc/passwd` — it should have two
  non-default users, joshua and jack.

## 3. Jack

- Take the `id_rsa` out of the box, then log in with the cracked passphrase:

```
chmod 600 id_rsa
ssh -i id_rsa jack@<HOST> -p <PORT>   # passphrase: popgoestheweasel
cat flag.txt                          # w4s_jack}
```

- Access to Jack's account is key-only.

## Flag (split across the two accounts)

Part 1 in joshua: `GCTF26{th3_b3n3fact0r_`
Part 2 in jack: `w4s_jack}`
Combined: `GCTF26{th3_b3n3fact0r_w4s_jack}`
