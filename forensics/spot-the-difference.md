# Spot the Difference

| | |
|---|---|
| **Category** | Forensics |
| **Difficulty** | Easy |
| **Author** | Alson To |
| **Phase** | Wave 1 |

**Challenge Description:**

> Seven images look exactly the same, but one file is different. Can you find the odd one out?
>
> Submit the different MD5 hash inside GCTF26{...}.
>
> Flag format: GCTF26{<MD5 hash>}

---

Run this command in the folder containing the seven images:

```bash
md5sum *.png
```

Six images have the same hash. `image_04.png` has a different hash, so it is the odd one out. Its MD5 hash is `c20a4d00aeec2c11c0da6b4cea602b90`.

## Flag

`GCTF26{c20a4d00aeec2c11c0da6b4cea602b90}`
