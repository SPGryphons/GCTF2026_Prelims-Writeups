# Cat Image

| | |
|---|---|
| **Category** | Forensics |
| **Difficulty** | Easy |
| **Author** | Doubleraptor |
| **Phase** | Wave 2 |

**Challenge Description:**

> Cat Image.

---

I hid the flag at the as a base64 string at the end of the image bytes.
The cat image displays all the bytes until the end of file marker. This means that all data after the EOF does'nt interfere with the image and will be hidden.
The challenge name hints towards the method to retrieve the flag which is to just cat the image (or open the image in a text editor) where at the very bottom is the base64 encoded flag: GCTF26{C47_1m4g3???}.
