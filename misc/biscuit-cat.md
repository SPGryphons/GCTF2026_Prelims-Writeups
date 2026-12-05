# biscuit cat

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Easy |
| **Author** | blur sotong |
| **Phase** | Wave 2 |

**Challenge Description:**

> A suspiciously cropped cat image was recovered. Determine what the image is hiding.

---

The participants are supposed to see the IEND chunk at the back, AFTER
They open the image in the a hex editor, see an IEND, along with the old image data stil at the back, and realise that it is the acropolypse vulnerabilty.

Then they go to either acroplypse.app, or use a tool found on github.
Acroplypse.app should be the better option, because they re able to set custom dimensions in order to uncrop the image.

The distributed image should be 1024(w) x 650(h)
upon putting the original dimensions it into the box asking for (h) and (w), it should work, but they have to scroll down till they see the flag.

for the github tool, select custom RGB, with 1024(w) and 734(h)

## Flag

```text
GCTF26{c4t_b1scu17s_4r3_t4sty}
```
