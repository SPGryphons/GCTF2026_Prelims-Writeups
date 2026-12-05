# IShowFlag

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Medium |
| **Author** | Alson To |
| **Phase** | Wave 2 |

**Challenge Description:**

> Bro said "IShowFlag" and sent a PowerPoint. Now you're watching memes like this counts as cybersecurity experience.
>
> Find the real flag before you start barking at your monitor.
>
> Hint: The presentation has more going on than the slideshow is willing to admit.
>
> Flag format: GCTF26{...}

---

The slideshow is mostly bait. The real flag is split into three parts.

1. Check slide 5's speaker notes. Buried among the empty lines and trolling is `GCTF26{w4s_`.
2. On slide 2, use the Selection Pane to find the text box above the slide. It contains `1t_`.
3. On slide 5, move the covering pictures aside. The wolf image has `w0rth_1t}` in its bottom-left corner.
4. Join the three parts together.

You can also extract the PPTX as a ZIP archive. The first two parts are in `ppt/notesSlides/notesSlide5.xml` and `ppt/slides/slide2.xml`. The wolf image is `ppt/media/image6.png`.

The complete flag on slide 1 is a decoy. Bro really made you do PowerPoint forensics.

## Flag

`GCTF26{w4s_1t_w0rth_1t}`
