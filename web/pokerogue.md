# PokeRogue

| | |
|---|---|
| **Category** | Web |
| **Difficulty** | Insane |
| **Author** | Reyho |
| **Phase** | Wave 1 |

**Challenge Description:**

> Professor Oak went on a mission, and went missing! However, he did leave behind some clues where he went… Let’s see if you can follow his path, and find him! (BTW: He also said, to successfully find him, you would need to have a shiny 3 koraidon, shiny 3 psyduck/golduck and a shiny 3 ditto at all times (though being knocked out is ok)...) Good luck!
>
> Professor Oak’s Team:
> Max IV Shiny 3 Adament Koraidon, Moves Sunsteel Strike, Breaking Swipe, Dragon Darts and Solar Blade (Orichalum Pulse + Thermal Exchange)
> Max IV Shiny 3 Docile Psyduck, Moves Aqua Step, Bouncing Bubble, Mystical Power and Scratch (Damp + Simple)
> Max IV Shiny 3 Relaxed Ditto, Moves Transform, Mimic, Sketch, Metronome (Imposter + Adaptability)
> All IVs 15 Docile Bulbasaur, Moves Tackle Grown Vine Whip (Overgrow)
>
> PS: Restarting the browser may cause you to not get the flag so don’t do that XD (if you want, get a person to come verify your progress so that such issues will not occur.)

---

The server code is mostly similar to the public github pokerogue verison, which you can derive a lot of information from. There are differences between [pokerogue.net](https://pokerogue.net) and the actual challenge hosted though.

Follow videos online on how to use html inspect element (Or use other external software to modify data like hack clients) to get koraidon, psyduck/golduck and ditto and change the seed which is also in local storage, (as most videos are a bit outdated + the server was not configured to have any obfuscation when deployed, you have adapt a bit to find the right section to set breakpoint).

You can then:

1. Write a script to follow all actions in `path.json` (except first wave). When you beat eternatus, you should get the flag.
2. Play the game manually.
3. Spot for cheeses (there is one where you can try to send the server that you cleared each wave one by one). If you do this way though, do watch out for any abnormal messages sent back by the server!

If you do choose to do 1 and 2, make sure that 1. All settings are set correctly such that the battle does not take too much time, and for 2, you may want to choose to change your pokemon's levels/items such that it is easier to win battles fast. You may even choose to use a macro if you can configure it correctly.

## Flag

```text
GCTF26{FoUnd_PikaChU&OaK_iN_Re3OrD_t1mE}
```
