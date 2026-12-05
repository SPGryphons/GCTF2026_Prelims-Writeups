# Potato

| | |
|---|---|
| **Category** | Misc |
| **Difficulty** | Easy |
| **Author** | jw |
| **Phase** | Wave 2 |

**Challenge Description:**

> An evil potato has hidden the flag in a discord channel. Download the file for more details.

---

## Solution

Discord messages have a "flags" property that can be seen through the messages api.<br>

See more here: https://docs.discord.com/developers/resources/message <br><br>

A flags value of 4 means that SUPPRESS_EMBEDS is toggled for that message. Normally, this is not visible on Discord. In order to see the "flags" property of a message, you can make a GET request to https://discord.com/api/v9/channels/1542357777844801556/messages?limit=10 or https://discord.com/api/v9/channels/1542357777844801556/messages?before=1542363847833292822&limit=20 and so on to see the "flags" property.<br><br>

After combining all the flags together, changing 4 to 1 and leaving 0 as is while turning the (space) messages into space, you should get 01000111 01000011 01010100 01000110 00110010 00110110 01111011 01000011 01110101 00110111 00110011 01011111 01010000 00110000 01011111 01110100 01000001 00110111 00110000 01111101 which is binary for GCTF26{Cu73_P0_tA70}.
