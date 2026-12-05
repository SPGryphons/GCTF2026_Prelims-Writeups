# disk scrambler

| | |
|---|---|
| **Category** | Forensics |
| **Difficulty** | Insane |
| **Author** | hzy |
| **Phase** | Wave 1 |

**Challenge Description:**

> Oops I may have accidently messed up my entire windows filesystem by corrupting a certain file... Can u help me recover whats left? P.S Don't snoop around my files thanks!

---

## Solution

### FTK Imager Analysis

The first instinct that anyone would do for this chall would be to open it in FTK Imager.

However we do notice that the distributed `disk.img` appears slightly different than usual forensics disk challs

![](files/disk-scrambler/image.png)

We can notice something suspicious about this particular disk image as the number of files shown in FTK Imager quite small compared to the actual file size of `disk.img`

We can also gather that this image belongs to a NTFS drive from the file header.

Looking in the very few files we have we only have a `/Videos` folder with `desktop.ini` in it which suggests that this image was taken from a windows system.

![](files/disk-scrambler/image3.png)

We can also notice that some files may be within the disk image but is not shown due to possibly a corruption of a system file as hinted from the description

![](files/disk-scrambler/image4.png)

Looking at the system files, there is only one particular file that is of interest which would be the Master File Table (`$MFT`)

![](files/disk-scrambler/image2.png)

Looking into the hex values of the `$MFT` there seems to be an interesting part of the file that is encoded in hex in the ascii section.

![](files/disk-scrambler/image1.png)

This should look similiar to a particular output from the `xxd` command in linux

We can assume that the `$MFT` was probably corrupted by overriding it with the `xxd` output by running `:!xxd` and `:wq` on vim. (Based on a real story). This should explain why not all files are index in the `disk.img`. So our job now has to recover whats left from the `$MFT` by using clues in `$MFTMirror` which can help reconstruct the `$MFT`

You can read more on recovering the `$MFT` [here](https://d.i10o.ca/writing/ntfs-mft-mftmirr/) but the sake of simplicity we use the script, [`sol.py`](files/disk-scrambler/sol.py), to extract all the files in the `disk.img`

### Looking at Recovered Files

Looking at the files we see a windows user named test

![](files/disk-scrambler/image5.png)

Looking deeper, we see interesting files

![](files/disk-scrambler/image6.png)
![](files/disk-scrambler/image7.png)
![](files/disk-scrambler/image8.png)

<br>
<br>
<br>

Looking into `/my-blog` we can find a github repository

![](files/disk-scrambler/image9.png)

<br>
<br>
<br>
We can run git reflog to find the commit history for this repository to find hidden files

```sh
$ git reflog
897dcad (grafted, HEAD -> main, origin/main, origin/HEAD) HEAD@{0}: clone: from github.com:cc-cow/flags

$ git log
commit 897dcad95e19975f78f0982089626e69c95b6f4d (grafted, HEAD -> main, origin/main, origin/HEAD)
Author: cursedcow <cursedcow@users.noreply.github.com>
Date:   Fri Oct 2 08:42:10 2026 -0700

    updated gitignore
```

However we notice that there seems to be only one commit and we know the github username is `cursedcow`

This seems to be a dead end since many of the files don't seem to contribute to solving the challenge but don't forget we still have an `ssh` key to look at.

```sh
$ cat id_ed25519.pub
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFK/CP7dpiJq2kmAlk33DnZUWH1dNyox8OqGAFVXggbG github

$ cat id_ed25519
-----BEGIN OPENSSH PRIVATE KEY-----
< redacted >
-----END OPENSSH PRIVATE KEY-----
```

This may seem useless at first since we do not have any machine we know of to `ssh` into but we there is one interesting thing we can do with this.

Github has a feature to allow for repositories to be updated via an `ssh` key.

```sh
$ git clone --config core.sshCommand="ssh -i ./id_ed25519" git@github.com:cc-cow/flags.git
```

When we run git log on the updated repo, we can get a base64 string in the more recent commits

```sh
$ git log -p
commit 897dcad95e19975f78f0982089626e69c95b6f4d (HEAD -> main, origin/main, origin/HEAD)
Author: cursedcow <cursedcow@users.noreply.github.com>
Date:   Fri Oct 2 08:42:10 2026 -0700

    updated gitignore

diff --git a/.env b/.env
deleted file mode 100644
index 5d16148..0000000
--- a/.env
+++ /dev/null
@@ -1 +0,0 @@
-R0NURjI2e3NoMHVsZG50X2g0djNfczNudF90aDNfZDFza19pbTl9
```

Converting this into ascii we get the flag 🎉

`GCTF26{sh0uldnt_h4v3_s3nt_th3_d1sk_im9}`
