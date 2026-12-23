#decoder maybe i think
import os, sys, lzma, struct, hashlib


mainobj = sys.argv[1]
key = sys.argv[2] if len(sys.argv) > 2 else "Key"
tags = ("v", "vt", "vn")
extracted = bytearray()
with open(mainobj, "r", errors="ignore") as f:
    for l in f:
        if l.lstrip().startswith(tags):
            parts = l.split()
            limit = 2 if parts[0] ==  "vt" else 3
            cnt = min(len(parts)-1, limit)
            for val in parts[1:cnt+1]:
                num = int(round(abs(float(val))*1000000))
                extracted.append(num%1000)
size = struct.unpack("<I", extracted[:4])[0]
salt = extracted[4:20]
cipher = extracted[20:4+size]

strm = hashlib.shake_256(key.encode() + salt).digest(size)
dec = bytes(a ^ b for a, b in zip(cipher, strm))
raw = lzma.decompress(dec)
namelen = struct.unpack("<H", raw[:2])[0]
fname = os.path.basename(raw[2:2 + namelen].decode())

with open("extracted" + fname, "wb") as out:
    out.write(raw[2 + namelen:])