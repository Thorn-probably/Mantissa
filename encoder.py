#encoder maybe idk hopefully
import os
import sys
import lzma
import struct
import hashlib
import secrets


if len(sys.argv) < 3:
    print("Usage: python encoder.py input.obj secret_file output.obj key (optional, defaults to KEY)")
    sys.exit(1)

in_obj = sys.argv[1]
secret_file = sys.argv[2]

out_obj = "output.obj" 
if len(sys.argv) > 3:
    out_obj = sys.argv[3]
key = "Key"
if len(sys.argv) > 4:
    key = sys.argv[4]

f = open(secret_file, "rb")
secret_bytes = f.read()
f.close()

fname = os.path.basename(secret_file).encode("utf-8")# convert file name to bytes
raw_data = struct.pack("<H", len(fname)) + fname + secret_bytes #file name size + file name + the actual file

compressed = lzma.compress(raw_data, preset=9 | lzma.PRESET_EXTREME) #
salt = secrets.token_bytes(16) #passthesalt
keystr = hashlib.shake_256(key.encode("utf-8") + salt).digest(len(compressed)) #deterministic key based on password + salt

cipher = bytearray()
for i in range(len(compressed)):
    cipher.append(compressed[i] ^ keystr[i]) #xor
cipher = bytes(cipher)

payload = struct.pack("<I", len(cipher) + 16 ) + salt + cipher

f_obj = open(in_obj, "r", errors="ignore")
lines = f_obj.readlines()
f_obj.close()

capacity = 0 
for l in lines:
    strp = l.lstrip()
    if strp.startswith("v ") or strp.startswith("vn ") or strp.startswith("vt "):
        parts = strp.split()
        tag = parts[0]
        num_coords = len(parts) - 1
        
        if tag == "vt":
            if num_coords > 2:
                num_coords = 2
        else:
            if num_coords > 3:
                num_coords = 3
        capacity += num_coords
print(f"Capacity: {capacity}")

if len(payload) > capacity:
    missing = len(payload) - capacity
    print(f"Payload is too large to fit in the model. Missing {missing} bytes, inserting dummy vn lines")
    extra_req = (missing+2)//3

    insert_id = len(lines)
    for i in range(len(lines)):
        if lines[i].lstrip().startswith("f "):
            insert_id = i
            break
    dummy_lines = []
    for e in range(extra_req):
        dummy_lines.append("vn 0.0 0.0 0.0\n")
    lines = lines[:insert_id] + dummy_lines + lines[insert_id:]

pos = 0
payload_len = len(payload)

def encode_coords(coord): #encoding part of the code
    global pos
    if pos < payload_len:
        byte = payload[pos]
        pos += 1 
    else:
        byte = secrets.randbelow(256) #encodes random bytes if dummy bytes are more than payload requires
    #ACTUAL encoding login beins:
    s = coord.lstrip() #strip the coordinate byte (trailing spaces and whatnot)
    isneg=s.startswith("-") #dont lose the sign of the coord
    val = abs(float(s)) 
    base = int(round(val * 1000)) # round it to 3 decimal place
    micro = (base*1000) + byte 
    whole = micro // 1000000 
    frac = micro % 1000000
    sign = ""
    if isneg and micro > 0:
        sign = "-"
    return f"{sign}{whole}.{frac:06d}"
outfile = open(out_obj, "w") 

for l in lines: #encode (trust)
    strp = l.lstrip()
    if strp.startswith("v ") or strp.startswith("vn ") or strp.startswith("vt "):
        parts = strp.split() 
        tag = parts[0]
        maxc = 3
        if tag == "vt":
            maxc = 2
        count = len(parts) - 1
        if count > maxc:
            count = maxc
        new_parts = [tag]

        for i in range(1, count + 1):
            new_parts.append(encode_coords(parts[i]))

        for i in range(1+count, len(parts)):
            new_parts.append(parts[i])

        l = " ".join(new_parts) + "\n"
    outfile.write(l)
outfile.close()
print(f"Encoded {pos} bytes of payload into {out_obj}") #yay!!

