import bz2

data = bytes(i % 7 + 1 for i in range(6000))
packed = b"BZ2\0" + bz2.compress(data)
print("#define VALID_LEN %d" % len(data))
print("static const unsigned char valid_bz2[] = {")
for i in range(0, len(packed), 12):
    print("\t" + " ".join("0x%02x," % b for b in packed[i:i + 12]))
print("};")
