#!/usr/bin/env python3
import struct, subprocess, sys


RANDLOG_PATH = "/Users/kyle/pwn/checker/solution/randcalls.bin"


x1 = "B41DDD47E7B33CDDA6B518E22FE57103"
x2 = "EC77CB23561284F87069A90F94519AA4"
base_x1 = bytes.fromhex(x1)
base_x2 = bytes.fromhex(x2)


target = base_x1[::-1] + base_x2[::-1] + bytes.fromhex("d8a2")
n = len(target)

data = open(RANDLOG_PATH, "rb").read()

count = len(data) // 4
vals_all = list(struct.unpack(f"<{count}i", data))
print(f"Loaded {len(vals_all)} rand() ints from {RANDLOG_PATH}")

def ror1(b, cnt):
    cnt &= 7
    return ((b & 0xFF) >> cnt) | ((b << (8 - cnt)) & 0xFF)

def rotation_for_x(x):
    x &= 0xFF
    v15 = (37 * x) >> 8
    t = (((x - v15) & 0xFF) >> 1) + v15
    t = (t & 0xFF) >> 2
    return (x - 7*t + 1) & 0xFF

def reconstruct(vals_slice, target_bytes: bytes):
    v5 = list(range(n))
    v7 = [(vals_slice[i] & 0xFF) for i in range(n)]
    j = n
    k_index = n
    while j != 1:
        r = vals_slice[k_index]; k_index += 1
        k = r % j
        j -= 1
        v5[k], v5[j] = v5[j], v5[k]
    s = [0]*n
    for idx in range(n):
        x = v5[idx]
        s[x] = v7[x] ^ ror1(target_bytes[idx], rotation_for_x(x))
    return bytes(s)


needed = n + (n - 1)  
vals_slice = vals_all[:needed]
raw = reconstruct(vals_slice, target)


flag_bytes = raw[:-1]

flag = flag_bytes.decode('ascii')
print(f"flag: {flag}")


