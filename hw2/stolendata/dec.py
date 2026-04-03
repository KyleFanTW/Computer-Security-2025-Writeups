#!/usr/bin/env python3
from binascii import unhexlify
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.backends import default_backend

KEY_HEX_33827   = "73ebe3380b21ca9adc6c021c55fe4a0e00c2a95ed9d31f472373cbf74f8e019b"
NONCE_HEX_33827 = "e294175f7b8fd703822be472"

KEY_HEX_62093   = "b77e4e717e701fd6b3455339ed30ff61541455d9b81e8911ff95d22e90c68363"
NONCE_HEX_62093 = "15e3d227e0241ef0b4fd88ed"


CIPHERTEXT_HEX = "bedea752bf752b5088bddbb297626d13aeec369ae6efe5bcd50b402194dc8161e2a4ff71e0b0a7e49514e8929691d7de05d57b3b8ae8d906c8579a50" 

SRC_62093 = 1

counter = 8

printascii = True



if SRC_62093 == 1:
    key = unhexlify(KEY_HEX_62093)
    nonce12 = unhexlify(NONCE_HEX_62093)
else:
    key = unhexlify(KEY_HEX_33827)
    nonce12 = unhexlify(NONCE_HEX_33827)

if SRC_62093 == 1:
    filename = "62093" + "_" + str(counter)
else:
    filename = "33827" + "_" + str(counter)

with open(f"data/{filename}", "w") as f:
    f.write(CIPHERTEXT_HEX)

nonce16 = (counter).to_bytes(4, "little") + nonce12

algo = algorithms.ChaCha20(key, nonce16)
cipher = Cipher(algo, mode=None, backend=default_backend())
decryptor = cipher.decryptor()
plaintext = decryptor.update(unhexlify(CIPHERTEXT_HEX)) + decryptor.finalize()
with open(f"out/{filename}_dec.bin", "wb") as f:
    f.write(plaintext)
if printascii:
    print(plaintext.decode('ascii', errors='ignore'))