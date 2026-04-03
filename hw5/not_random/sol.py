from hashlib import sha256
from Crypto.Cipher import AES
from sage.all import ZZ, matrix

msgs = [
    b"https://www.youtube.com/watch?v=3RuCaE5ciNU",
    b"https://www.youtube.com/watch?v=t0xj5ZxWU3c",
    b"https://www.youtube.com/watch?v=lpPih3tTuM0",
    b"https://www.youtube.com/watch?v=RR0gRA0vhrI",
]

sigs = [
    (439466984244556297836955027962075494068111897267493274652013936909865855963925172887770398609453822698046470141968,
     12688214135249352463448347907973349419434869788829072791318493259402827088612671955967108221849081200403097252113952),
    (5213132559509325630360067691624138030043889782236709042506945661619145303705979952137555908359307570344902332623814,
     34913789473835125515865536615500951595689820825465574424919323137533074749513972075124212989224159874275538713053313),
    (16837774656865790250525711083651320547412706513406518515115905509572913267046579547895420452500864437009493477780094,
     20029939263395674736349579264090235514607748285299378154193414785894784684485857586294281789663330285135172860084016),
    (32949775214749405338348840756175978687084842150217194208919294140991271135711416322597818131090445944238069986255221,
     17941995812490591927576124175281036781859780405720340499139578554610923582590340653528314389779038549773488871739406),
]

ct = b'\xb4\x1ej\xf7\xfd\x92.\xc2\xa6\xb4\xce\xac6\x00p\t\xe5[\xf1\x81\xd8gK\x01\x83\x9cl\x12\xa7G\x1a\x8c\x1d\x05\xb8\xb7b\xfd\x04\xcb\x01\xc3\xe0ze\xe0\x1d\x17\xd4\x00B\x83\xbe\xb5r\x1a#\xf5T\x93\xa5'

# P-384 subgroup order (curve.q)
q = int(
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
)

K = 1 << 256  # because HMAC-SHA256 digest is 256-bit and q is ~384-bit, so k < 2^256
SCALE = q // K  # ~2^128


def H(m: bytes) -> int:
    return int.from_bytes(sha256(m).digest(), "big") % q


def inv(a: int, m: int) -> int:
    return pow(a % m, -1, m)


def recover_sk_lll(msgs, sigs):
    m = len(sigs)

    ts = []
    us = []
    for msg, (r, s) in zip(msgs, sigs):
        r = int(r); s = int(s)
        z = H(msg)
        invs = inv(s, q)
        t = (r * invs) % q
        u = (z * invs) % q
        ts.append(t)
        us.append(u)

    B = matrix(ZZ, m + 2, m + 2)
    for i in range(m):
        B[i, i] = q * SCALE
        B[m, i] = int(ts[i]) * SCALE
        B[m + 1, i] = int(us[i]) * SCALE

    B[m, m] = 1
    B[m + 1, m + 1] = q

    R = B.LLL()

    # Try candidates from reduced basis rows and verify
    for row in R.rows():
        sk_cand = int(row[m]) % q
        if sk_cand == 0:
            continue

        # against original signature equation: s*k == z + r*sk (mod q)
        for msg, (r, s) in zip(msgs, sigs):
            z = H(msg)
            ki = ((int(r) * inv(int(s), q)) * sk_cand + (z * inv(int(s), q))) % q
            if (int(s) * ki - (z + int(r) * sk_cand)) % q != 0:
                ok = False
                break

        return sk_cand

    raise ValueError("Failed to recover sk")


def decrypt_flag(sk: int, ct: bytes) -> bytes:
    key = (sk & ((1 << 128) - 1)).to_bytes(16, "big")
    nonce = ct[:8]          # PyCryptodome default CTR nonce length is 8 bytes
    body = ct[8:]
    return AES.new(key, AES.MODE_CTR, nonce=nonce).decrypt(body)


sk = recover_sk_lll(msgs, sigs)
print(f"recovered sk = {sk}")

pt = decrypt_flag(sk, ct)

print(pt)

