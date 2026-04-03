from sage.all import *
from random import randint
from hashlib import sha256
from Crypto.Cipher import AES

p  = 4841047389180898603681931927457617059503902228730507908664290636151379891432791293908610651130515418602997696101151879025398834332236351079293832887262591
p1 = 50328431029706963590066788904589636229306167394320135221224893949690750996743
p2 = 96189117962437811316056177337022322304400484589113136985607890679543273441737


G_bytes = b'\x0e\xdf`\xba1\xb7\xc3\xb3\xe0!"\'{\xfe\xafe\xc3\xa9\xc4\x06\xf2\x06\x9b\xb1\x1b\x1e\x19\xfbs\xf0$\xe6B*)[\x97\xd2G\x82-i\xa4S\x91\x16\xd4\xdeB\x1b\x1cZE(dp\xa1U\x14\x99\xfb<\xb2e$U\xfe\xe7G)\x06\x07\xd9\x7f7\x9eS$m#[\xabt\xb8tL\x9b\x1a\x9a\xc3\xc3\x02\xfd[.\xc3A\x14k\xdd\x88F\x8d\x84i\xa5\x18\xdd\x89\x8d)\xf4\xafeQ\xf29\x18\xda\xbc\xfb\xd5\x8d\xec\xe2Q>T'
Y_bytes = b'MHz\xcf\x11\xb7q,eB\xdf\xa6\x1b\xe7\x18\xab\xe5v\xd8\xb2\x02\x0b\x9f\xddOf\xd6_\x8d\x8a\xdb\xce\xdeH#xC\xb8\xec1\xb1E\xb7\xc2Wk\xa3S\xfc[\xfb\xddM\xc6{\xd6\x1f\xb8\xb8\x88\x04\xcaM\xdf6\xe87mM_\xce\x7f\xcd\xac\xa0\x9e\x85h\x8a\xd6X\xe4\xb9\xc6\xc5\xb6\xe1\xcf\xb1\x02.\xc6\x1eh\xb3\x9fVhk{\xcc\x8fSv\n\xc2\x96\x96L\x98\xf0\x150\xfa\xa5\x04\x95S+\xd2\xd5\xd4\x9bK\x85c<x'

enc = b'Z8\xd0\xeeN\x0cq\x13\xc0\xf0Jw\x9a\xf9T:\xcdu7\xdb"|TM\xf3\xf4\xbb?;\'\xf2\xd3fI\xea7\xd5\xce\x0e\xbf\x07{\x01Rn\n^"d\x95(do\x1c}x\x8cH\x80\x87I\r\x0b\xda*\xf9z\x08\xf0A\x9d\xfd\xf95qI\xd6\xb7\xf4cG\xf6 \xef\xc9"\xc9U\x03o\xed]Y\x156\x83o\xbe\x14#\xc2\xdd\xb4]\x02\xc5\x0e\xa3\xb6\x1cP\xc4\xf9D\xc5\xf6\xaee0q\x9be\x80j\x8eRg\xe5\x8al\x8a\xe8\xe3\xd0\x1e\x81P\xb5\xeel\xd7\xd0\xe7\x85[\x8b\xf8\x9b\xa7\xf0\xca\xcfK\xe7^\xd83\x88W\x17\x85_\x04\xda\xd9\x92\xba\xadn[\t\x12\xc4\xe9\xb8\xcb-\xe0{\xbb\xf0\x93\xeb\x8c\xef\xfc*\xb8s\xf6\x1f\xc6\x87\x93\xc6'

def bytes_to_point(b):
    x = int.from_bytes(b[:64], 'big')
    y = int.from_bytes(b[64:], 'big')
    return x, y

Gx, Gy = bytes_to_point(G_bytes)
Yx, Yy = bytes_to_point(Y_bytes)

#==========================================================


# 1. Reconstruct a, b over big p
R = Integers(p)
g_x, g_y = R(Gx), R(Gy)
y_x, y_y = R(Yx), R(Yy)

num = (g_y**2 - y_y**2 - (g_x**3 - y_x**3)) % p
den = (g_x - y_x) % p
a = (num * pow(int(den), -1, p)) % p
b = (g_y**2 - g_x**3 - a * g_x) % p

print("a =", a)
print("b =", b)


# 2. sk1 from p1-side singular curve (refer to temp.txt for execution command and results)
ell = 25164215514853481795033394452294818114653083697160067610612446974845375498371

# The log of actual public key
log_target = 23936071027667342284109731913198552705732726916707911360950019906009736372475
# The log of generator
log_base = 12254631703448459925310872482420733238328496722625542353377102510498523314030

#sk1 = 13928748140329353458149027386124682916313564119545797633485277639327040560338

sk1 = (log_target * pow(log_base, -1, ell)) % ell

print("Using sk1 =", sk1, "(mod ell) for p1-side")


# 3. Smart's attack on anomalous curve over p2  → sk2
Fp2 = GF(p2)
E2  = EllipticCurve(Fp2, [a % p2, b % p2])

G2 = E2(Fp2(Gx), Fp2(Gy))
Y2 = E2(Fp2(Yx), Fp2(Yy))

# print("G2, Y2 on curve?", G2 in E2, Y2 in E2)
# print("order(E2) =", E2.order())  

def SmartAttack(P, Q, p_char):
    E = P.curve()
    # Randomized canonical lift
    Eqp = EllipticCurve(Qp(p_char, 2),
                        [ZZ(t) + randint(0, p_char) * p_char
                         for t in E.a_invariants()])

    # Lift P
    P_Qps = Eqp.lift_x(ZZ(P.xy()[0]), all=True)
    for P_Qp in P_Qps:
        if GF(p_char)(P_Qp.xy()[1]) == P.xy()[1]:
            break

    # Lift Q
    Q_Qps = Eqp.lift_x(ZZ(Q.xy()[0]), all=True)
    for Q_Qp in Q_Qps:
        if GF(p_char)(Q_Qp.xy()[1]) == Q.xy()[1]:
            break

    pP = p_char * P_Qp
    pQ = p_char * Q_Qp

    xP, yP = pP.xy()
    xQ, yQ = pQ.xy()

    phiP = -(xP / yP)
    phiQ = -(xQ / yQ)
    k   = phiQ / phiP
    return ZZ(k)

print("Running Smart's attack over p2...")
sk2 = SmartAttack(G2, Y2, p2)
print("sk2 =", sk2)
print("Check sk2*G2 == Y2 ?", sk2 * G2 == Y2)


# 4. Combine sk1 (mod ell) and sk2 (mod p2) 
print("gcd(ell, p2) =", gcd(ell, p2))
sk = crt(sk1, sk2, ell, p2)
print("Combined secret sk =", sk)


# 5. Use sk to decrypt enc (AES-CTR)

def inv_mod(x, m):
    return pow(x, -1, m)

def ec_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P != Q:
        m = ((y2 - y1) * inv_mod((x2 - x1) % p, p)) % p
    else:
        if y1 % p == 0:
            return None
        m = ((3 * x1 * x1 + a) * inv_mod((2 * y1) % p, p)) % p
    x3 = (m * m - x1 - x2) % p
    y3 = (m * (x1 - x3) - y1) % p
    return (x3, y3)

def ec_mul(k, P):
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = ec_add(R, Q)
        Q = ec_add(Q, Q)
        k >>= 1
    return R

G = (Gx % p, Gy % p)

print("Verify sk * G == Y over composite p...")
Y_candidate = ec_mul(sk, G)
print("matches Y ? ", Y_candidate == (Yx % p, Yy % p))

# Parse enc: tpk (128 bytes) || nonce (8 bytes) || ciphertext
tpk_bytes = enc[:128]
aes_part  = enc[128:]

tx, ty = bytes_to_point(tpk_bytes)
T = (tx % p, ty % p)

S = ec_mul(sk, T)   # shared secret
Sx, Sy = S
shared_bytes = int(Sx).to_bytes(64, 'big') + int(Sy).to_bytes(64, 'big')
key = sha256(shared_bytes).digest()

nonce = aes_part[:8]
ciphertext = aes_part[8:]

cipher = AES.new(key, AES.MODE_CTR, nonce=bytes(nonce))
flag = cipher.decrypt(bytes(ciphertext))
print("Flag:", flag)
