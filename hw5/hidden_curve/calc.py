import sys

p = 4841047389180898603681931927457617059503902228730507908664290636151379891432791293908610651130515418602997696101151879025398834332236351079293832887262591
p1 = 50328431029706963590066788904589636229306167394320135221224893949690750996743

G_bytes = b'\x0e\xdf`\xba1\xb7\xc3\xb3\xe0!"\'{\xfe\xafe\xc3\xa9\xc4\x06\xf2\x06\x9b\xb1\x1b\x1e\x19\xfbs\xf0$\xe6B*)[\x97\xd2G\x82-i\xa4S\x91\x16\xd4\xdeB\x1b\x1cZE(dp\xa1U\x14\x99\xfb<\xb2e$U\xfe\xe7G)\x06\x07\xd9\x7f7\x9eS$m#[\xabt\xb8tL\x9b\x1a\x9a\xc3\xc3\x02\xfd[.\xc3A\x14k\xdd\x88F\x8d\x84i\xa5\x18\xdd\x89\x8d)\xf4\xafeQ\xf29\x18\xda\xbc\xfb\xd5\x8d\xec\xe2Q>T'
Y_bytes = b'MHz\xcf\x11\xb7q,eB\xdf\xa6\x1b\xe7\x18\xab\xe5v\xd8\xb2\x02\x0b\x9f\xddOf\xd6_\x8d\x8a\xdb\xce\xdeH#xC\xb8\xec1\xb1E\xb7\xc2Wk\xa3S\xfc[\xfb\xddM\xc6{\xd6\x1f\xb8\xb8\x88\x04\xcaM\xdf6\xe87mM_\xce\x7f\xcd\xac\xa0\x9e\x85h\x8a\xd6X\xe4\xb9\xc6\xc5\xb6\xe1\xcf\xb1\x02.\xc6\x1eh\xb3\x9fVhk{\xcc\x8fSv\n\xc2\x96\x96L\x98\xf0\x150\xfa\xa5\x04\x95S+\xd2\xd5\xd4\x9bK\x85c<x'

Gx = int.from_bytes(G_bytes[:64], "big")
Gy = int.from_bytes(G_bytes[64:], "big")
Yx = int.from_bytes(Y_bytes[:64], "big")
Yy = int.from_bytes(Y_bytes[64:], "big")

def inv(a, n): 
    return pow(a, -1, n)

gx, gy = Gx % p1, Gy % p1
yx, yy = Yx % p1, Yy % p1

# a = (gy^2 - yy^2 - (gx^3 - yx^3)) / (gx - yx)
a = (((gy**2 - yy**2) - (gx**3 - yx**3)) * inv(gx - yx, p1)) % p1
b = (gy**2 - gx**3 - a * gx) % p1

# double root α of x^3 + a x + b (mod p1)
# For our special form, α satisfies 3α^2 + a = 0  from derivative
inv3 = inv(3, p1)
alpha_root = pow((-a * inv3) % p1, (p1 + 1) // 4, p1)  # sqrt(-a/3)

if (alpha_root**3 + a*alpha_root + b) % p1 != 0:
    alpha_root = (-alpha_root) % p1

# Third root β = -2α (because x^3 + ax + b = (x-α)^2(x-β) with no x^2 term)
beta_root = (-2 * alpha_root) % p1


# α - β = alpha_root - beta_root = 3 * alpha_root
alpha_minus_beta = (alpha_root - beta_root) % p1  # should equal 3*alpha_root
sqrt_ab = pow(alpha_minus_beta, (p1 + 1) // 4, p1)  # since p1 ≡ 3 (mod 4)

def map_to_mul_slide(x, y):
    """
    φ(P(x,y)) = (y + sqrt(α−β)*(x-alpha)) / (y - sqrt(α−β)*(x-alpha))  mod p1
    """
    x, y = x % p1, y % p1
    num = (y + sqrt_ab * (x - alpha_root)) % p1
    den = (y - sqrt_ab * (x - alpha_root)) % p1
    return (num * inv(den, p1)) % p1

base   = map_to_mul_slide(Gx, Gy)
target = map_to_mul_slide(Yx, Yy)

print("alpha (double root) =", alpha_root)
print("beta  (simple root) =", beta_root)
print("sqrt(alpha - beta)  =", sqrt_ab)
print("base   =", base)
print("target =", target)
print("p1     =", p1)
