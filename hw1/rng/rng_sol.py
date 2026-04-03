INPUT_PATH = "/Users/kyle/pwn/rng_3b2a8208a9b7e039/output.txt"


from typing import List, Tuple


from gf2bv import LinearSystem
from gf2bv.crypto.mt import MT19937 as GF_MT19937


def bytes2bits(bs: bytes) -> List[int]:
    bits: List[int] = []
    for b in bs:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def bits2bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        chunk = bits[i : i + 8]
        for bit in chunk:
            b = (b << 1) | (bit & 1)
        if len(chunk) < 8:
            b <<= 8 - len(chunk)
        out.append(b)
    return bytes(out)


def berlekamp_massey(bits: List[int]) -> Tuple[int, List[int]]:
    C = [1]
    B = [1]
    L = 0
    m = -1
    for N in range(len(bits)):
        d = bits[N]
        for i in range(1, L + 1):
            d ^= (C[i] & bits[N - i])
        if d == 0:
            continue
        T = C[:]
        shift = N - m
        if len(C) < len(B) + shift:
            C += [0] * (len(B) + shift - len(C))
        for i in range(len(B)):
            C[i + shift] ^= B[i]
        if 2 * L <= N:
            L = N + 1 - L
            B = T
            m = N
    while len(C) > 1 and C[-1] == 0:
        C.pop()
    return L, C


def lfsr_predict(C: List[int], init_tail: List[int], k: int) -> List[int]:
    L = len(C) - 1
    if len(init_tail) < L:
        raise ValueError("init_tail must contain at least L bits")
    s = init_tail[-L:].copy()
    out: List[int] = []
    for _ in range(k):
        nxt = 0
        for i in range(1, L + 1):
            nxt ^= (C[i] & s[-i])
        s.append(nxt)
        out.append(nxt)
    return out


def recover_mt_1bit(observed_bits: List[int]):
    needed = 624 * 32
    use = min(len(observed_bits), needed + 64)
    lin = LinearSystem([32] * 624)
    mt_syms = list(lin.gens())
    mt = GF_MT19937(mt_syms)
    zeros = []
    for b in observed_bits[:use]:
        zeros.append(mt.getrandbits(1) ^ b)
    sol = lin.solve_one(zeros)
    if sol is None:
        raise RuntimeError("Failed to recover MT state from observed bits")
    return list(sol), use


def solve(blob: bytes) -> bytes:
    
    p1 = blob[:4096]
    p2 = blob[4096:8192]
    c = blob[8192:]

    bits1 = bytes2bits(p1)
    bits2 = bytes2bits(p2)

    # do merlekamp-massey on p1 
    L, C = berlekamp_massey(bits1)
    # do gf2bv MT state recovery from p2 
    mt_words, used2 = recover_mt_1bit(bits2)

    # Prepare RNG2 generator advanced to the end of p2
    mt = GF_MT19937(mt_words[:])
    # advance by used2 bits first
    for _ in range(used2):
        mt.getrandbits(1)
    # consume remaining bits in p2 to align to start of mask
    rem2 = len(bits2) - used2
    for _ in range(rem2):
        mt.getrandbits(1)

    n_flag_bits = len(c) * 8
    pred_r1_bits = lfsr_predict(C, bits1[-L:], n_flag_bits)
    pred_r2_bits = [mt.getrandbits(1) for _ in range(n_flag_bits)]
    pred_combined_bits = [a ^ b for a, b in zip(pred_r1_bits, pred_r2_bits)]
    rand_mask = bits2bytes(pred_combined_bits)

    flag = bytes(ci ^ ri for ci, ri in zip(c, rand_mask))
    return flag


def main():
    with open(INPUT_PATH, "r") as f:
        hx = f.read().strip()
    blob = bytes.fromhex(hx)

    print(solve(blob).decode())



if __name__ == "__main__":
    main()
