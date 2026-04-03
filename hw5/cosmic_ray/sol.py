#!/usr/bin/env python3
import multiprocessing as mp
import time
from pwn import *
import gmpy2
from gmpy2 import mpz, powmod, invert
from math import comb

E = 0x1337  # 4919
B = 1 << 20

def strip(p, MOD):
    """Remove leading zero coeffs modulo MOD"""
    while p and p[-1] % MOD == 0:
        p.pop()
    return p

def deg(p):
    return len(p) - 1 if p else -1

def scale(a, s, MOD):
    return strip([(ai * s) % MOD for ai in a], MOD)

def divmod_poly(a, b, MOD):
    a = a[:]  # copy
    strip(a, MOD)
    strip(b, MOD)
    db = deg(b)
    if db < 0:
        raise ZeroDivisionError("division by zero polynomial")

    lc_b = b[db]
    try:
        inv_lc_b = pow(lc_b, -1, MOD)
    except ValueError:
        return None, None

    qa = [0] * max(1, deg(a) - db + 1)
    while deg(a) >= db and deg(a) >= 0:
        da = deg(a)
        coeff = (a[da] * inv_lc_b) % MOD
        shift = da - db
        qa[shift] = coeff
        for i in range(db + 1):
            a[i + shift] = (a[i + shift] - coeff * b[i]) % MOD
        strip(a, MOD)
    return strip(qa, MOD), strip(a, MOD)

def gcd_poly(a, b, MOD):
    """Euclidean GCD over Z_n[x]; returns monic gcd or [] on failure."""
    a = strip(a[:], MOD)
    b = strip(b[:], MOD)
    while b:
        q, r = divmod_poly(a, b, MOD)
        if q is None:
            # division broke due to non-invertible leading coeff
            return []
        a, b = b, r
    if not a:
        return []
    try:
        inv_lc = pow(a[-1], -1, MOD)
    except ValueError:
        return []
    return scale(a, inv_lc, MOD)

# Precompute binomial coefficients for e = 17
binoms = [comb(17, i) for i in range(18)]

def poly_X_plus_k_pow_e(k, MOD):
    """
    Coefficients of (X + k)^17 modulo MOD, as [a0, a1, ..., a17].
    """
    k_mod = k % MOD
    k_pows = [1]
    for _ in range(17):
        k_pows.append((k_pows[-1] * k_mod) % MOD)
    coeffs = [(binoms[i] * k_pows[17 - i]) % MOD for i in range(18)]
    return strip(coeffs, MOD)

def idx_to_k(idx):
    if idx == 0:
        return 0
    d = (idx + 1) // 2
    sign = 1 if (idx % 2 == 1) else -1
    return sign * d

# ================== Stage 1: Franklin–Reiter ==================

def fr_worker(args):
    """
    Round-robin over indices: worker_id processes idx = worker_id, worker_id+num_procs, ...
    Each idx is mapped to k via idx_to_k.
    """
    worker_id, total, num_procs, n_val, c1_val, c2_val, stats_dict = args

    f1 = [(-c1_val) % n_val] + [0] * 16 + [1]

    start_time = time.time()
    processed = 0

    for idx in range(worker_id, total, num_procs):
        k = idx_to_k(idx)

        f2 = poly_X_plus_k_pow_e(k, n_val)
        if not f2:
            continue
        f2[0] = (f2[0] - c2_val) % n_val

        g = gcd_poly(f1, f2, n_val)
        processed += 1

        if deg(g) != 1:
            continue

        try:
            inv_a1 = pow(g[1], -1, n_val)
        except ValueError:
            continue

        m1 = (-g[0] * inv_a1) % n_val
        if pow(m1, 17, n_val) == c1_val:
            elapsed = time.time() - start_time
            speed = processed / elapsed if elapsed > 0 else 0
            stats_dict[worker_id] = {
                'processed': processed,
                'time': elapsed,
                'speed': speed,
                'found': True
            }
            return (k, m1)

    elapsed = time.time() - start_time
    speed = processed / elapsed if elapsed > 0 else 0
    stats_dict[worker_id] = {
        'processed': processed,
        'time': elapsed,
        'speed': speed,
        'found': False
    }
    return None

def find_m1(n_val, c1_val, c2_val):
    print("Franklin-Reiter search...")
    total = 2 * B - 1          # indices 0..2B-2 cover k in [-(B-1), +(B-1)]
    num_procs = max(2, min( mp.cpu_count(), 48))

    manager = mp.Manager()
    stats_dict = manager.dict()

    tasks = [
        (i, total, num_procs, n_val, c1_val, c2_val, stats_dict)
        for i in range(num_procs)
    ]

    print(f"Searching {total} candidates with {len(tasks)} workers")

    start_time = time.time()
    result = None

    with mp.Pool(num_procs) as pool:
        for res in pool.imap_unordered(fr_worker, tasks):
            if res:
                result = res
                pool.terminate()
                break

    times = time.time() - start_time

    # Print worker stats
    total_processed = 0
    for wid in sorted(stats_dict.keys()):
        s = stats_dict[wid]
        total_processed += s['processed']
        print(f"Found with worker {wid}: processed={s['processed']} time={s['time']:.2f}s speed={s['speed']:.2f} it/s")

    if result:
        print(f"Found k = {result[0]}, m1 = {result[1]} in {times:.2f}s ")
        return result[1]

    raise RuntimeError("Stage 1 failed")

def solve_discrete_log_bsgs(base, target, mod, limit):
    """
    Solves base^x = target mod n for x < lim using BSGS
    """
    m = int(limit**0.5) + 1
    table = {}

    curr = 1
    for j in range(m):
        table[curr] = j
        curr = (curr * base) % mod

    inv_base = pow(base, -1, mod)
    giant_step = pow(inv_base, m, mod)

    # Giant steps
    curr = target
    for i in range(m):
        if curr in table:
            return i * m + table[curr]
        curr = (curr * giant_step) % mod
    
    return None


def find_x(m1, n_val, E_val=0x1337):
    print("Search for r1...")

    # M = T - 17*r1  =>  42^(T - 17*r1) = 1  =>  (42^17)^r1 = 42^T
    T = 17 * m1 - 1
    
    # Setup G^r1 = H
    G = pow(42, 17, n_val)
    H = pow(42, T, n_val)
    
    # Search limit B = 1 << 20
    limit = 1 << 20
    
    start = time.time()
    r1 = solve_discrete_log_bsgs(G, H, n_val, limit)
    
    if r1 is None:
        raise ValueError("BSGS failed to find r1")
        
    print(f"Found r1 = {r1}")
    
    # Reconstruct x
    M = T - 17 * r1
    try:
        inv = invert(E_val, M)
        x = pow(42, int(inv), n_val)
        return x
    except ZeroDivisionError:
        print("Found r1 but M was not coprime to E.")
        return None



total_start = time.time()

HOST = 'localhost'
PORT = 9999

conn = remote(HOST, PORT)

n_line = conn.recvline().decode().strip()
e_line = conn.recvline().decode().strip()
c1_line = conn.recvline().decode().strip()
c2_line = conn.recvline().decode().strip()

n_val = int(n_line.split("=")[1].strip())
c1_val = int(c1_line.split("=")[1].strip())
c2_val = int(c2_line.split("=")[1].strip())

print(f"Received n  = {str(n_val)[:50]}...")
print(f"Received c1 = {str(c1_val)[:50]}...")
print(f"Received c2 = {str(c2_val)[:50]}...")

m1 = find_m1(n_val, c1_val, c2_val)
x = find_x(m1, n_val)

print(f"Sending x to server: {x}")
conn.sendlineafter(b"x = ", str(x).encode())

response = conn.recvall(timeout=5).decode().strip()

total_time = time.time() - total_start

print(f"Total time: {total_time:8.2f}s")
print(f"Server response: {response}")
conn.close()
