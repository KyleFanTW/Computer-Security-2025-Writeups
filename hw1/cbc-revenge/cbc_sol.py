from typing import List, Optional, Tuple
from pwn import remote
import itertools

BLOCK = 16
RETRIES = 1

HOST = "10.113.0.1"
PORT = 35001


class NetworkOracle:
    def __init__(self, host: str, port: int):
        self.r = remote(host, port)
        line = self.r.recvline()
        if not line:
            raise RuntimeError()
        self.initial_hex = line.strip().decode()
        self._cache = {}

    def query(self, data: bytes) -> bool:
        if data in self._cache:
            return self._cache[data]

        attempts = max(1, RETRIES)
        result = False
        for _ in range(attempts):
            try:
                self.r.sendline(data.hex().encode())
                resp = self.r.recvline()
            except EOFError:
                resp = b""
            if not resp:
                result = False
                continue
            try:
                resp_s = resp.strip().decode()
            except Exception:
                resp_s = ""
            result = resp_s.startswith("Well received")
            break

        self._cache[data] = result
        return result

    def close(self) -> None:
        self.r.close()


def checksum(data: bytes) -> int:
    chk = 0
    for x in data:
        chk ^= x
        chk = (13 * chk + 37) & 0xF
    return chk


def split_blocks(b: bytes, block_size: int = BLOCK) -> List[bytes]:
    return [b[i : i + block_size] for i in range(0, len(b), block_size)]




def find_block_candidates(
    oracle: NetworkOracle, C_prev_orig: bytes, C: bytes
) -> List[Tuple[bytes, bytes, int]]:
    C_prev_b = bytearray(C_prev_orig)
    inter = [None] * BLOCK
    found_intermediates = set()  # for O(1) membership checks
    found_pairs: List[Tuple[bytes, bytes, int]] = []

    def pad_validate(intermediate_block: bytes) -> Optional[int]:
        
        pad_byte = ((BLOCK - 1) << 4) | 0x0
        mod = bytearray(C_prev_b)
        for j in range(BLOCK):
            mod[j] = intermediate_block[j] ^ pad_byte
        payload = bytes(mod) + bytes(C)
        if oracle.query(payload):
            return 0
        return None

    def probe_accepts(pos: int, guess: int, chk: int) -> bool:
        """
        Test whether setting inter[pos] = guess is consistent with the oracle
        given we have already set inter[pos+1..] (suffix).
        """
        rem = BLOCK - pos
        pad_byte = ((rem - 1) << 4) | chk
        mod = bytearray(C_prev_b)
        # set the guessed position
        mod[pos] = guess ^ pad_byte
        # set known suffix positions
        for j in range(pos + 1, BLOCK):
            if inter[j] is None:
                return False
            mod[j] = inter[j] ^ pad_byte
        payload = bytes(mod) + bytes(C)
        return oracle.query(payload)

    last_pos = BLOCK - 1
    last_cands = []
    print("Gathering last-byte candidates...")
    for chk in range(16):
        pad_byte = ((0) << 4) | chk  # rem = 1 -> (rem-1) = 0
        for guess in range(256):
            mod = bytearray(C_prev_b)
            mod[last_pos] = guess ^ pad_byte
            payload = bytes(mod) + bytes(C)
            if oracle.query(payload):
                last_cands.append(guess)
    # deduplicate last candidates while preserving order
    seen_last = set()
    last_cands = [g for g in last_cands if not (g in seen_last or seen_last.add(g))]
    print(f"last byte candidates ({len(last_cands)}): {last_cands}")
    if not last_cands:
        raise RuntimeError("No candidates found for block")

    def collect(pos: int):
        if pos < 0:
            inter_bytes = bytes(inter)
            if inter_bytes in found_intermediates:
                return
            chk = pad_validate(inter_bytes)
            if chk is not None:
                found_intermediates.add(inter_bytes)
                P_block = bytes([inter_bytes[i] ^ C_prev_b[i] for i in range(BLOCK)])
                found_pairs.append((P_block, inter_bytes, chk))
                print(f"[debug] recorded intermediate (chk=0x{chk:x}) P={P_block.hex()}")
            return

        
        candidates = []
        seen_local = set()
        for chk in range(16):
            for guess in range(256):
                if probe_accepts(pos, guess, chk):
                    if guess not in seen_local:
                        candidates.append(guess)
                        seen_local.add(guess)

        if not candidates:
            return
        for g in candidates:
            inter[pos] = g
            collect(pos - 1)
            inter[pos] = None

    # try each last candidate and collect
    for g in last_cands:
        inter[last_pos] = g
        collect(last_pos - 1)
        inter[last_pos] = None

    print(f"found {len(found_pairs)} candidate plaintext(s) for this block")
    return found_pairs


def extract_plaintexts(oracle: NetworkOracle) -> List[bytes]:
    raw = bytes.fromhex(oracle.initial_hex)
    iv = raw[:BLOCK]
    ct = raw[BLOCK:]
    blocks = [iv] + split_blocks(ct)
    num_cipher_blocks = len(blocks) - 1
    print(f"total ciphertext blocks: {num_cipher_blocks}")

    # for each cipher block, find candidates
    per_block_candidates: List[List[Tuple[bytes, bytes, int]]] = []
    for bi in range(1, len(blocks)):
        C_prev = blocks[bi - 1]
        C = blocks[bi]
        print(f"enumerating candidates for block {bi}/{num_cipher_blocks} ...")
        pairs = find_block_candidates(oracle, C_prev, C)
        if not pairs:
            raise RuntimeError(f"No candidates found for block {bi}")
        per_block_candidates.append(pairs)

    
    # iterate combinations
    valid_plaintexts: List[bytes] = []
    for idx, combo in enumerate(itertools.product(*per_block_candidates)):
        # combo is tuple of (P_block, inter, chk) for each block in order
        P_blocks = [item[0] for item in combo]  
        recovered = b"".join(P_blocks)
        # recovered currently contains decrypted bytes for all ciphertext blocks (includes padding)
        # validate custom padding: last byte encodes rem and chk
        last = recovered[-1]
        rem = (last >> 4) + 1
        if rem <= 0 or rem > BLOCK:
            continue
        padding_byte = last
        if recovered[-rem:] != bytes([padding_byte]) * rem:
            continue
        plain = recovered[:-rem]
        chk_nibble = last & 0xF
        if checksum(plain) != chk_nibble:
            continue
        
        valid_plaintexts.append(plain)
       

    print(f"found {len(valid_plaintexts)} valid plaintext candidate(s)")
    return valid_plaintexts


def main():
    oracle = NetworkOracle(HOST, PORT)
    print("Initial (iv|ct):", oracle.initial_hex)
    candidates = extract_plaintexts(oracle)
    for i, p in enumerate(candidates):
        print(f"Candidate #{i}: {p!r}")

    if not candidates:
        print("No valid plaintext candidates found.")
    oracle.close()


if __name__ == "__main__":
    main()