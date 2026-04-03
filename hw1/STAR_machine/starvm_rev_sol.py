from dataclasses import dataclass, field
from typing import List, Dict
import struct, io, sys

MAGIC = b"STARP"

def u8(b): return b & 0xff
def u16(b): return b & 0xffff
def u32(b): return b & 0xffffffff
def u64(b): return b & 0xffffffffffffffff



@dataclass
class StarFile:
    func_count: int
    storage_size: int
    program: bytes
    path: str = ""
    storage_values: List[int] = field(default_factory=list)
    func_offsets: List[int] = field(default_factory=list)

def disasm(code: bytes):
    out = []
    pc = 0
    def r8():
        nonlocal pc
        if pc >= len(code): raise EOFError
        b = code[pc]; pc += 1; return b
    def r32s():
        nonlocal pc
        b = struct.unpack_from("<i", code, pc)[0]; pc += 4; return b
    def r64():
        nonlocal pc
        b = struct.unpack_from("<Q", code, pc)[0]; pc += 8; return b
    mnem = {
        0x00:"RESET_STATE", 0x01:"PRINT_BANNER",
        0x10:"PUSH64", 0x11:"DROP",
        0x12:"DUP_AT", 0x13:"MEM_STORE", 0x14:"MEM_LOAD",
        0x20:"ADD", 0x21:"SUB", 0x22:"MUL", 0x23:"DIV",
        0x30:"AND", 0x31:"OR", 0x32:"XOR",
        0x40:"SET_TMP_SUB",
        0x41:"JUMP", 0x42:"JUMP_IF_TMP_ZERO", 0x43:"JUMP_IF_TMP_NONZERO",
        0x50:"SAVE_RET", 0x51:"RESTORE_RET",
        0x60:"READ_QWORD", 0x61:"PRINT_HEX32",
    }
    while pc < len(code):
        at = pc
        op = r8()
        if op == 0x10:
            out.append((at, f"{mnem[op]} 0x{r64():016x}"))
        elif op in (0x41,0x42,0x43,0x44,0x45):
            rel = r32s()
            tgt = pc + rel
            out.append((at, f"{mnem[op]} {rel:+d}  ; -> 0x{tgt:x}"))
        elif op == 0x12:
            out.append((at, f"{mnem[op]} {r8()}"))
        else:
            out.append((at, mnem.get(op, f"OP_{op:02x}")))
    return out


def load_starp(path: str) -> StarFile:
    with open(path, "rb") as f:
        buf = f.read()
    s = io.BytesIO(buf)
    if s.read(5) != MAGIC:
        raise RuntimeError("bad magic")

    def rd32() -> int:
        b = s.read(4)
        if len(b) != 4:
            raise RuntimeError()
        return struct.unpack("<I", b)[0]

    def rd64() -> int:
        b = s.read(8)
        if len(b) != 8:
            raise RuntimeError()
        return struct.unpack("<Q", b)[0]

    func_count = rd32()
    # Read function offset table (u32 each)
    func_offsets = [rd32() for _ in range(func_count)]

    storage_count = rd32()
    storage_values = [rd64() for _ in range(storage_count)]

    prog_len = rd32()
    program = s.read(prog_len)
    if len(program) != prog_len:
        raise RuntimeError()
    offs = list(func_offsets) + [len(program)]
    for i in range(len(offs) - 1):
        start, end = offs[i], offs[i+1]
        size = end - start
        print(f"------------ {i}: 0x{start:x}~0x{end:x}, size={size} bytes")
        for b in program[start:end]:
            print(f"{b:02x} ", end="")
        print()
    print('Storage:')
    for i, q in enumerate(storage_values):
        print(f"{i}: {struct.pack('<Q', q).hex()}")

    return StarFile(func_count, storage_count, program, path=path, storage_values=storage_values, func_offsets=func_offsets)

def main(argv):
    if len(argv) < 2:
        print("Usage: python starvm_emulator.py <starp>")
        return
    sf = load_starp(argv[1])
    code = sf.program
    print(f"Loaded .STARP: funcs={sf.func_count} storage_count={sf.storage_size} program_len={len(code)}")

    disassembled = disasm(code)
    for addr, line in disassembled:
        print(f"0x{addr:04x}: {line}")
        
    required = None

    required = [(sf.storage_values[i] ^ sf.storage_values[i+6]) & ((1<<64)-1) for i in range(6)]
    payload_le = b"".join(struct.pack("<Q", q) for q in required)
        
    ascii_s = payload_le.split(b"\x00", 1)[0]
        
    ascii_dec = ascii_s.decode("ascii")
    if ascii_dec:
        print("Required payload:", ascii_dec)

    # with open("./extracted_payload_required.bin", "wb") as f:
    #     f.write(payload_le)
    
    
    
if __name__ == "__main__":
    main(sys.argv)

