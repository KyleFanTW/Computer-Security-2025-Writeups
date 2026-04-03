from dataclasses import dataclass, field
from typing import List, Dict
import struct, io, sys

MAGIC = b"STARP"

def u8(b): return b & 0xff
def u16(b): return b & 0xffff
def u32(b): return b & 0xffffffff
def u64(b): return b & 0xffffffffffffffff




@dataclass
class VM:
    code: bytes
    pc: int = 0
    sp: int = 0x1000
    lastb: int = 0
    tmp: int = 0
    storage_limit: int = 0
    stack: List[int] = field(default_factory=lambda: [0]*0x1000)
    mem: Dict[object, int] = field(default_factory=dict)
    stdin_tokens: List[int] = field(default_factory=list)  # values read by op 0x60
    stdout: List[str] = field(default_factory=list)        # lines print by op 0x61

# The VM part of the code, particular the op-codes, is heavily generated from GitHub Copilot, with manual fixes. 
# However, due to its auto-completing interface, I do not have the full transcript.

    def push(self, x:int):
        if self.sp == 0:
            raise RuntimeError("stack overflow (sp==0)")
        self.sp = u16(self.sp - 1)
        if self.sp >= 0x1000:
            raise RuntimeError("bad sp after push")
        self.stack[self.sp] = u64(x)

    def pop(self)->int:
        if self.sp >= 0x1000:
            raise RuntimeError("stack underflow")
        x = self.stack[self.sp]
        self.sp = u16(self.sp + 1)
        return u64(x)



    def op_00(self):  
        pass

    def op_01(self):  # PRINT_BANNER — host banner/seed message (no stack effect)
        # No side-effects in emulator core; safe no-op
        return

    def op_10(self):  # PUSH64 imm — ( -- x ) push immediate 64-bit value
        if self.pc + 8 > len(self.code):
            raise RuntimeError("code OOB in PUSHQ")
        imm, = struct.unpack_from("<Q", self.code, self.pc)
        self.pc += 8
        if self.sp == 0:
            raise RuntimeError("stack overflow")
        self.sp = u16(self.sp - 1)
        if self.sp >= 0x1000:
            raise RuntimeError("bad sp after push")
        self.stack[self.sp] = u64(imm)

    def op_11(self):  # DROP — ( x -- ) pop and discard top
        # just sp++
        if self.sp >= 0x1000:
            raise RuntimeError("stack underflow")
        self.sp = u16(self.sp + 1)

    def op_12(self):  # DUP_AT k — duplicate stack[sp + k] to top
        if self.pc + 1 > len(self.code):
            raise RuntimeError("code OOB in PICK")
        k = self.code[self.pc]
        self.pc += 1
        idx = self.sp + k
        if idx >= 0x1000:
            raise RuntimeError("PICK: out of range")
        if self.sp == 0:
            raise RuntimeError("stack overflow")
        self.sp = u16(self.sp - 1)
        self.stack[self.sp] = u64(self.stack[idx])

    def op_13(self):  # MEM_STORE — ( val addr -- ) write val to memory at addr
        # native pops two qwords: first the address (top), then the value (next),
        # and writes to a qword array at base. We mirror with a dict.
        if self.sp > 0x0FFE:  # need 2 items
            raise RuntimeError("Stack underflow")
        addr = self.stack[self.sp]        # peek top
        val  = self.stack[self.sp + 1]    # peek next
        # advance sp by 2 (drop both)
        self.sp = u16(self.sp + 2)
        self.mem[u64(addr)] = u64(val)
        # If the program writes to the well-known result cell 0x1e, treat that as "host exit".
        # Native code returns to the host at this point; our emulator can stop here too.
        if u64(addr) == 0x1e:
            # Expose the last decision (0/1) and end execution by jumping past the code.
            self.result = u64(val)
            self.pc = len(self.code)

    def op_14(self):  # MEM_LOAD — ( addr -- val ) read qword from memory at addr
        if self.sp >= 0x1000:
            raise RuntimeError("Stack underflow")
        addr = self.stack[self.sp]
        val = self.mem.get(u64(addr), 0)
        self.stack[self.sp] = u64(val)

    def _binop_inplace_next(self, f):
        a = self.pop()
        if self.sp >= 0x1000:
            raise RuntimeError("underflow during binop")
        idx = self.sp  # "next"
        self.stack[idx] = u64(f(a, self.stack[idx]))


    def op_20(self): self._binop_inplace_next(lambda a,b: b + a)   # ADD — ( b a -- b+a )
    def op_21(self): self._binop_inplace_next(lambda a,b: a - b)   # SUB — ( b a -- a-b )
    def op_30(self): self._binop_inplace_next(lambda a,b: a & b)   # BIT_AND
    def op_31(self): self._binop_inplace_next(lambda a,b: a | b)   # BIT_OR
    def op_32(self): self._binop_inplace_next(lambda a,b: a ^ b)   # BIT_XOR

    def op_22(self):  # MUL (mod 2^64)
        a = self.pop()
        if self.sp >= 0x1000: raise RuntimeError("underflow")
        idx = self.sp
        self.stack[idx] = u64(self.stack[idx] * a)

    def op_23(self):  # UDIV
        a = self.pop()
        if self.sp >= 0x1000: raise RuntimeError("underflow")
        b = self.stack[self.sp]
        if b == 0: raise RuntimeError("div by zero")
        self.stack[self.sp] = u64(a // b)


    def op_40(self):  # SET_TMP_SUB — tmp = a - b (top minus next), no stack change
        a = self.pop()                 # top
        if self.sp >= 0x1000:
            raise RuntimeError("underflow")
        b = self.stack[self.sp]        # next
        self.tmp = u64(a - b)

    def _read_rel32_target(self) -> int:
        if self.pc + 4 > len(self.code):
            raise RuntimeError("code OOB in branch")
        rel, = struct.unpack_from("<i", self.code, self.pc)
        tgt = self.pc + 4 + rel
        if tgt < 0 or tgt > len(self.code): raise RuntimeError("branch target OOB")
        return tgt

    def op_41(self):  
        pass

    def op_42(self):  
        pass

    def op_43(self):  # JNZ rel32 (tmp!=0)
        tgt = self._read_rel32_target()
        if self.tmp != 0:
            self.pc = tgt
        else:
            self.pc += 4

    def op_44(self):  
        pass

    def op_45(self):  
        pass

    def op_50(self):  # PACK: store return token for idx and update lastb, then call callee
        if self.sp >= 0x1000:
            raise RuntimeError("PACK: stack underflow")
        idx = self.stack[self.sp]  # peek
        if idx >= self.storage_limit:
            raise RuntimeError("PACK: idx >= storage_limit")
        # Construct packed token from the *current* lastb and current pc (the return site).
        token = u64((u64(self.lastb & 0xFF) << 32) | u32(self.pc))

        # Store token in the VM's storage array at 'idx'.
        self.mem[("storage", u64(idx))] = token

        # Native sets lastb to idx (if idx < 0x100). This also selects which slot UNPACK will use.
        if idx < 0x100:
            self.lastb = u8(idx)

        # CALL-like control transfer: jump to the callee entry inferred from bytecode layout.
        if idx == 1:
            self.pc = 0x0124  
        elif idx == 2:
            self.pc = 0x0167  

    def op_51(self):  # UNPACK: resume from token saved for current lastb
        idx = u64(self.lastb)
        token = self.mem.get(('storage', idx), 0)
        # High-bits (>=40) must be zero; otherwise error (mirrors native checks).
        if (token >> 40) != 0:
            raise RuntimeError("UNPACK: high bits must be zero")

        self.lastb = u8((token >> 32) & 0xFF)
        self.pc    = u32(token & 0xFFFFFFFF)
   

    # ---------- verifier helpers (0x60/0x61) ----------
    def op_60(self):  # READ_QWORD — read one 64-bit token from input ( -- x )
        x = self.stdin_tokens.pop(0) if self.stdin_tokens else 0
        self.push(u64(x))

    def op_61(self):  # PRINT_HEX32 — print low 32-bits as 0xXXXXXXXX ( x -- )
        x = self.pop()
        s = f"0x{(x & 0xffffffff):08x}"
        print(s)
        self.stdout.append(s)

    # ----------------- fetch/execute -----------------
    def step(self) -> int:
        if self.pc >= len(self.code):
            return 0
        op = self.code[self.pc]
        self.pc += 1
        handlers = {
            0x00:self.op_00, 0x01:self.op_01,
            0x10:self.op_10, 0x11:self.op_11, 0x12:self.op_12, 0x13:self.op_13, 0x14:self.op_14,
            0x20:self.op_20, 0x21:self.op_21, 0x22:self.op_22, 0x23:self.op_23,
            0x30:self.op_30, 0x31:self.op_31, 0x32:self.op_32,
            0x40:self.op_40, 0x41:self.op_41, 0x42:self.op_42, 0x43:self.op_43, 0x44:self.op_44, 0x45:self.op_45,
            0x50:self.op_50, 0x51:self.op_51,
            0x60:self.op_60, 0x61:self.op_61,
        }
        if op not in handlers:
            raise RuntimeError(f"unimplemented opcode 0x{op:02x}")
        handlers[op]()
        return op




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

def split_bytes(code: bytes):
    lines = []
    pc = 0
    n = len(code)
    while pc < n:
        at = pc
        op = code[pc]
        pc += 1
        if op == 0x10:  # PUSHQ imm64
            need = 8
            take = min(need, n - pc)
            pc += take
        elif op in (0x41, 0x42, 0x43, 0x44, 0x45):  # rel32
            need = 4
            take = min(need, n - pc)
            pc += take
        elif op == 0x12:  # PICK imm8
            need = 1
            take = min(need, n - pc)
            pc += take
        # else: no immediates
        lines.append((at, code[at:pc]))
        if pc > n:
            break
    return lines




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
        try:
            lines = disasm(program[start:end])
            print("--- Disassembly (one instruction per line) ---")
            for at, text in lines:
                # Print absolute offset within the program for easier cross-ref
                print(f"0x{start+at:04x}: {text}")
        except Exception as e:
            print(f"[warn] disasm failed for Function {i}: {e}")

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

    vm = VM(code=code, storage_limit=sf.storage_size)
    vm.stdin_tokens = [0]*6

    if sf.storage_values:
        for i, q in enumerate(sf.storage_values):
            vm.mem[i] = u64(q)
        print(f"read mem[0..{len(sf.storage_values)-1}] from storage.")

    # Initialize
    for i in range(0x10, 0x1a):
        vm.mem[i] = 0


    steps = 0
    while vm.pc < len(vm.code):
        at = vm.pc
        op = vm.step()
        steps += 1
        print(f"[{steps:04}] pc=0x{at:04x} op=0x{op:02x} sp=0x{vm.sp:04x} tmp=0x{vm.tmp:016x}")
        if op in (0x41,0x42,0x43):
            print(f"      -> pc now 0x{vm.pc:04x}")

    print("Final state:")
    print(f"pc=0x{vm.pc:04x} sp=0x{vm.sp:04x} tmp=0x{vm.tmp:016x} lastb=0x{vm.lastb:02x}")
    top = vm.stack[vm.sp:min(0x1000, vm.sp+8)]
    print("stack[top..]:", [f"0x{x:016x}" for x in top])
    if getattr(vm, "stdout", None):
        print("VM stdout:")
        for line in vm.stdout:
            print(line)


    

    required = None
    if all(k in vm.mem for k in range(12)):
        required = [(vm.mem[i] ^ vm.mem[i+6]) & ((1<<64)-1) for i in range(6)]
        payload_le = b"".join(struct.pack("<Q", q) for q in required)
        print("qwords:", [f"0x{q:016x}" for q in required])
        
        ascii_s = payload_le.split(b"\x00", 1)[0]
        
        ascii_dec = ascii_s.decode("ascii")
        if ascii_dec:
            print("Required payload:", ascii_dec)

        # with open("./payload.bin", "wb") as f:
        #     f.write(payload_le)
    
    
    
if __name__ == "__main__":
    main(sys.argv)

