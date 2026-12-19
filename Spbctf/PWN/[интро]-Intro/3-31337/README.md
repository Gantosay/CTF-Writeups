# SPBCTF — 3-31337

## Challenge Overview

The challenge binary is named `mc3`. Its goal is to perform an obfuscated calculation and check whether the result equals **31337**.

If the result matches the expected value, the program executes a hidden flag routine. Otherwise, it prints a failure message.

The interesting part is that both the calculation and the flag routine are implemented using a **custom bytecode virtual machine**, which makes the disassembly look far more intimidating than the actual challenge requires. For an introductory challenge, we do not need to fully reconstruct the VM's bytecode: understanding `main()` and locating the final comparison is enough to reach the success path with a one-register GDB edit. We go a good deal further than that here, though, and reverse the VM's instruction set far enough to label most of its opcodes — because once you see the pattern, the "complicated" disassembly stops being scary.

---

## 1. Initial Binary Inspection

```bash
file mc3
```

```text
mc3: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
     interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, not stripped
```

### Security properties

Rather than quoting a `checksec` run blindly, every line below is backed by the ELF headers themselves:

```bash
readelf -h  mc3 | grep Type               # EXEC            -> no PIE
readelf --dyn-syms mc3 | grep stack_chk   # (no output)      -> no canary
readelf -lW mc3 | grep GNU_STACK          # RW               -> NX enabled
readelf -lW mc3 | grep GNU_RELRO          # present
readelf -d  mc3 | grep -i bind            # (no BIND_NOW)    -> partial RELRO
```

| Protection | Status | Evidence |
|---|---|---|
| Architecture | amd64 | `readelf -h` |
| RELRO | **Partial** | `GNU_RELRO` segment exists, but no `BIND_NOW` flag in `.dynamic` |
| Stack Canary | **None** | no `__stack_chk_fail` import anywhere |
| NX | **Enabled** | `GNU_STACK` segment is `RW`, not `RWE` |
| PIE | **Disabled** | ELF type is `EXEC`, not `DYN` — every address below is fixed and reproducible |

None of this actually matters for solving the challenge — there is no memory-corruption bug here — but **no PIE** is what makes every address quoted in this write-up stable across runs, which is what lets us hardcode a breakpoint address with confidence.

### Symbols

The binary is unstripped, and the function names are self-describing once you ignore the generated VM plumbing:

```text
00000000004004f0 T main
0000000000402f00 T obfuscated_calculate_something
0000000000400680 T obfuscated_give_flag
0000000000403b70 T megaInit
0000000000403bb0 T HUEC
```

Everything else in the symbol table (`_1_stringEncoder`, `_3_obfuscated_give_flag_block_N`, `_7_..._split_N`, `encodeStrings_litStrN_i$nit`) is generated scaffolding from an obfuscating source-to-source transformer (the same family of transforms — literal encoding and "virtualization" — used in the companion challenge `mc2`). We don't need to know the tool by name to solve this; we just need to recognize the pattern so the size of the disassembly doesn't intimidate us.

---

## 2. Running the Program

```bash
./mc3
```

```text
Let's do some important calculations...
Result: 1241064657
It's not eleet, so it's not worth a flag
```

The program performs a calculation, prints the result, and checks whether it is the expected value. `1241064657 != 31337`, so the flag routine is never reached.

The phrase **"eleet"** is a direct hint: the expected number is **31337**, the classic "leet"/"elite" number from hacker culture — and as we'll see later, the challenge author leans on this theme again in the flag text itself.

---

## 3. Analyzing `main()`

The decision logic lives entirely in `main`, at `0x4004f0`:

```asm
00000000004004f0 <main>:
  4004f0: push   rbp
  4004f1: mov    rbp,rsp
  4004f4: sub    rsp,0x10

  4004f8: mov    DWORD PTR [rbp-0x4],0x0

  ; ---- intro message -----------------------------------------------------
  4004ff: movabs rdi,0x403c64              ; "Let's do some important calculations...\n"
  400509: mov    al,0x0
  40050b: call   4003f0 <printf@plt>
  400510: mov    DWORD PTR [rbp-0xc],eax   ; printf's return value, unused

  ; ---- run the VM ----------------------------------------------------------
  400513: mov    al,0x0
  400515: call   402f00 <obfuscated_calculate_something>
  40051a: mov    DWORD PTR [rbp-0x8],eax   ; <-- save the VM's result (EAX)

  ; ---- print it -------------------------------------------------------------
  40051d: mov    esi,DWORD PTR [rbp-0x8]
  400520: movabs rdi,0x403c8d              ; "Result: %d\n"
  40052a: mov    al,0x0
  40052c: call   4003f0 <printf@plt>

  ; ---- the comparison that decides everything --------------------------------
  400531: cmp    DWORD PTR [rbp-0x8],0x7a69
  400538: je     400554                    ; equal -> success path

  ; ---- failure branch ----------------------------------------------------------
  40053e: movabs rdi,0x403c99              ; "It's not eleet, so it's not worth a flag\n"
  40054a: call   4003f0 <printf@plt>
  40054f: jmp    400570

  ; ---- success branch ------------------------------------------------------------
  400554: movabs rdi,0x403cc3              ; "OK, looks like you're aligible for a flag!\n"
  400560: call   4003f0 <printf@plt>
  400565: mov    edi,DWORD PTR [rbp-0x8]   ; pass the result as argument
  400568: mov    DWORD PTR [rbp-0x10],eax
  40056b: call   400680 <obfuscated_give_flag>

  400570: mov    eax,DWORD PTR [rbp-0x4]
  400573: add    rsp,0x10
  400577: pop    rbp
  400578: ret
```

All four format strings were pulled straight from `.rodata` (including the author's own typo, which the disassembly preserves faithfully):

```text
0x403c64  "Let's do some important calculations...\n"
0x403c8d  "Result: %d\n"
0x403c99  "It's not eleet, so it's not worth a flag\n"
0x403cc3  "OK, looks like you're aligible for a flag!\n"
```

### Reconstructed C

```c
int main(void)
{
    int ret = 0;

    printf("Let's do some important calculations...\n");

    int result = obfuscated_calculate_something();
    printf("Result: %d\n", result);

    if (result == 0x7a69) {                 // 0x7a69 = 31337
        printf("OK, looks like you're aligible for a flag!\n");
        obfuscated_give_flag(result);
    } else {
        printf("It's not eleet, so it's not worth a flag\n");
    }
    return ret;
}
```

### The key instructions

```asm
cmp    DWORD PTR [rbp-0x8],0x7a69
je     400554
```

`0x7a69` in decimal is `31337` — exactly the number the failure message hints at. `je` takes the success branch only when the **Zero Flag** is set by the comparison, i.e. only when the stored result equals `31337`.

Crucially, the value being compared is the **return value of `obfuscated_calculate_something()`**, caught by the standard x86-64 integer-return convention (return value in `EAX`) at:

```asm
400515: call 402f00 <obfuscated_calculate_something>
40051a: mov  DWORD PTR [rbp-0x8],eax     ; <-- the exact instant we can intervene
```

Between these two instructions, `EAX` holds the freshly computed (and currently *wrong*) result. Nothing has consumed it yet. If we change `EAX` here, the program stores *our* value instead of the VM's, and every instruction downstream — the `printf("Result: %d\n", ...)`, the `cmp`, the `je`, and the argument passed into `obfuscated_give_flag` — all operate on the number we chose.

This single observation is the entire challenge: **we never need to understand what the VM computes, only where its answer lands.**

---

## 4. Understanding the Obfuscated Calculation Function

`obfuscated_calculate_something` (`0x402f00`) does not perform a direct x86-64 calculation. Instead, it implements its own tiny **bytecode interpreter**: it fetches opcodes from a private instruction stream, dispatches them through a jump table, and executes handler code that manipulates its own private stack. This is a classic "virtualizing" obfuscation transform — the real arithmetic is hidden as *data* (bytecode) rather than as ordinary machine instructions, so there's nothing for a linear disassembly read-through to show you.

### 4.1 Initializing the VM

```asm
402f00: push   rbp
402f01: mov    rbp,rsp
402f04: sub    rsp,0x420                  ; 0x420 bytes of VM scratch space

402f0b: lea    rdi,[rbp-0x3c0]            ; VM-local scratch area
402f12: lea    rsi,[rbp-0x3c8]            ; &sp  (pointer to the VM's stack pointer)
402f19: lea    rdx,[rbp-0x3d0]            ; &pc  (pointer to the VM's program counter)
402f20: call   403ad0                     ; init helper
```

The init helper sets:

```asm
403ad0: mov    rax,[rbp-0x8]        ; scratch area
403ad4: mov    rcx,[rbp-0x10]       ; &sp
403ad8: mov    [rcx],rax            ; sp = scratch area (empty VM stack)

403adc: mov    rax,[rbp-0x18]       ; &pc
403aef: movabs rcx,0x606030         ; <-- the calculation's bytecode lives here
403af9: mov    [rax],rcx            ; pc = 0x606030
```

So, concretely:

```text
pc  (VM instruction pointer) = 0x606030    (a bytecode blob in .data)
sp  (VM stack pointer)       = a 0x3c0-byte scratch buffer on main's own stack
```

### 4.2 Fetch–decode–dispatch

```asm
402f25: mov    rax,[rbp-0x3d0]            ; pc
402f2c: movzx  ecx,BYTE PTR [rax]         ; opcode = *pc
402f2f: add    ecx,0xfffffffa             ; opcode -= 6
402f34: sub    ecx,0xf9                   ; (opcode-6) - 249, sets flags
402f41: ja     403ac4                     ; out of 0..249 range -> loop (effectively a no-op/trap)
402f47: mov    rax,[rbp-0x410]
402f4e: mov    rcx,[rax*8+0x404680]       ; handler = jump_table[opcode-6]
402f56: jmp    rcx
```

This is textbook **computed dispatch**: instead of a chain of `if`/`switch` comparisons, the VM reads one byte, subtracts a bias (6), range-checks it against 250, and jumps through an 8-byte-per-entry table at `0x404680` straight to the handler. Every handler, after doing its work, jumps back to `0x403ac4`, which simply re-enters the loop at `0x402f25` — so the whole function is, structurally:

```c
for (;;) {
    switch (*pc) {          // only 6..255 are checked; most unused bytes fall through to the loop
        case OP_x: ... ; break;
        ...
    }
}
```

### 4.3 Extracting the real instruction set

The table at `0x404680` has 250 slots (one per possible opcode byte 6–255), but a quick dump of the raw pointers shows that **214 of the 250 entries point at the same address** (`0x403ac4`, the "loop back and fetch again" target) — meaning only **36 opcode values** actually do anything. This is deliberate: Tigress-style virtualization assigns handler code to a sparse, effectively-random subset of the 256 possible byte values, so that the "opcode numbers" carry no semantic pattern a human could guess (opcode `0x06` and opcode `0xff` can be completely unrelated operations).

Extracting and decoding those 36 real handlers (reading each one's actual x86-64 body rather than guessing from its name) gives the following instruction set:

| Opcode | Handler addr | Operation | Notes |
|---|---|---|---|
| `0x06` | `0x403812` | **XOR** (32-bit) | binary op, pops 2, pushes 1 |
| `0x09` | `0x4031e4` | **STORE32** | `*addr = value`, pops 2 |
| `0x20` | `0x403799` | **IMUL** (32-bit) | |
| `0x23` | `0x40372f` | conditional codegen helper | reads an embedded word and branches; likely part of how the compiler lowered a short-circuit `&&`/`||` into bytecode |
| `0x25` | `0x403492` | **JMP** (unconditional, relative) | displacement is read directly from the bytecode stream: `pc += *(int32*)pc` |
| `0x26` | `0x40301c` | **OR** (64-bit) | |
| `0x3b` | `0x4035ef` | **ADD** (64-bit), variant 2 | |
| `0x42` | `0x403431` | **PUSH address-of-local** | computes `scratch_base + embedded_offset` and pushes the *address* |
| `0x4c` | `0x403069` | **SUB** (32-bit) | |
| `0x4e` | `0x402f58` | **RETURN** | pops the top value into `EAX`, tears down the VM frame, real `ret` |
| `0x53` | `0x40356b` | **PUSH_IMM32**, variant 2 | reads a 4-byte literal from the bytecode stream |
| `0x5d` | `0x403a7c` | **XOR** (64-bit) | |
| `0x6a` | `0x4034f3` | **LOAD_BYTE** | dereferences the pointer on top of stack, replaces it with the byte it points to |
| `0x6e` | `0x403227` | **PUSH_IMM32**, variant 1 | |
| `0x6f` | `0x402fcf` | **AND** (64-bit) | |
| `0x71` | `0x403152` | **ADD** (64-bit), variant 1 | |
| `0x83` | `0x40319f` | **STORE64**, variant 2 | |
| `0x84` | `0x4036bc` | conditional codegen helper | same family as `0x23` |
| `0x97` | `0x40366c` | **pointer-offset ADD** | 64-bit base + sign-extended 32-bit index (array-indexing pattern) |
| `0x9e` | `0x403a2e` | **IMUL** (64-bit) | |
| `0xae` | `0x402faa` | **PUSH_IMM64**, variant 1 | pushes the 8-byte literal embedded at `pc`, then `pc += 8` |
| `0xb8` | `0x4030f8` | **SHR** (logical right shift) | shift amount taken from the stack |
| `0xbb` | `0x4034c8` | 32-bit truncate/cast marker | reads TOS and writes it straight back — a type-narrowing no-op in this build |
| `0xc2` | `0x403521` | **OR** (32-bit) | |
| `0xc8` | `0x4030b3` | **STORE64**, variant 1 | |
| `0xcc` | `0x403a01` | identity / no-op | reads TOS and writes it straight back unchanged — compiler-inserted filler |
| `0xdb` | `0x40385c` | **SWITCH** | byte selector, bounds-checked against an embedded `[lo, hi]` range, with a 32-bit relative displacement table and a default fallback — i.e. how the VM implements an `if`/`switch` from the source |
| `0xf4` | `0x4032c5` | pop-to-scratch | part of a larger inlined sequence |
| `0xf5` | `0x402f7e` | **PUSH_IMM64**, variant 2 | same as `0xae`, duplicate opcode |
| `0xfa` | `0x40327b` | **AND** (32-bit) | |

(A handful of remaining opcodes — `0xb9`, `0xbc`, `0xc0`, `0xe3`, `0xf9`, `0xff` — exist in the table but weren't fully pinned down; from their position in the handler block they're almost certainly more pointer/stack-size variants of operations already listed above. None of this changes the solve.)

Two things jump out immediately:

1. **Several opcodes are pure duplicates** (two different byte values both implementing `PUSH_IMM32`, two implementing `PUSH_IMM64`, two implementing `STORE64`...). This is Tigress's `Virtualize` transform doing exactly what it's designed to do: the mapping from "real operation" to "opcode byte" is deliberately many-to-one and scrambled, so that pattern-matching on opcode values (instead of reading each handler's body) gets you nowhere.
2. **The instruction set is a completely ordinary stack machine**: push/pop, load/store through pointers, integer arithmetic, bitwise ops, shifts, an unconditional jump that reads its own displacement from the instruction stream, and a bounds-checked jump table for `switch`/`if`. There is nothing here that resembles encryption, a hash function, or anything we'd need external tooling to defeat — it is simply *doing arithmetic the long way around*.

### 4.4 The VM's stack discipline

Every binary-operator handler follows the same shape (shown here for `AND`, at `0x402fcf`):

```asm
mov    rax,[rbp-0x3c8]        ; sp
mov    rax,[rax-0x8]          ; rax = second-from-top (left operand)
mov    rcx,[rbp-0x3c8]
and    rax,[rcx]              ; rax &= top (right operand)
mov    rcx,[rbp-0x3c8]
mov    [rcx-0x8],rax          ; write result into second-from-top's slot
mov    rax,[rbp-0x3c8]
add    rax,0xfffffffffffffff8 ; sp -= 8   (pop one slot: 2 operands in, 1 result out)
mov    [rbp-0x3c8],rax
jmp    403ac4                 ; back to dispatch
```

8-byte slots, pop-two/push-one for every binary operator, pop-zero/push-one for every literal, pop-one/push-zero for `STORE` — this is a completely conventional stack-machine calling discipline, identical in spirit to the VM found in the companion challenge `mc2`.

### 4.5 Returning the result

```asm
; opcode 0x4e (78) handler, at 0x402f58:
402f58: mov    rax,[rbp-0x3d0]        ; pc
402f5f: add    rax,0x1                ; pc++ (consume the RETURN opcode byte)
402f65: mov    [rbp-0x3d0],rax

402f6c: mov    rax,[rbp-0x3c8]        ; sp
402f73: mov    eax,[rax]              ; EAX = top-of-VM-stack (32-bit)

402f75: add    rsp,0x420
402f7c: pop    rbp
402f7d: ret
```

The VM's own top-of-stack value becomes the real x86-64 return value of `obfuscated_calculate_something()`, via `EAX` — exactly the slot `main` reads at `0x40051a`.

---

## 5. The Flag Function

The success branch calls:

```asm
call 400680 <obfuscated_give_flag>
```

This is a second, independent VM instance of the exact same design:

```asm
400680: push   rbp
400681: mov    rbp,rsp
400684: sub    rsp,0x5c0
40068b: mov    DWORD PTR [rbp-0x4],edi     ; the argument main() passed in (our `result`)
40068e: lea    rdi,[rbp-0x590]
400695: lea    rsi,[rbp-0x598]
40069c: lea    rdx,[rbp-0x5a0]
4006a3: call   401470                       ; init helper (same shape as before)
```

Its init helper sets the bytecode pointer to a different blob:

```asm
40148f: movabs rcx,0x6088c0        ; obfuscated_give_flag's own bytecode
401499: mov    [rax],rcx           ; pc = 0x6088c0
```

and its dispatch table lives at `0x403cf0` instead of `0x404680`, but the fetch/decode/dispatch loop is byte-for-byte the same pattern as section 4.2. The function is large in the disassembly purely because it has its own full copy of ~200 generated handler blocks (`_3_obfuscated_give_flag_block_N`), not because the logic itself is complicated.

The important fact for solving the challenge is simpler than any of that: **`main` only calls this function after the comparison succeeds, and it hands the compared value straight in as the argument** (`mov edi, DWORD PTR [rbp-0x8]` right before the `call`). Whatever this VM does internally with that argument, we get to choose what it receives, because we already control the value stored at `[rbp-0x8]` in `main`.

---

## 6. Finding the Simplest Solution with GDB

We now know exactly where the program stores the calculation result, and exactly which instruction runs right after the VM hands control back:

```asm
400515: call 402f00 <obfuscated_calculate_something>
40051a: mov  DWORD PTR [rbp-0x8],eax   ; <-- breakpoint here
```

At this exact point, `EAX` already holds the VM's (wrong) answer, and nothing downstream has consumed it yet. We just overwrite it before it gets stored.

### Manual session

```bash
gdb -q ./mc3
```

```gdb
(gdb) break *0x40051a
Breakpoint 1 at 0x40051a
(gdb) run
Starting program: /path/to/mc3
Let's do some important calculations...

Breakpoint 1, 0x000000000040051a in main ()
(gdb) set $eax = 31337
(gdb) continue
Continuing.
Result: 31337
OK, looks like you're aligible for a flag!
Wow!
Congrat00lati0ns!
The flag is: spbctf{w3_g0t_s0me_31337_d00d_over_h3r3}
[Inferior 1 (process 1269) exited normally]
```

Four commands end to end:

```gdb
break *0x40051a
run
set $eax = 31337
continue
```

### Automating it

Since the patch is a single deterministic register write at a fixed address (no PIE, so the address never moves), it's trivial to script with `pwntools`, which is handy if you want the flag captured programmatically instead of read off a terminal:

```python
#!/usr/bin/env python3
"""
Automated solver for SPBCTF 3-31337.

Breaks right after obfuscated_calculate_something() returns, forces EAX to
31337 before it is stored, and lets the program's own success path print
the flag for us.
"""
from pwn import *
import re

context.clear(arch='amd64', os='linux')
context.log_level = 'info'

BINARY       = './mc3'
PATCH_SITE   = 0x40051a     # mov DWORD PTR [rbp-0x8],eax -- right after the VM call
WANTED_VALUE = 31337        # 0x7a69, the value main() compares against

gdbscript = f'''
break *{PATCH_SITE:#x}
continue
set $eax = {WANTED_VALUE}
continue
'''

io = gdb.debug([BINARY], gdbscript=gdbscript)
output = io.recvall(timeout=5).decode(errors='ignore')
print(output)

match = re.search(r'spbctf\{[^}]*\}', output)
if match:
    log.success(f'Flag: {match.group(0)}')
else:
    log.failure('Flag not found in output -- check PATCH_SITE / WANTED_VALUE')
```

This mirrors the manual GDB session exactly — one breakpoint, one register write, one `continue` — just wrapped so it can be re-run unattended or dropped into a CI/regression script for the challenge.

---

## 7. Why This Works

The instruction at `0x40051a` is:

```asm
mov DWORD PTR [rbp-0x8],eax
```

By the time this instruction is about to execute, `obfuscated_calculate_something()` has already fully returned — its entire bytecode program has run, its VM frame has been torn down, and its answer sits in `EAX` exactly as any C function's `int` return value would. The instruction's only job is to copy that value into `main`'s local variable.

`set $eax = 31337` replaces the VM's genuine (and wrong) answer with the value we need, *before* that copy happens. From that point on, every subsequent instruction treats our value as if the VM itself had produced it:

```asm
mov esi,DWORD PTR [rbp-0x8]     ; printf("Result: %d\n", 31337)
cmp DWORD PTR [rbp-0x8],0x7a69  ; 31337 == 31337
je  400554                      ; Zero Flag is set -> success branch taken
```

`0x7a69 == 31337` in decimal, so the comparison succeeds, the Zero Flag is set, `je` takes the success branch, and:

```asm
mov edi,DWORD PTR [rbp-0x8]      ; edi = 31337
call 400680 <obfuscated_give_flag>
```

the flag routine runs with `31337` as its argument — producing the flag.

---

## 8. Final Output and Flag

```text
Let's do some important calculations...
Result: 31337
OK, looks like you're aligible for a flag!

Wow!

Congrat00lati0ns!

The flag is: spbctf{w3_xxxxxxxxxx_h3r3}
```



Worth noticing: the flag's own ending, `h3r3`, follows the exact same leetspeak substitution pattern (`e → 3`) that the challenge name and the "eleet" hint already established — a nice consistent touch from the author, not a typo.

---

## 9. What We Learned

1. **Read `main()` first.** The actual success condition — one `cmp`/`je` pair against a single hardcoded constant — was visible immediately, long before any VM internals needed to be touched.
2. **Function return values live in `EAX`/`RAX` on x86-64 Linux.** Knowing this calling-convention detail is what makes "breakpoint right after the call, before the store" an obvious and precise place to intervene.
3. **"Virtualized" code is still just an interpreter.** A function containing an instruction pointer, a private stack, a sparse jump table, and dozens of tiny repetitive handler blocks is a textbook signature of bytecode virtualization — recognizing the *shape* is far more useful than reading every handler.
4. **Opcode numbers are deliberately meaningless.** The same operation (e.g. `PUSH_IMM32`, `PUSH_IMM64`, `STORE64`) can appear under two or more unrelated-looking byte values. Don't try to find meaning in the numbers — read what each handler's body actually does.
5. **A debugger can intervene at the exact moment a value is "in transit."** We never needed to know *how* the VM reached `1241064657`; we only needed to know *where* its answer briefly sat unguarded in a register before being committed to memory.

### Important note

This solution is a **debugger-assisted condition bypass**, not a reconstruction of the VM's arithmetic and not a memory-corruption exploit. We did not compute what the bytecode at `0x606030` actually calculates, nor was that ever necessary. For an introductory reversing challenge, the lesson is about *where* to look (the comparison in `main`) rather than brute-forcing a full VM lift.

---

## Conclusion

`mc3` wraps a single integer comparison inside two from-scratch bytecode interpreters, which makes the raw disassembly line count enormous — but the actual success condition is exactly two instructions:

```asm
cmp DWORD PTR [rbp-0x8],0x7a69
je  400554
```

Since `0x7a69 == 31337`, overwriting `EAX` with `31337` at `0x40051a` — the single instant between "the VM has returned" and "`main` has stored the result" — is sufficient to satisfy the comparison and reach the flag routine, regardless of what the VM's own bytecode actually computes. Reading the VM's instruction set far enough to label its 36 real opcodes (section 4.3) isn't required to solve the challenge, but it turns "an intimidating wall of disassembly" into "an ordinary stack machine with some push/pop/arith opcodes and a switch statement" — which is the real takeaway for tackling the next, less introductory VM-obfuscated binary.
