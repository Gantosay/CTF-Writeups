# SPBCTF — Intro / 2-String

| | |
|---|---|
| **Challenge** | `2-String` |
| **Binary** | `mc2` — ELF 64-bit, x86-64, dynamically linked, **not stripped**, **no PIE** |
| **Category / difficulty** | Pwn (intro) / very easy |
| **Core idea** | A global string in writable memory decides whether the flag routine runs. Change it after initialisation and before `strcmp`. |
| **Flag** | `spbctf{ed1txxxxxxxxxx}` |
| **Author:** Gantosay |
---

## 0. TL;DR

`main` does only three things:

1. calls `obfuscated_prepare_memory()` (sets up some strings),
2. prints two messages,
3. calls `strcmp(0x60b040, 0x408250)` and, **only if the result is 0**, calls `obfuscated_give_flag()`.

The left operand lives in writable `.data` and contains `"dont_give_flag"`. The right operand is a constant in `.rodata`: `"I_WANT_THE_FLAG!"`. The program never reads any input, so there is nothing to type. The intended solution is to **edit the process memory**: stop right after `obfuscated_prepare_memory` returns (`0x4005a6`), overwrite `0x60b040` with `I_WANT_THE_FLAG!`, and continue.

```gdb
gdb -q ./mc2
break *0x4005a6
run
set {char[17]} 0x60b040 = "I_WANT_THE_FLAG!"
continue
```

```
Hope you got what you wanted!
Checking... okok, giving you the flag..
Wow!
Congrat00lati0ns!
The flag is: spbctf{ed1t1ng_t3h_memory_l1ke_a_PRO}
```

The rest of this document explains *why* this works, walks through the whole assembly, explains what the obfuscated parts are, and shows several alternative ways to reach the same result.

---

## 1. First look

### 1.1 `file` and a normal run

```text
$ file mc2
mc2: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
     interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, ... not stripped

$ ./mc2
Hope you got what you wanted!
Checking... looks like you don't want flag
```

The program prints two lines and exits. It does not wait for input, does not take arguments, and does not read a file. So the challenge is not "find the right password"; the program already decides on its own.

### 1.2 `checksec`

```text
Arch:     amd64-64-little
RELRO:    Partial RELRO
Stack:    No canary found
NX:       NX enabled
PIE:      No PIE (0x400000)
Stripped: No
```

| Property | Meaning for this challenge |
|---|---|
| **No PIE** | Code and global data are at fixed addresses (`0x400000` base). Every address in this write-up is stable across runs. |
| **Not stripped** | Function names such as `main`, `obfuscated_give_flag`, `megaInit` are visible. |
| **Partial RELRO** | The GOT is writable (this matters for the alternative methods in section 9). |
| **NX / no canary** | Irrelevant here. There is no overflow to exploit, and we never run injected code. |

The mitigations are a distraction. The challenge is about **reading assembly and knowing that a debugger can write memory**.

### 1.3 Symbols worth noticing

```text
0000000000400590 T main
0000000000400640 T _1_stringEncoder
0000000000404a80 T obfuscated_prepare_memory
0000000000406d10 T HUEC
0000000000406d20 T megaInit
00000000004072b0 T obfuscated_give_flag
```

Only three imports are used by the whole binary (from `.plt`):

| PLT stub | Address | Function |
|---|---|---|
| `strcpy@plt` | `0x400470` | `strcpy` |
| `printf@plt` | `0x400480` | `printf` |
| `strcmp@plt` | `0x400490` | `strcmp` |

No `read`, `scanf`, `gets`, `fgets`, `recv`, or `syscall` appears. That already tells us there is no user-input path.

---

## 2. Binary layout

From `readelf -S` and the disassembly:

| Region | Address | Notes |
|---|---|---|
| `.plt` | `0x400460` | three stubs: strcpy, printf, strcmp |
| `.text` | `0x4004a0` | all code |
| `main` | `0x400590` – `0x40061f` | 0x90 bytes, the whole decision logic |
| `_1_stringEncoder` | `0x400640` | huge `switch`, ~`0x4423` bytes |
| `obfuscated_prepare_memory` | `0x404a80` | virtual machine (see section 5) |
| `megaInit` / `HUEC` | `0x406d20` / `0x406d10` | calls all `encodeStrings_litStrN_i$nit` stubs |
| `obfuscated_give_flag` | `0x4072b0` | virtual machine (see section 5) |
| `.rodata` | `0x408220` | constant strings and jump tables |
| `.data` | `0x60b030` | **writable** — contains the checker string at `0x60b040` |
| `.bss` | `0x61eab0` | writable |

`main` sits at the start of `.text` just after the C runtime helpers (`_start`, `frame_dummy`, ...). `_start` passes `0x400590` (`main`) to `__libc_start_main` in `rdi`, so it is the real entry point of the program logic.

---

## 3. Full analysis of `main`

### 3.1 Annotated assembly (Intel syntax)

```asm
0000000000400590 <main>:
  400590: push   rbp
  400591: mov    rbp, rsp
  400594: sub    rsp, 0x10                      ; 16 bytes of locals
  400598: mov    DWORD PTR [rbp-0x4], 0x0       ; retval = 0

  ; ---- 1. initialisation ------------------------------------------------
  40059f: mov    al, 0x0
  4005a1: call   404a80 <obfuscated_prepare_memory>
  4005a6: ...                                   ; <-- first instruction AFTER init

  ; ---- 2. two printf calls ----------------------------------------------
  4005a6: movabs rdi, 0x408224                  ; "Hope you got what you wanted!\n"
  4005b0: mov    al, 0x0                        ; 0 vector regs used (variadic ABI)
  4005b2: call   400480 <printf@plt>
  4005b7: movabs rdi, 0x408243                  ; "Checking... "
  4005c1: mov    DWORD PTR [rbp-0x8], eax       ; save printf's return value (unused)
  4005c4: mov    al, 0x0
  4005c6: call   400480 <printf@plt>

  ; ---- 3. the comparison -------------------------------------------------
  4005cb: mov    edi, 0x60b040                  ; arg1 = checker   (.data, writable)
  4005d0: mov    esi, 0x408250                  ; arg2 = expected  (.rodata)
  4005d5: mov    DWORD PTR [rbp-0xc], eax       ; save printf's return value (unused)
  4005d8: call   400490 <strcmp@plt>
  4005dd: cmp    eax, 0x0
  4005e0: je     4005fc                         ; equal -> success path

  ; ---- 4a. failure path --------------------------------------------------
  4005e6: movabs rdi, 0x408261                  ; "looks like you don't want flag\n"
  4005f0: mov    al, 0x0
  4005f2: call   400480 <printf@plt>
  4005f7: jmp    400617                         ; skip the flag routine

  ; ---- 4b. success path --------------------------------------------------
  4005fc: movabs rdi, 0x408281                  ; "okok, giving you the flag..\n"
  400606: mov    al, 0x0
  400608: call   400480 <printf@plt>
  40060d: mov    DWORD PTR [rbp-0x10], eax      ; unused
  400610: mov    al, 0x0
  400612: call   4072b0 <obfuscated_give_flag>

  ; ---- epilogue ----------------------------------------------------------
  400617: mov    eax, DWORD PTR [rbp-0x4]       ; return 0
  40061a: add    rsp, 0x10
  40061e: pop    rbp
  40061f: ret
```

### 3.2 Reconstructed C

```c
int main(void)
{
    int ret = 0;

    obfuscated_prepare_memory();

    printf("Hope you got what you wanted!\n");
    printf("Checking... ");

    if (strcmp((char *)0x60b040, "I_WANT_THE_FLAG!") == 0) {   // 0x408250
        printf("okok, giving you the flag..\n");
        obfuscated_give_flag();
    } else {
        printf("looks like you don't want flag\n");
    }
    return ret;
}
```

### 3.3 Details worth understanding

**Prologue and frame.** `push rbp; mov rbp,rsp; sub rsp,0x10` is the classic frame. Sixteen bytes are reserved, but only four slots are used (`[rbp-4]` = return value, `[rbp-8]`, `[rbp-0xc]`, `[rbp-0x10]` = saved `printf` return values that are never read). Storing return values nobody uses is typical of unoptimised (`-O0`, clang-style) code. It also tells us the compiler did not try to simplify anything.

**`mov al, 0`** before each `printf`. The System V AMD64 ABI requires `al` to hold the number of vector registers used for a variadic call. We pass no floating point arguments, so it is 0.

**Why `edi` and not `rdi` for the `strcmp` arguments?** Because the binary is non-PIE and the addresses fit in 32 bits. Writing `edi` automatically zero-extends into `rdi`, and `mov edi, imm32` is a shorter encoding (5 bytes) than `movabs rdi, imm64` (10 bytes). The `printf` calls use `movabs` instead, which suggests two different code-generation paths. That is a small hint that part of the code came from a transformation tool (section 5).

**Calling convention check.** The first argument goes in `rdi`, the second in `rsi`. So `strcmp(0x60b040, 0x408250)`.

**The branch.** `cmp eax, 0` / `je` is the compiled form of `== 0`. The encoding is `0f 84 16 00 00 00` (near `je rel32`). The next instruction is `0x4005e6`, and `0x4005e6 + 0x16 = 0x4005fc`, which is the success block.

### 3.4 Verifying the string layout by arithmetic

The string addresses can be checked just from differences between them, without seeing `.rodata`:

| Address | Next address | Size | String (with `\n` and NUL) |
|---|---|---|---|
| `0x408224` | `0x408243` | 31 bytes | `"Hope you got what you wanted!\n"` (29 + `\n` + NUL) |
| `0x408243` | `0x408250` | 13 bytes | `"Checking... "` (12 + NUL) |
| `0x408250` | `0x408261` | 17 bytes | `"I_WANT_THE_FLAG!"` (16 + NUL) |
| `0x408261` | `0x408281` | 32 bytes | `"looks like you don't want flag\n"` (30 + `\n` + NUL) |
| `0x408281` | ... | | `"okok, giving you the flag..\n"` |

Everything is consistent with what the program prints. In particular the expected string is exactly **16 characters + NUL = 17 bytes**, which is why the GDB write uses `{char[17]}`.

---

## 4. The checker string and why it is writable

At the comparison, the two arguments are:

| Arg | Address | Section | Contents | Writable? |
|---|---|---|---|---|
| `rdi` | `0x60b040` | `.data` (`0x60b030` – ..., flags `WA`) | `"dont_give_flag"` | **yes** |
| `rsi` | `0x408250` | `.rodata` (`0x408220`, flags `A`) | `"I_WANT_THE_FLAG!"` | no |

`0x60b040` is `0x10` bytes into `.data`. It is an ordinary mutable global, so it can be changed at runtime by anything that controls the process: a debugger, a `ptrace` parent, an injected library, or the program itself.

The expected string cannot be changed (read-only page), but we do not need to. We only need **both sides to be equal**, so we change the left side to match the right side.

There is also a layout detail that is easy to miss. `obfuscated_give_flag`'s virtual machine uses `0x60b060` as the start of its bytecode (see section 5.2). That is exactly `0x20` bytes after the checker. So the checker string sits in a 32-byte slot right in front of the flag routine's bytecode.

---

## 5. The obfuscated functions

The names `obfuscated_prepare_memory`, `obfuscated_give_flag`, `_1_stringEncoder`, `_7_..._split_N`, `megaInit`, `encodeStrings_litStrN_i$nit` and `themem` (seen in GDB as `themem+26`) are typical of the **Tigress** C obfuscator (transformations `EncodeLiterals`, `Virtualize`, `Split`, and the generated `megaInit` function). Whoever built the challenge compiled the original C and ran it through that tool. This is an inference from the naming and the code shape, not something the binary states outright.

You do **not** have to reverse any of this to solve the challenge, because `main` is plain and the decision is made in plain code. But it explains why the binary looks so strange, so it is worth understanding.

### 5.1 `EncodeLiterals`: `_1_stringEncoder` and the `litStrN` globals

`_1_stringEncoder(int index, char *dst)` is one giant `switch`.

```asm
400640: push   rbp
400641: mov    rbp, rsp
400644: mov    [rbp-4], edi          ; index
400647: mov    [rbp-0x10], rsi       ; dst
40064b: mov    DWORD PTR [rbp-0x14], 0   ; write position i = 0
400652: mov    eax, [rbp-4]
400655: mov    ecx, eax
400657: mov    rdx, rcx
40065a: sub    rdx, 0x50
40065e: mov    [rbp-0x20], rcx
400662: ja     404a63                ; index > 0x50  -> default (return)
400668: mov    rax, [rbp-0x20]
40066c: mov    rcx, [rax*8 + 0x4082a0]   ; jump table, 0x51 = 81 entries
400674: jmp    rcx
```

Each case writes characters one at a time. Here is the first one (decoded below as `mh090210`):

```asm
400676: mov    rax, [rbp-0x10]       ; dst
40067a: movsxd rcx, DWORD PTR [rbp-0x14]
40067e: mov    BYTE PTR [rax+rcx], 0x6d   ; 'm'
400682: mov    edx, [rbp-0x14]
400685: add    edx, 1                ; i++
400688: mov    [rbp-0x14], edx
        ; ...same pattern for 'h','0','9','0','2','1','0', then 0x00
400733: jmp    404a63                ; common exit
```

Each case is a hand-unrolled `strcpy`: the string is never stored as a contiguous literal in `.rodata`, so `strings mc2` will not find it. The characters exist only as **immediate operands** of `mov BYTE PTR [...], imm8` instructions. That is the whole purpose of `EncodeLiterals`: defeat `strings`.

Pseudo-C of one case:

```c
case N:
    dst[i++] = 'm'; dst[i++] = 'h'; dst[i++] = '0'; dst[i++] = '9';
    dst[i++] = '0'; dst[i++] = '2'; dst[i++] = '1'; dst[i++] = '0';
    dst[i++] = '\0';
    break;
```

#### Decoded literals

Extracting the `mov BYTE PTR [...], imm8` operands of every case gives 80 non-empty strings. They are listed here **in the order of their code addresses**; the real mapping from `index` to case goes through the jump table at `0x4082a0`, which was not part of the dump, so the index numbers below are *not* the switch indices.

The interesting ones (the program's own messages):

| Case address | Decoded string |
|---|---|
| `0x40153d` | `Wow!\n` |
| `0x401806` | `The flag is: %s\n` |
| `0x40481a` | `Congrat00lati0ns!\n` |
| `0x403e59` | `Cheater!!! You don't actually want the flag.\n` |

The last one is notable. It matches the remark that the program "doesn't actually want the flag", but nothing visible in `main` prints it. It is also not printed in the successful run. It is therefore most likely a decoy message or a branch inside the virtualised routine that is not taken here. I did not decode the bytecode, so I will not claim more than that.

All the other 76 strings look like noise: they resemble leaked usernames/passwords (`mh090210`, `16698287`, `Drika`, `9100tll`, `mcabee25`, `freaky24`, `telec97`, `yeyebella`, `mogce`, `zabuza`, `jay203eyed874`, `k77777`, `on1531`, `aldea86`, `8774208`, `9206151452`, `trenati`, `tinytoon69`, `meridian80`, `joeyiluv`, `tirza07`, `iveelovetom`, `mfhp15`, `yokocintaku`, `laojitos`, `egypt3130`, `piki15`, `jhoycegascon`, `S3xiB01`, `770922015921`, `099109777`, `0843016680`, `marsss`, `nalf2322`, `drerock19`, `0164979095`, `chawet@22`, `nasa1944`, `westgate1697`, `tocorita`, `BJ`, `king2424`, `FATALITY`, `kristy06`, `celabona`, `dj55452288`, `0839080359`, `reporwera`, `dayana10`, `ktm560`, `01872562051`, `drivebyz`, `ejhaja`, `pesc86do`, `123mnt`, `271600`, `lynn131`, `colargolinc`, `adilia77`, `hagadar23`, `8361602`, `cristina170778`, `fpnapn`, `th0mas69`, `maraquillos`, `enaigirb2006`, `kgpg031112`, `kalick`, `hirotada`, `dalusapi`, `steventodd`, `074424234`, `Killdeer7`, `baBies0617`, `7714862`, `nortonrocky`). Their job is to **bury the 4 real messages in noise** so that a reader skimming the decoded table cannot tell which strings matter.

#### The other pieces of `EncodeLiterals`

* `encodeStrings_litStr0_i$nit` ... `litStr80_i$nit` (81 stubs) are all empty functions (`push rbp; mov rbp,rsp; pop rbp; ret`).
* `megaInit` (`0x406d20`) is a flat list of 81 `call encodeStrings_litStrN_i$nit` instructions. `HUEC` (`0x406d10`) is a wrapper that just calls `megaInit`. In the disassembly nothing calls `HUEC`, so in this build it never runs. The program does not depend on it.
* `_4_stringEncoder` (`0x408180`) is a leftover that does nothing except zero its local counter.
* The decoded text ends up in a global buffer called `themem` (GDB shows `themem+26`) and in `encodeStrings_litStrN` globals such as `encodeStrings_litStr34` at `0x61fb39`.

### 5.2 `Virtualize`: `obfuscated_prepare_memory` and `obfuscated_give_flag`

Both functions are **bytecode interpreters** (a small virtual machine), each with its own bytecode blob in `.data`. Instead of ordinary compiled code, the original C was turned into bytecode, and the machine code here is the interpreter that executes it. This is why the functions are big and repetitive and why reading them linearly is useless.

#### Setup

`obfuscated_give_flag` starts like this:

```asm
4072b0: push   rbp
4072b1: mov    rbp, rsp
4072b4: sub    rsp, 0x670                  ; large frame for VM state
4072bb: lea    rdi, [rbp-0x610]            ; VM data-stack base
4072c2: lea    rsi, [rbp-0x618]            ; &sp  (VM stack pointer variable)
4072c9: lea    rdx, [rbp-0x620]            ; &pc  (VM program counter variable)
4072d0: call   407280 <..._give_flag_split_3>
```

and `split_3` is just the initialiser:

```asm
407280: push   rbp
407281: mov    rbp, rsp
407284: mov    [rbp-8],  rdi
407288: mov    [rbp-0x10], rsi
40728c: mov    [rbp-0x18], rdx
407290: mov    rax, [rbp-8]
407294: mov    rcx, [rbp-0x10]
407298: mov    [rcx], rax                  ; sp = rbp-0x610
40729b: mov    rax, [rbp-0x18]
40729f: movabs rcx, 0x60b060
4072a9: mov    [rax], rcx                  ; pc = 0x60b060   (bytecode in .data)
4072ac: pop    rbp
4072ad: ret
```

So in `obfuscated_give_flag`: **`pc = 0x60b060`**, `sp` points into a local array. In `obfuscated_prepare_memory` the same helper sets **`pc = 0x613750`**.

#### The dispatch loop

```asm
4072d5: mov    rax, [rbp-0x620]            ; pc
4072dc: movzx  ecx, BYTE PTR [rax]         ; opcode = *pc
4072df: add    ecx, 0xfffffff6             ; opcode - 10
4072e2: mov    eax, ecx
4072e4: sub    ecx, 0xf3                   ; compare with 243
4072ea: mov    [rbp-0x650], rax
4072f1: ja     40814b                      ; out of range
4072f7: mov    rax, [rbp-0x650]
4072fe: mov    rcx, [rax*8 + 0x4093b8]     ; handler = table[opcode-10]
407306: jmp    rcx
        ...
40814b: jmp    4072d5                      ; every handler jumps back here
```

Pseudo-C:

```c
for (;;) {
    switch (*pc) {          // opcodes 10 .. 253  (244 handlers)
        case OP_x: ... pc += n; break;
        ...
    }
}
```

For `obfuscated_prepare_memory` the same loop uses `opcode - 21` (`add ecx, 0xffffffeb`) with a range of `0xe7` (232 handlers) and the table at `0x408528`.

#### The jump tables are packed back to back in `.rodata`

Using only the table base addresses and the range checks in the code, the tables fit together exactly:

| Table address | Used by | Entries (from the range check) | Ends at |
|---|---|---|---|
| `0x4082a0` | `_1_stringEncoder` (string switch) | 81 | `0x408528` |
| `0x408528` | `obfuscated_prepare_memory` opcode dispatch | 232 | `0x408c68` |
| `0x408c68` | prepare_memory: "push address of global #k" | 80 | `0x408ee8` |
| `0x408ee8` | prepare_memory: "call `strcpy` / stringEncoder #k" | 154 | `0x4093b8` |
| `0x4093b8` | `obfuscated_give_flag` opcode dispatch | 244 | `0x409b58` |
| `0x409b58` | give_flag: operand switch | 6 | `0x409b88` |
| `0x409b88` | give_flag: operand switch | 8 | |

`end = start + entries × 8` lands exactly on the next table every time. That is a nice consistency check: the compiler emitted every `switch` table of the program consecutively, and my reading of each range check is correct.

#### Representative VM handlers

Names below are mine; they are what each handler does. (`sp` grows upwards in 8-byte slots; `pc` is a byte pointer; operands are 4-byte fields after the opcode byte.)

| Handler address | What it does | Meaning |
|---|---|---|
| `407308` | `pc++`, then call `split_1(&pc)` which does `pc += *(int32*)pc` | unconditional **relative jump** |
| `40732d` | `pc++`, then call `split_2(&sp)`: `*(u8*)sp = *(u8**)sp` | **load byte** through the pointer on top of the stack |
| `407352` | `pc++`, `*(u64*)sp = **(u64**)sp` | **load 64-bit** through the pointer on top |
| `407382` | `pc++`, `*(i32*)sp[-1] = *(i32*)sp; sp -= 2 slots` | **store 32-bit** to an address |
| `40810b` | `pc++`, `**sp = sp[-1]; sp -= 2 slots` | **store 64-bit** to an address |
| `4080bb` | `pc++`, `sp[-1] -= (int)*sp; sp -= 1 slot` | **subtract** |
| `4073f0` | `pc++`, `pc = *sp; sp -= 1 slot` | **jump to popped address** |
| `407ed8` | `pc++`, push `0x60b060 + *(i32*)pc`, `pc += 4` | push a **pointer into the bytecode/data blob** |
| `40742e` | pops an 8-bit selector `a`; compares against two bytes in the operand area; if out of range, `pc += default`, otherwise `pc += table[a - lo]` | **switch** (jump table) with byte selector |
| `40757d` | same shape with a 32-bit selector | **switch** with `int` selector |

The conditional switch handler (`40742e`) reads:

```c
uint8_t a   = *(uint8_t *)sp;  sp -= 1 slot;
uint8_t lo  = pc[4];
uint8_t hi  = pc[8];
int32_t def = *(int32_t *)pc;
int32_t *tbl = (int32_t *)(pc + 12);

if (a < lo || a > hi) pc += def;
else                  pc += tbl[a - lo];
```

That is how Tigress compiles `if`/`switch` and loops into bytecode.

#### Operand tables: "push address of global #k"

Several handlers are themselves mini-switches that push the address of a global. For example, inside `obfuscated_prepare_memory`:

```asm
405f4d: mov    rax, [rbp-0x1098]          ; sp
405f54: movabs rcx, 0x60b040              ; <--- the checker string!
405f5e: mov    [rax+8], rcx               ; push it
405f62: jmp    40633e
```

and the neighbouring cases push `0x61fada`, `0x61fb12`, `0x61fc50`, `0x61fdd2`, ... which are the encoded-literal globals. The same `0x60b040` address also appears as one of the "global address" entries of `obfuscated_give_flag` (at `0x408080`). This confirms two things:

1. The VM refers to the checker string through its own global-address table. It is one of the program's globals, not magic.
2. Both virtualised functions can read the checker. I have not decoded the bytecode, so I cannot say whether either one *uses* that value beyond `main`'s comparison. What is certain from the run is that after our change the flag is printed.

#### The `strcpy` calls (and why 77 of them is not a vulnerability)

`obfuscated_prepare_memory` contains 77 `call strcpy@plt` instructions, one per "copy literal #k into `themem`" handler. A typical one:

```asm
404be0: mov    rdi, [rbp-0x1e8]           ; destination pointer
404be7: mov    rsi, [rbp-0x1e0]           ; source pointer
404bee: mov    al, 0x0
404bf0: call   400470 <strcpy@plt>
```

At runtime (GDB, breakpoint on `0x404bf0`):

```text
rdi = 0x61eada   <themem+26>             "pt3130"
rsi = 0x61fb39   <encodeStrings_litStr34> "ktm560"      (strlen = 6)
```

The destination already holds six characters and the source has six characters, so nothing overflows. Interestingly `"pt3130"` is the tail of the decoded literal `egypt3130`, so it looks like `themem` first receives a run of decoy strings and then some of them are overwritten by others. Both pointers come from the VM's own memory, not from any input. I only checked this one call at runtime; the honest conclusion is "no user-controlled source was found", not "all 77 are proven safe".

#### Why there is no input vulnerability

* The only imports are `strcpy`, `printf`, `strcmp`.
* No `read`/`scanf`/`gets`/`fgets`/`recv`/`syscall` appears in the disassembly.
* `strace -f -e trace=read,readv,recvfrom,recvmsg ./mc2` shows a single `read(3, "\177ELF...", 832)`. That is the dynamic loader reading `libc`'s ELF header, not user input.
* `main` is declared without parameters in practice: the prologue never uses `argc`/`argv`.

So the intended path really is "change memory from the outside", not "send a clever string".

---

## 6. The plan

```text
main
 ├─ obfuscated_prepare_memory()      <- may (re)write globals
 ├─ printf("Hope you got what you wanted!\n")
 ├─ printf("Checking... ")
 ├─ strcmp(0x60b040, "I_WANT_THE_FLAG!")
 │     ├─ == 0  -> printf("okok...") ; obfuscated_give_flag()   <- flag
 │     └─ != 0  -> printf("looks like you don't want flag\n")
 └─ return 0
```

1. Let initialisation finish (so it cannot overwrite our change afterwards).
2. Stop at `0x4005a6`, the first instruction after the call.
3. Make `0x60b040` equal `"I_WANT_THE_FLAG!"`.
4. Resume. `strcmp` returns 0, `je` is taken, the flag routine runs.

**Why a breakpoint at `0x4005a6` and not earlier?** `obfuscated_prepare_memory` is a virtual machine that writes to global memory and, as shown above, one of its global-address handlers refers to `0x60b040`. If we modified the string before the function returned, we could not be sure initialisation would not undo it. `0x4005a6` is the earliest point where we are guaranteed that it has finished.

**Why `0x4005a6` and not `0x4005d8`?** Either works. `0x4005a6` is the simplest: just after the call returns and before any output. Breaking at `0x4005d8` (the `call strcmp`) also works and is the last moment before the decision.

---

## 7. Solution 1 — GDB

```bash
gdb -q ./mc2
```

```gdb
(gdb) break *0x4005a6
(gdb) run
(gdb) x/s 0x60b040
0x60b040:  "dont_give_flag"
(gdb) x/s 0x408250
0x408250:  "I_WANT_THE_FLAG!"
(gdb) set {char[17]} 0x60b040 = "I_WANT_THE_FLAG!"
(gdb) x/s 0x60b040
0x60b040:  "I_WANT_THE_FLAG!"
(gdb) continue
```

Output:

```text
Hope you got what you wanted!
Checking... okok, giving you the flag..
Wow!
Congrat00lati0ns!
The flag is: spbctf{ed1xxxxxxxxxxxO}
```

Notes on the command:

* `{char[17]}` is a GDB cast that treats the target as a 17-byte array, so the assignment writes all 16 characters **and the terminating NUL**. The old string (`"dont_give_flag"`, 14 characters) is shorter than the new one, so we cannot rely on the old terminator; writing the NUL ourselves guarantees `strcmp` stops at the right place.
* `x/s ADDR` prints a C string from memory. Use it to confirm both strings *before* and *after* the write.

### Variant: do it in one line

```bash
gdb -q -batch \
    -ex 'break *0x4005a6' -ex 'run' \
    -ex 'set {char[17]} 0x60b040 = "I_WANT_THE_FLAG!"' \
    -ex 'continue' ./mc2
```

### Variant: change the result instead of the data

Stop on the `je` and force the decision:

```gdb
(gdb) break *0x4005dd          # the cmp eax,0 after strcmp
(gdb) run
(gdb) set $eax = 0
(gdb) continue
```

or skip the comparison entirely:

```gdb
(gdb) break *0x4005cb
(gdb) run
(gdb) jump *0x4005fc           # go straight to the success block
```

All of these give the same flag because the flag routine does not look at the comparison again.

---

## 8. Solution 2 — a tiny debugger in C (`ptrace`)

The same thing without typing in GDB: a parent process launches `mc2` under `ptrace`, stops it at `0x4005a6`, overwrites the string and lets it run. This is exactly what GDB does internally.

How it works:

1. `fork()` gives us a child.
2. The child calls `ptrace(PTRACE_TRACEME)` ("my parent may control me") and then `execl("./mc2", ...)`. `exec` keeps the PID but replaces the program image, so the addresses from the disassembly become valid in that process. The kernel stops the child on the first instruction after `exec`.
3. The parent waits (`waitpid`) for that stop.
4. The parent plants a **software breakpoint**: it replaces the byte at `0x4005a6` with `0xCC` (`int3`) after saving the original.
5. `PTRACE_CONT` runs the child. It executes `int3` and stops with `SIGTRAP`. On x86 the saved `RIP` is one byte **past** the `int3`.
6. The parent restores the original byte and moves `RIP` back to `0x4005a6`, so the original instruction runs next.
7. The parent writes `"I_WANT_THE_FLAG!"` (17 bytes) to `0x60b040` with `PTRACE_POKEDATA`.
8. The parent continues the child and waits for it to exit.

Because the ELF is non-PIE, `0x4005a6` and `0x60b040` do not need to be computed at runtime.

```c
// solve.c — ptrace-based solver for the 2-String challenge
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define TARGET     "./mc2"
#define BP_ADDR    0x4005a6UL   /* first instruction after obfuscated_prepare_memory() */
#define CHECK_ADDR 0x60b040UL   /* writable global that strcmp() reads                 */

static const char PAYLOAD[] = "I_WANT_THE_FLAG!";   /* sizeof == 17, includes the NUL */

static void die(const char *what)
{
    perror(what);
    exit(EXIT_FAILURE);
}

static long peek(pid_t pid, unsigned long addr)
{
    errno = 0;
    long v = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, NULL);
    if (v == -1 && errno) die("PTRACE_PEEKDATA");
    return v;
}

static void poke(pid_t pid, unsigned long addr, long val)
{
    if (ptrace(PTRACE_POKEDATA, pid, (void *)addr, (void *)val) == -1)
        die("PTRACE_POKEDATA");
}

/* Write len bytes without clobbering what follows them. */
static void write_bytes(pid_t pid, unsigned long addr, const void *src, size_t len)
{
    const unsigned char *p = src;
    for (size_t off = 0; off < len; ) {
        unsigned long a      = addr + off;
        unsigned long aligned = a & ~(sizeof(long) - 1);
        size_t        skip   = a - aligned;
        size_t        n      = sizeof(long) - skip;
        if (n > len - off) n = len - off;

        long word = peek(pid, aligned);                 /* keep neighbouring bytes */
        memcpy((unsigned char *)&word + skip, p + off, n);
        poke(pid, aligned, word);
        off += n;
    }
}

static void wait_stop(pid_t pid, int *status)
{
    if (waitpid(pid, status, 0) == -1) die("waitpid");
}

int main(void)
{
    pid_t child = fork();
    if (child < 0) die("fork");

    if (child == 0) {                                   /* ---- tracee ---- */
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) die("PTRACE_TRACEME");
        execl(TARGET, TARGET, (char *)NULL);
        die("execl");
    }

    /* ---- tracer ---- */
    int status;
    wait_stop(child, &status);                          /* stopped right after exec */
    if (!WIFSTOPPED(status)) { fputs("child did not stop\n", stderr); return 1; }

    /* 1. plant int3 at the breakpoint */
    unsigned long aligned = BP_ADDR & ~(sizeof(long) - 1);
    unsigned      shift   = (BP_ADDR - aligned) * 8;
    long          orig    = peek(child, aligned);
    long          patched = (orig & ~(0xffL << shift)) | (0xccL << shift);
    poke(child, aligned, patched);

    /* 2. run until the breakpoint fires */
    if (ptrace(PTRACE_CONT, child, NULL, NULL) == -1) die("PTRACE_CONT");
    wait_stop(child, &status);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        fputs("expected SIGTRAP at breakpoint\n", stderr);
        return 1;
    }

    /* 3. remove the breakpoint and rewind RIP (int3 leaves RIP one byte too far) */
    poke(child, aligned, orig);
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, child, NULL, &regs) == -1) die("PTRACE_GETREGS");
    regs.rip = BP_ADDR;
    if (ptrace(PTRACE_SETREGS, child, NULL, &regs) == -1) die("PTRACE_SETREGS");

    /* 4. overwrite the checker string (17 bytes, NUL included) */
    write_bytes(child, CHECK_ADDR, PAYLOAD, sizeof PAYLOAD);

    /* 5. let the program finish; strcmp() now returns 0 */
    if (ptrace(PTRACE_CONT, child, NULL, NULL) == -1) die("PTRACE_CONT");
    wait_stop(child, &status);

    if (WIFEXITED(status))        printf("[+] child exited with status %d\n", WEXITSTATUS(status));
    else if (WIFSIGNALED(status)) printf("[!] child killed by signal %d\n", WTERMSIG(status));
    return 0;
}
```

Compile and run (from the directory that contains `mc2`):

```bash
gcc -O0 -Wall -Wextra -o ptrace_exploit ptrace_exploit.c
./ptrace_exploit
```

Expected output: the program's own text, ending with the flag line, then `[+] child exited with status 0`.

Differences from the naive version, and why they matter:

* `write_bytes` reads the surrounding word before writing and only changes the bytes it means to. That makes it correct for any address, not only aligned ones.
* After `SIGTRAP` we do **not** pass the signal on when resuming (`PTRACE_CONT` with data `0`), otherwise the child would die from `SIGTRAP`.
* `PTRACE_PEEKDATA`/`POKEDATA` and `PEEKTEXT`/`POKETEXT` are the same request on Linux; both are fine for code or data.

---

## 9. Other ways to reach the same result

These are not needed, but they show how many different "levers" a single `strcmp` gives you.

### 9.1 `ltrace` (just look)

`strcmp` is a **library call through the PLT**, so a library-call tracer shows its arguments directly:

```bash
ltrace ./mc2
```

You should see a line similar to `strcmp("dont_give_flag", "I_WANT_THE_FLAG!")`. That hands you both strings without any disassembly, and also confirms what has to be made equal.

### 9.2 Patch a *copy* of the binary

The branch is `0f 84 16 00 00 00` (`je 0x4005fc`) at `0x4005e0` (file offset `0x5e0` because `.text` is mapped with `vaddr − offset = 0x400000`). Replace it with an unconditional jump:

```asm
e9 17 00 00 00    jmp 0x4005fc        ; rel32 = 0x4005fc - 0x4005e5 = 0x17
90                nop                 ; pad to the original 6 bytes
```

Why `0x17`, not `0x16`? A `jmp rel32` is 5 bytes, so the "next instruction" is `0x4005e5`, not `0x4005e6`. The leftover byte becomes a `nop`. This modifies the file on disk, so it is binary patching, not an exploit against the original.

### 9.3 Hook `strcmp` with `LD_PRELOAD`

`strcmp` is imported from libc, so a shared object that defines its own `strcmp` and is loaded first replaces it:

```c
// fake.c   (gcc -shared -fPIC -o fake.so fake.c ; LD_PRELOAD=./fake.so ./mc2)
int strcmp(const char *a, const char *b) { return 0; }
```

Everything that calls `strcmp` in that process now sees "equal". It works because the binary uses normal dynamic linking.

### 9.4 Overwrite the GOT entry

`strcmp` is resolved through the GOT slot at `0x60b028`, and RELRO is only *partial*, so the slot stays writable. Pointing it at any function that returns 0 has the same effect as 9.3. A debugger can do that with `set {long}0x60b028 = <address>` after the first call has bound the symbol.

### 9.5 Why this challenge exists

The point is to teach three things:

1. **Read the decision point first** (`cmp` + `je` after `strcmp`).
2. **Writable data can be changed at runtime** (so "the comparison fails" does not mean "the flag is unreachable").
3. **Do not be intimidated by obfuscation.** 9,000 lines of disassembly, decoy strings and virtual machines were all irrelevant to the actual solution, which fits in four GDB commands.

---

## 10. Summary table

| Method | What changes | Needs | Notes |
|---|---|---|---|
| GDB `set {char[17]}` | live process memory at `0x60b040` | gdb | simplest, intended |
| GDB `set $eax = 0` / `jump` | register / control flow | gdb | skips the comparison |
| C + `ptrace` | live process memory | gcc | same as GDB, automated |
| Binary patch (copy) | bytes of `je` on disk | any hex editor | changes the file, not the process |
| `LD_PRELOAD` | `strcmp` implementation | gcc | uses dynamic linking |
| GOT overwrite | pointer at `0x60b028` | debugger | works because RELRO is partial |
| Overflow / format string | — | — | **none found**; no input path exists |

---

## 11. Reproduction cheat-sheet

```text
Key addresses (non-PIE, stable)
  main                       0x400590
  call to prepare_memory     0x4005a1   (next instruction: 0x4005a6)
  strcmp call                0x4005d8
  je (branch)                0x4005e0   -> success at 0x4005fc
  obfuscated_give_flag       0x4072b0
  checker string (.data)     0x60b040   "dont_give_flag"
  expected string (.rodata)  0x408250   "I_WANT_THE_FLAG!"
```

```gdb
break *0x4005a6
run
set {char[17]} 0x60b040 = "I_WANT_THE_FLAG!"
continue
```

---


*(Captured from the program's runtime output after modifying the checker. The flag text is built by the virtualised `obfuscated_give_flag` routine and is not present as a plain string in the binary.)*

---

## 12. Lessons learned

1. **Start at the decision.** A single `strcmp` + `je` in `main` decides everything; the thousands of other lines are noise.
2. **Know the calling convention.** `rdi`/`rsi` told us which two strings were compared; `eax` told us what the branch tests.
3. **Check which side is writable.** `.data` (checker) can be modified; `.rodata` (expected) cannot. Change the side you can.
4. **Choose the breakpoint after initialisation**, or your edit may be overwritten.
5. **Obfuscation hides strings, not logic.** `EncodeLiterals` defeats `strings`, `Virtualize` defeats linear reading, but the control flow in `main` was left untouched.
6. **A dangerous-looking function is not a vulnerability.** 77 `strcpy` calls with VM-internal sources are not an overflow.
7. **Separate the techniques.** Debugger writes, `ptrace` tracers, binary patching, `LD_PRELOAD` and real memory-corruption exploits are different things, and a good write-up says which one it used.
