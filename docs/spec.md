# RAE specification

This document describes RAE 0.1.0 as implemented. Anything not listed here is
not supported; the assembler rejects it with a diagnostic.

## 1. Source text and lexical rules

* Input is bytes. Statements end at a newline (`\n`); `\r` is treated as
  horizontal whitespace, so CRLF files work. A final line without a newline
  is accepted.
* `;` starts a comment that runs to the end of the line.
* Identifiers start with `a-z`, `A-Z`, `_` or `.` and continue with those
  characters or digits. Identifiers are case-sensitive.
* Reserved words cannot be used as names: `section`, `region`, `const`,
  `global`, `extern`, `unsafe`, `text`, `rodata`, `data`, `bss`, `ro`, `rw`,
  `byte`, `word`, `dword`, `qword`, all register names and all mnemonics.
* Integer literals: decimal, `0x`/`0X` hex, `0b`/`0B` binary. Values are
  64-bit; invalid digits or overflow are errors.
* Character literals are single-quoted with one character or escape.
* String literals are double-quoted, may not span lines, and decode escapes
  `\n`, `\r`, `\t`, `\0`, `\\`, `\"`, `\'`, `\xHH`. Unknown or incomplete
  escapes are errors.
* Punctuation: `: , [ ] { } ( ) + - * / % & | ^ ~ << >> =`.

Statements are one of the following. Blank lines are ignored. Declarations
and instructions must fit on one physical line except `unsafe {` ... `}`,
which spans lines and may nest.

## 2. Program structure

The source starts in no section. Instructions are only accepted in
`section text`; labels are only accepted in `section text`. Regions are only
valid in `section rodata`, `section data` or `section bss`. `section` takes
exactly one of `text`, `rodata`, `data`, `bss`; sections may be repeated or
interleaved, and regions/labels append in declaration order.

### Constants

```
const NAME = expression
```

Expressions are unsigned 64-bit wrapping arithmetic over literals, character
literals, previously defined constants and parentheses. Precedence from low
to high:

1. `|`
2. `^`
3. `&`
4. `<<` `>>` (shift count must be 0..63, otherwise an error)
5. `+` `-`
6. `*` `/` `%`

All binary operators are left-associative. Unary `+`, `-`, `~` bind tighter.
Division/modulo by zero is an error; signed 64-bit `INT64_MIN / -1` wraps to
`INT64_MIN` and `INT64_MIN % -1` is 0. A constant must be defined before it
is referenced. Constants are not addresses and cannot be global or branches.

### Regions

```
region NAME : ro|rw, SIZE [= "string" | { byte, byte, ... }]
```

* `NAME` is a new symbol of kind region, unique across regions, labels and
  constants.
* `SIZE` is a constant expression from 1 to 1073741824 (1 GiB) inclusive.
* In `rodata`, permission must be `ro` and an initializer is required.
* In `data`, permission must be `rw` and an initializer is required.
* In `bss`, permission must be `rw` and no initializer is allowed.
* A string initializer is its decoded bytes. A brace initializer is a
  single-line comma-separated list of byte expressions (0..255); a trailing
  comma is allowed and `{}` is an empty list. Each element contributes one
  byte.
* Initializers shorter than `SIZE` are zero-padded; longer initializers are
  errors. Regions are packed in order with no alignment padding.
* A region symbol records its section, size and permission. `ro` regions
  reject stores at assembly time.

### Symbols, globals, externals

```
global name[, name...]
extern name[, name...]
```

`global` marks an already defined label, region or external as global; an
undefined name or a constant is an error. `extern` creates (or marks) an
external symbol that must be defined by another object at link time; it
conflicts with a non-extern definition of the same name, and a declared
extern that remains undefined is not itself an error for object output.
Duplicate definitions (label vs label, region vs region, extern vs region,
etc.) are errors.

Labels are `name:` at the start of a statement in `section text` and denote
the offset immediately following the label. A statement may begin with one
or more labels; if tokens remain on the same line they are parsed as an
instruction or directive.

### Unsafe blocks

```
unsafe {
    instruction
    unsafe {
        instruction
    }
}
```

`unsafe` is tracked as a nesting depth; `{` must follow `unsafe` on the same
line, and `}` must stand on its own line. An unclosed block at EOF is an
error. `unsafe` permits raw register-backed memory operands, `lea`, `syscall`,
external calls/jumps and symbolic address immediates. It never disables
region existence, static bounds, dynamic bounds or read-only checks.

### Bounded stack

A single bounded stack may be declared with:

```
stack NAME : SIZE
```

`SIZE` is a multiple of 16 in `[16, 1 GiB]`. The declaration creates a
read-write `.bss` region of that size (16-byte aligned) and defines `NAME`
as its base address. The programmer must initialize the stack pointer
explicitly, for example `lea rsp, [NAME + SIZE - 16]`, before using the
stack. RAE never initializes `rsp` or emits prologues.

In safe mode, `push`, `pop`, `call` and `ret` are checked at runtime against
the declared bounds before the memory access occurs. The check reserves 32
bytes of the stack for scratch/flag temporaries (verified in bounds), then
verifies the 8-byte slot the instruction will touch (the pushed/popped value
or the return address) lies within `[NAME, NAME + SIZE - 8]`. `call` also
requires `rsp` to be 16-byte aligned at the call site, per the System V AMD64
ABI. Violation traps by writing a diagnostic to stderr and exiting with status
71 before the invalid access. The three scratch registers and flags used by
the check are saved to and restored from the bounded stack itself, so the
instrumentation never touches memory outside the declared stack and preserves
all registers and flags.

Safe stack-relative accesses through `NAME` (static constant offsets or
indexed dynamic forms) use the existing region bounds checks. Any direct
write to the RSP register family (`rsp`, `esp`, `sp`, `spl`, e.g. `mov rsp,
reg`, `mov esp, reg`, `mov spl, reg`) is rejected in safe mode and requires
an `unsafe` block, except the stack-init `lea rsp, [NAME + constant]`. The
only safe way to set `rsp` is that initialization. External calls/jumps and
symbolic addresses still require `unsafe`.

`unsafe` blocks bypass the stack runtime checks but not region existence or
read-only rules. Cross-object linking of bounded stacks is not supported:
each object's stack is private to that object, so a `call` into another
object must run on a stack that object also knows (currently requires the
caller to initialize `rsp` to the callee's stack, which the assembler does
not do automatically).

## 3. Operands and memory syntax

Registers are the 16 general registers in widths 64 (`rax`...`r15`), 32
(`eax`...`r15d`), 16 (`ax`...`r15w`) and 8 (`al`...`r15b`). There are no
high-byte registers. All register names are reserved.

Immediates are constant expressions. A memory operand is

```
[size] [ base [ + index[*scale] ] [ +/- displacement ... ] ]
```

* `size` is `byte`, `word`, `dword` or `qword`, optionally preceding `[`.
* `base` is either a region name or a 64-bit register. Other symbols are not
  valid bases; a register base requires `unsafe` for non-`lea` instructions.
* `index` is a 64-bit register followed by optional `*1`, `*2`, `*4` or `*8`
  (default 1). `rsp` cannot be an index. An index may only follow a region
  base in safe code; a register base is raw unsafe addressing. Region plus
  index always denotes a dynamically checked access (`lea` with a region and
  index is rejected).
* Displacement terms are separated by `+` or `-`, accumulate with 64-bit
  wrapping, and each term is parsed at multiplication precedence, so
  `[r + 2 * 4]` is a displacement expression. An additive expression after
  a region/index must be parenthesized: `[r + (4 + 4)]`; separate unparenthesized
  `+`/`-` terms are handled as separate displacement terms.
* Register-only expressions use the x86 addressing shape (64-bit base,
  64-bit index with scale, constant displacement) and require `unsafe`
  except where noted. The final displacement must fit in signed 32 bits.

In instructions, an omitted memory size is inferred from the other register
operand or the instruction; otherwise an explicit size is required (for
example `mov qword [r + 0], 1`, `inc byte [r + 0]`, `movzx eax, byte [r + 0]`).
When both a size prefix and a register are present they must agree.

## 4. Instructions

Mnemonics are lowercase and case-sensitive. Unless noted, operands have the
same width.

| Form | Operands / notes |
| --- | --- |
| `mov` | reg, reg; reg, imm; reg, mem; mem, reg; mem, imm (size required). Reg-reg and memory stores require matching widths. Immediates must fit the destination width; 64-bit memory stores take a sign-extended 32-bit immediate, while 64-bit register moves take any 64-bit immediate. |
| `movzx` | 32/64-bit reg, 8/16-bit reg or memory. |
| `movsx` | 32/64-bit reg, 8/16-bit reg or memory. |
| `lea` | 32/64-bit reg, memory; requires `unsafe`. With a region base, only a constant displacement in `[0, size]` is allowed; with a register base, normal raw addressing applies. |
| `push`, `pop` | one 64-bit register. |
| `add`, `sub`, `and`, `or`, `xor`, `cmp` | reg, reg; reg, imm; reg, mem; mem, reg; mem, imm (size required). 64-bit register immediates may be sign-extended 32-bit values; width limits apply otherwise. `cmp` does not write its first operand. |
| `test` | reg, reg; reg, imm; mem, reg; mem, imm (size required), matching widths. |
| `inc`, `dec`, `neg`, `not` | reg or sized memory. |
| `imul` | two operands only: 16/32/64-bit reg, reg or sized memory. |
| `shl`, `sal`, `shr`, `sar` | dest reg or sized memory, count `cl` or immediate 0..255. |
| `jmp`, `call` | label, defined symbol or external symbol (external requires `unsafe`). Emitted as 32-bit relative. |
| `je`/`jz`, `jne`/`jnz`, `jl`, `jle`, `jg`, `jge`, `jb`, `jbe`, `ja`, `jae` | local label only; 32-bit relative. External conditional branches are rejected. |
| `ret`, `nop` | no operands. |
| `syscall` | no operands; requires `unsafe`. |

Branch targets and local calls are resolved within `.text` as `rel32`; a
target out of 32-bit range is an error. Calls/jumps to external symbols emit
`R_X86_64_PLT32` with addend `-4` and require `unsafe`. Other calls to
regions/constants/undefined symbols are rejected. All instructions are
encoded directly; no optimization or shortening is performed.

## 5. Safety analysis and instrumentation

Encoding runs in program order, resolving labels as text offsets grow.

### Memory planning

For each memory operand the encoder determines a base, width, write flag and
static/dynamic form.

* A region base must resolve to a region symbol. Read-only regions reject
  any instruction whose memory operand is written (stores, ALU/test/unary
  destinations, etc.). This check applies inside `unsafe`.
* **Static region access** (`[region + disp]`): requires `disp >= 0` and
  `disp + width <= region.size`; otherwise assembly fails. It emits a
  RIP-relative memory operand with an `R_X86_64_PC32` relocation to the
  region (`addend -4`, reduced by trailing immediate bytes for instructions
  whose immediate follows the displacement).
* **Dynamic region access** (`[region + index*scale + disp]`): let
  `len = region.size`, `w = width`, `scale` in `{1,2,4,8}` and `disp` a
  signed 32-bit value. Assembly rejects if `len < w`, if
  `len - w - disp < 0`, if the valid index interval is empty, or if the
  bounds cannot fit a runtime check:
  `lo = ceil(max(0, -disp) / scale)`,
  `hi = floor((len - w - disp) / scale)`,
  require `0 <= lo <= hi`, `lo <= INT32_MAX`, and `hi - lo <= INT32_MAX`.
* **Raw register access** (`[reg + ...]`): requires `unsafe`; only 64-bit
  base/index registers, allowed scale and a signed 32-bit displacement are
  accepted. No bounds check is generated.

### Dynamic check sequence

For each dynamic access the encoder picks a scratch register not used by any
register/base/index operand of that instruction (preference: `r10`, `r11`,
`r9`, `r8`, `rax`, `rcx`, `rdx`, `rbx`, `rsi`, `rdi`). If every candidate is
in use, assembly fails. `rsp` may not appear as a register operand or
register base in an instruction with a dynamic check, because the check
pushes temporary state.

Emitted code, conceptually:

```
push scratch
pushfq
mov scratch, index          ; 64-bit copy of the unsigned index
sub scratch, lo             ; omitted when lo == 0
cmp scratch, hi - lo
ja  trap                    ; unsigned compare
popfq
lea scratch, [rip + region] ; R_X86_64_PC32, addend -4
<original instruction using base=scratch, index, scale, disp>
pop scratch
```

Thus the effective condition is `(index - lo) <= (hi - lo)` unsigned, which
rejects negative/wrapped indices and indices beyond `hi`. Flags, the index
register and any destination register are preserved across the check. The
original instruction may still write its destination and flags as usual.

Each site gets a trap stub appended after user text. A stub writes

```
rae: bounds trap at FILE:LINE in region 'NAME'
```

to stderr and exits via `syscall` 60 with status 71. The conditional jump to
the stub is a 32-bit relative branch resolved at assembly time (a stub
relocation out of range is an error). The stub bytes are part of `.text` and
the flat image. No guard pages or stack canaries are added; raw `unsafe`
accesses rely on the OS for faults.

### Symbolic addresses and transfers

* `mov reg64, symbol` requires `unsafe` and emits a 64-bit immediate with an
  `R_X86_64_64` relocation (addend 0). Only labels, regions and external
  symbols have addresses. Storing a symbol address into memory is rejected.
* `lea reg, [region + disp]` requires `unsafe`, rejects an index register,
  and checks `0 <= disp <= region.size` (one-past-the-end is allowed for
  address formation). It emits a RIP-relative `R_X86_64_PC32` relocation.
* External branch relocations are resolved after encoding in
  `resolve_fixups`; if the target remains an undefined external, `call`/`jmp`
  requires `unsafe` and emits `R_X86_64_PLT32`; conditional branches to
  externals are rejected.

## 6. Diagnostics

Assembly errors are printed to stderr as

```
file:line:col: error: message
<source line>
     ^
```

Where encoder/fixup errors have only a line, the column is reported as 1.
Multiple independent errors may be reported; assembly stops before writing
output if any error occurred. Exit status: 1 for assembly/validation/output
semantic errors, 2 for CLI/usage or I/O failures (including failed linking
and flat-binary unresolved symbols reporting assembly-style diagnostics with
exit 1 where an error was counted). `--check` runs lexing, parsing, layout,
safety validation, encoding and relocation/fixup resolution, then writes
nothing; it does not run flat-binary relocation checking or `ld`.

## 7. Output formats

### ELF64 relocatable object

Output is little-endian ELF64 `ET_REL`, machine `EM_X86_64`, with sections in
this order:

1. `.text` (`PROGBITS`, alloc+exec, align 16)
2. `.rodata` (`PROGBITS`, alloc, align 16)
3. `.data` (`PROGBITS`, alloc+write, align 16)
4. `.bss` (`NOBITS`, alloc+write, align 16)
5. `.note.GNU-stack` (`PROGBITS`, size 0, flags 0)
6. `.rela.text` (`RELA`, only if relocations exist; `sh_link` = symtab,
   `sh_info` = 1, align 8, entsize 24)
7. `.symtab` (`SYMTAB`, link to `.strtab`, `sh_info` = index of first
   non-local symbol, align 8, entsize 24)
8. `.strtab`
9. `.shstrtab`

The symbol table starts with the null symbol. Local symbols (defined labels
and non-global regions) precede global ones; region symbols use
`STT_OBJECT` with their byte size and section; labels use `STT_NOTYPE`;
undefined externals are global `SHN_UNDEF` with size 0. Relocation entries are
`R_X86_64_PLT32` (1), `R_X86_64_PC32` (2), and `R_X86_64_64` (4), with
section symbol/index in `r_info` (symtab index in the high 32 bits, type in
the low 32 bits). `.rela.text` applies to `.text` only.

Linking mode writes this object to a temporary directory and executes
`ld -o OUTPUT OBJECT`; any other linker configuration is the caller's
responsibility (`-c` can be used to produce the object and link manually).

### Flat binary

`-f bin` lays out `.text` at offset 0, then 16-byte aligned `.rodata`, then
16-byte aligned `.data`, then 16-byte aligned `.bss`; gaps are zero bytes,
and `.bss` is emitted as zero bytes (not omitted). Internal relocations are
resolved directly against these offsets: `PC32`/`PLT32` write
`S + A - P` (signed 32-bit range checked) and `R_X86_64_64` writes `S + A`.
Any external or unresolved reference is an error; no global entry metadata is
written.

## 8. Current limitations

* Linux x86-64 only; no debug sections, unwind info, PIC/GOT/PLT-other than
  PLT32 external calls, TLS, or data-section relocations in ELF output.
* No instruction forms beyond those listed in section 4; no x87/SSE/AVX,
  string instructions, atomics, indirect `call`/`jmp`, 3-operand `imul`,
  `div`/`idiv`, `mov` high-byte registers, or segment overrides.
* Regions are packed without alignment; the assembler does not automatically
  align stack pointers or check ABI stack alignment. Users manage registers,
  stack frames and syscall arguments.
* `unsafe` code can still fault or corrupt memory; only region-based accesses
  and the listed symbolic operations participate in safety checks.
* Dynamic checks cost code and a scratch register, reject `rsp` in the same
  instruction and add a trap stub per site. There is no runtime check
  elision/optimization.
* Initializer lists and memory/most statements must be on one line.
* `--check` does not verify flat-binary relocation resolvability or run `ld`.
