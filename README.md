# RAE

RAE is a small x86-64 Linux assembler with memory safety as part of the
language. It lexes, parses, validates, instruments and encodes source itself,
then writes an ELF64 relocatable object or a flat binary. Final linking of
objects is done with the system `ld`; no other assembler is invoked.
The implementation is C11 with no dependencies beyond libc.

## Build and test

```sh
make            # build ./rae
make test       # unit, negative, ELF, linking and runtime tests
make fuzz       # deterministic in-process and CLI fuzzer
make sanitize   # clang ASan/UBSan build of tests and fuzzer
```

## Quick start

```sh
./rae examples/hello.rae -o /tmp/hello && /tmp/hello
./rae examples/safe_sum.rae -o /tmp/sum && /tmp/sum; echo "exit $?"
./rae examples/bounds_trap.rae -o /tmp/trap && /tmp/trap; echo "exit $?"
```

`bounds_trap.rae` assembles cleanly but exits 71 at runtime with

```
rae: bounds trap at examples/bounds_trap.rae:11 in region 'buf'
```

## Language overview

```rae
const LEN = 16

section rodata
region msg : ro, 14 = "Hello, world!\n"

section data
region table : rw, 4 = { 1, 2, 3, 4 }

section bss
region scratch : rw, LEN

section text
global _start

_start:
    mov rax, 0
    mov rcx, 0
loop:
    movzx rdx, byte [table + rcx*1 + 0]   ; checked at runtime
    add rax, rdx
    inc rcx
    cmp rcx, 4
    jb loop
    mov rdi, rax
    ret
```

* Comments start with `;`; statements are newline-terminated.
* Sections are declared explicitly with `section text|rodata|data|bss`.
* A `region` is a named, bounded object:
  `region NAME : ro|rw, SIZE [= "string" | { byte, ... }]`.
  `SIZE` is 1 byte to 1 GiB. Initializers are zero-padded to `SIZE`;
  shorter than `SIZE` is fine, longer is an error. `rodata` requires `ro`
  and an initializer, `data` requires `rw` and an initializer, `bss`
  requires `rw` and has no initializer.
* Constants are 64-bit wrapping compile-time values:
  `const NAME = expr`. Operators are `| ^ & << >> + - * / %`, unary
  `+ - ~`, parentheses, decimal/hex/binary integers and character literals.
  Constants must be defined before use.
* `global a, b` exports symbols; `extern a, b` declares external ones.
* Labels are `name:` in `section text`.
* `unsafe {` ... `}` enables operations that bypass the region model.

### Safety model

| Operation | Requirement |
| --- | --- |
| `[region + const]` | region exists, offset and access width in bounds, `rw` for stores |
| `[region + index*scale + const]` | region exists, `rw` for stores, bounds checked before every access |
| `[reg + ...]` | `unsafe` |
| `lea reg, [region + const]` | `unsafe`; offset checked against region size |
| `lea reg, [reg + ...]` | `unsafe` |
| `syscall` | `unsafe` |
| `call`/`jmp` to an external symbol | `unsafe` |
| symbolic address as an immediate (`mov rdi, msg`) | `unsafe` |

Region accesses remain checked inside `unsafe`; `unsafe` only allows raw
register addressing and the operations listed above. For an indexed region
access the generated check rejects any index outside the range that makes
`base + index*scale + offset` and the whole access width fit in the region.
The check preserves flags, the index register and the destination register,
uses a temporary scratch register, and traps to a generated stub that writes
a diagnostic to stderr and exits with status 71. `rsp` may not appear in an
instruction with a dynamic check. A region access is encoded RIP-relative,
so the index expression cannot target arbitrary absolute addresses.

### Instruction subset

`mov`, `movzx`, `movsx` (byte/word source), `lea`, `push`/`pop` (64-bit
registers), `add`, `sub`, `and`, `or`, `xor`, `cmp`, `test`, `inc`, `dec`,
`neg`, `not`, two-operand `imul`, `shl`/`sal`/`shr`/`sar` (count is an
8-bit immediate or `cl`), `jmp`, `call`, `je`/`jz`, `jne`/`jnz`, `jl`,
`jle`, `jg`, `jge`, `jb`, `jbe`, `ja`, `jae`, `ret`, `syscall`, `nop`.
Registers are the 64/32/16/8-bit general registers (`rax`..`r15`,
`eax`..`r15d`, `ax`..`r15w`, `al`..`r15b`). Operand widths must match;
memory operands need an explicit `byte`/`word`/`dword`/`qword` prefix when
the width cannot be inferred.

See [docs/spec.md](docs/spec.md) for the detailed syntax, memory operand and
diagnostic rules.

## CLI

```
rae [options] file.rae

-o PATH      output path (neutral program defaults to a.out)
-c           write ELF64 relocatable object
-f bin       write flat binary image; external symbols are rejected
--check      validate only
--version    print version
-h, --help   print help
```

Paths ending in `.rae` are stripped for the default output name (`foo.o`,
`foo.bin`, or `foo` for a linked executable). Assembly errors exit 1 with
`file:line:col: error: ...`, a source line and a caret; usage errors exit 2.

## Output formats

* **ELF64 object**: `.text`, `.rodata`, `.data`, `.bss`, `.note.GNU-stack`,
  optional `.rela.text`, `.symtab`, `.strtab`, `.shstrtab`. Region symbols
  are `STT_OBJECT`; labels are `STT_NOTYPE`. Relocations
  emitted are `R_X86_64_PC32` (region data/addresses), `R_X86_64_PLT32`
  (external `call`/`jmp`) and `R_X86_64_64` (symbolic address immediates).
* **Flat binary**: `.text`, `.rodata`, `.data`, `.bss` concatenated in that
  order with 16-byte alignment and zero-filled `.bss`. Internal relocations
  are resolved; external or otherwise unresolved symbols are errors. There is
  no ELF header or entry-point metadata, so it is intended as a raw image to
  be embedded or placed by another loader.

## Limitations

* Designed for Linux x86-64 with the System V register convention; it does
  not generate prologues, stack alignment, or calling-convention code.
* There is no debug info, no relocations against `.rodata`/`.data` in ELF
  output, no indirect calls/jumps, no RIP-relative lea of external symbols,
  no 3-operand `imul`, and no floating-point/SSE support.
* Only 2-operand `mov`/ALU forms, no `mov` to/from segment/control/debug
  registers, no high-byte registers (`ah`, etc.), and `push`/`pop` accept
  registers only.
* `unsafe` does not remove region checks; it is required for raw register
  dereferences, `lea`, `syscall`, external transfers and address immediates.
  There are no guard pages or stack canaries; raw `unsafe` accesses can
  fault or corrupt memory at runtime.
* Dynamic bounds checks reject `rsp` usage, need one free scratch register
  and add code plus a trap stub per site. Static accesses require the whole
  access to lie inside the region; dynamic indices are treated as unsigned
  64-bit and checked at runtime.
* Initializer lists and `region` declarations must fit on one line.
* Flat binary output has no metadata, no external references and a 32-bit
  relative relocation range.
* No optimization passes and no macro/include system.

## Layout

* `src/rae.h` shared types, `src/util.c` allocation/diagnostics/symbol table
* `src/lex.c`, `src/parse.c`, `src/encode.c`, `src/elf.c`, `src/main.c`
* `tests/run_tests.c` test suite, `tests/fuzz.c` deterministic fuzzer,
  `tests/testutil.h` subprocess/temp helpers
* `docs/spec.md` language and output specification
