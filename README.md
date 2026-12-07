# IPA Runtime Android

Android research project building a constrained iOS binary-compatibility runtime. The current build is an early prototype, not a general IPA emulator.

## Current status — alpha 0.18 (native Objective-C object allocation)

**Instagram and Telegram iOS IPAs do not run yet.** The project now links a limited graph of Mach-O images, maps them into one AArch64 address space and can invoke a small tested subset of exported native code.

### Implemented

#### IPA and Mach-O foundation
- Android IPA picker, ZIP bundle discovery, XML/binary Info.plist parsing.
- Mach-O thin/FAT architecture and load-command parsing.
- ARM64 segment/section mapping with bounds and memory-size limits.
- Export trie parsing and supported chained rebase/bind fixup application.
- Explicit symbol resolver interface; unresolved strong imports are rejected.
- Unsupported authenticated/PAC and shared-cache pointer types fail closed.

#### dyld-style linker
- Loads an executable and its dependent dylib images through an explicit library provider.
- Resolves self, positive dependency ordinals, main-executable, flat and weak lookup forms.
- Resolves exported symbols and follows export-trie re-exports.
- Applies import binds against the resolved export address.
- Uses a two-pass model: maps the reachable dylib graph first, then applies chained fixups; ordinary cyclic dylib dependencies can now resolve against already-mapped exports.

#### AArch64 CPU interpreter
- X0–X30, SP, PC and NZCV flag state.
- MOVN/MOVZ/MOVK; ADD/SUB immediate and shifted-register forms.
- Logical shifted-register and logical-immediate forms.
- Conditional select, multiply-add and integer division.
- B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET.
- Unsigned-offset, unscaled, register-offset and pair load/store paths.
- SVC host-call hook and a limited Darwin arm64 syscall bridge for `write(1/2)`, `getpid`, `exit`, anonymous/private `mmap`, full-region `mprotect` and `munmap`; NZCV MRS/MSR and selected barrier/BTI hints.
- Scalar FP FMOV, FADD, FSUB, FMUL, FDIV and S/D memory transfers.
- V0–V31 128-bit register storage, Q load/store and selected NEON integer add/AND/ORR/EOR operations.
- Multi-image address-space fetch/read/write, stack memory, instruction budget and segment permission checks.
- Unsupported instructions trap with their PC and opcode; they are not silently skipped.
- This is an interpreter, not a JIT, and its ISA coverage is still incomplete.

#### Unified runtime and Objective-C
- `AArch64Runtime` coordinates DyldLinker, the shared CPU address space, exports and Objective-C metadata.
- Objective-C class list and classic/relative method metadata readers.\n- Native object allocation/deallocation using parsed `instanceSize`, an `isa` class pointer and the emulated Darwin heap.\n- Native-object selector dispatch resolves `isa`, searches class/superclass methods and can invoke registered bridge methods or supported ARM64 IMPs.
- Selector lookup and bridge dispatch.
- Native IMP call bridge through the AArch64 CPU using the Darwin integer ABI (self=x0, _cmd=x1, arguments from x2, result in x0), for instructions supported by the interpreter.
- Android-backed UIView, UILabel and UIButton subset.

### Major gaps

- No complete AArch64 ISA, NEON, crypto/SHA/AES, FP edge cases, SVE or JIT.
- The synthetic libSystem covers only a small C memory/string subset; no complete Apple libSystem, file-backed mmap, partial unmap/protection, file I/O, sockets, thread scheduler, TLS, signals or full process model.
- No complete dyld shared cache, pointer authentication or legacy rebase/bind opcode streams; two-phase mapping covers ordinary dependency cycles but not every dyld initialization/closure behavior.
- Objective-C remains partial: pointer-isa objects only, no ARC retain/release semantics, blocks, categories/protocol realization, tagged pointers or complete runtime API.
- No Foundation/CoreFoundation, CoreGraphics, UIKit view controllers, Auto Layout, event loop or broad UIKit coverage.
- No complete app sandbox, keychain, entitlements, notifications, media or lifecycle services.
- No end-to-end third-party IPA launch test. Commercial apps remain unsupported.

## Build and tests

CI runs:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

Unit tests include synthetic Mach-O, dyld dependency/bind, Objective-C method-list/IMP bridge and AArch64 integer, FP, NEON and cross-image branch programs. A green build confirms those test fixtures only; it does not establish compatibility with arbitrary iOS apps.

## Next milestones

1. Broader NEON/SIMD and FP ISA coverage, vector memory addressing and conditional operations.
2. Darwin/libSystem host-call layer, thread/TLS and two-phase dependency graph mapping.
3. Expand Darwin/libSystem syscalls with a sandboxed VFS, thread/TLS and process lifecycle.\n4. Full Objective-C runtime semantics, including object/ivar/ARC/block support.
4. Foundation/CoreFoundation surface and UIKit lifecycle/event-loop/graphics adapters.
5. Purpose-built end-to-end iOS sample app launch tests before attempting third-party apps.


## Additional AArch64 Advanced SIMD coverage

The interpreter now includes tested NEON operations for vector ADD/SUB/MUL/CMEQ, bitwise AND/ORR/EOR/NOT, NEG/ABS, immediate SHL/SSHR/USHR, EXT, REV64, ZIP1/UZP1/TRN1, GPR-to-vector DUP, and single-register LD1/ST1, in addition to scalar FP and Q-register load/store support. This remains a partial A64/NEON implementation; unimplemented encodings trap explicitly.
