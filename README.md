# IPA Runtime Android

Android research project building a constrained iOS binary-compatibility runtime. The current build is an early prototype, not a general IPA emulator.

## Current status — alpha 0.12 (AArch64 interpreter prototype)

**Instagram and Telegram iOS IPAs do not run yet.** The project has a Mach-O loader prototype, an instruction interpreter for a bounded AArch64 subset, Objective-C metadata parsing/IMP bridge plumbing, and a small Android-backed UIKit subset. Native app launch still needs a much broader CPU/OS/framework implementation.

### Implemented

#### IPA and Mach-O foundation
- Android IPA picker, ZIP bundle discovery, XML/binary Info.plist parsing.
- Mach-O thin/FAT architecture and load-command parsing.
- ARM64 segment/section mapping with bounds and memory-size limits.
- Export trie parsing and supported chained rebase/bind fixup application.
- Explicit symbol resolver interface; unresolved strong imports are rejected.
- Unsupported authenticated/PAC and shared-cache pointer types fail closed.

#### AArch64 CPU interpreter
- X0–X30, SP, PC and NZCV flag state.
- MOVN/MOVZ/MOVK; ADD/SUB immediate and shifted-register forms.
- Logical shifted-register and logical-immediate forms.
- Conditional select, multiply-add and integer division.
- B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET.
- Unsigned-offset, unscaled, register-offset and pair load/store paths.
- SVC host-call hook, NZCV MRS/MSR, selected barrier/BTI hints.
- Instruction budget, mapped-memory bounds and segment read/write/execute checks.
- Unsupported instructions trap with their PC and opcode; they are not silently skipped.
- A bounded stack is provided for loaded-image CPU instances.

#### Objective-C and UIKit prototypes
- Objective-C class list and classic/relative method metadata readers.
- Selector lookup and bridge dispatch.
- Native IMP call bridge through the AArch64 CPU using the Darwin integer ABI (self=x0, _cmd=x1, arguments from x2, result in x0), for instructions supported by the interpreter.
- Android-backed UIView, UILabel and UIButton subset.

### Major gaps

- This is an interpreter, not a JIT; its instruction coverage is far below the AArch64 ISA and has no NEON/SIMD implementation yet.
- No Darwin syscall/libSystem implementation, thread scheduler, TLS, signals or process model.
- No complete dyld dependency graph, shared cache, legacy rebase/bind opcode streams or pointer authentication.
- No complete Objective-C runtime: ARC edge cases, blocks, categories/protocol semantics and full runtime APIs remain incomplete.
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

Unit tests include synthetic Mach-O, dyld fixup, Objective-C method-list and AArch64 instruction programs. A green build confirms those test fixtures only; it does not establish compatibility with arbitrary iOS apps.

## Next milestones

1. NEON/SIMD register file, vector loads/stores and common vector operations.
2. Broader AArch64 integer/FP ISA coverage and real app instruction traces.
3. Darwin/libSystem host-call layer, thread/TLS and dynamic library dependency loading.
4. Objective-C runtime semantics and Foundation/CoreFoundation surface.
5. UIKit lifecycle, event dispatch, layout and graphics bridge.
6. End-to-end launch tests on purpose-built ARM64 iOS sample apps before attempting third-party apps.
