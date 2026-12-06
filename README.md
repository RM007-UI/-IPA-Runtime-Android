# IPA Runtime Android

Independent Android research project for building a constrained iOS binary-compatibility runtime.

## Current status — alpha 0.11 (ARM64 loader prototype + Objective-C metadata + UIKit subset)

**This is not yet an iOS emulator and does not run Instagram, Telegram, or arbitrary IPA apps.** The project now contains real runtime building blocks, but the native instruction backend and most Apple frameworks are still missing.

## Implemented

### IPA and Mach-O foundation
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing.
- Mach-O thin and FAT architecture/header inspection.
- Load-command parsing for dependencies, RPATHs, segments, sections, entry point and linkedit metadata.
- Chained-fixup headers, import tables, symbol strings and pointer-chain inspection.

### dyld / ARM64 loader prototype
- Selects an ARM64 slice and validates load commands and segment file/VM ranges.
- Creates bounded, zero-filled in-memory segment images with a 512 MiB total mapping cap and 256 MiB per-segment cap.
- Translates the `LC_MAIN` file offset into a mapped address.
- Parses the dyld exports trie, including regular, absolute and re-export metadata.
- Applies chained rebase/bind fixups for the supported unauthenticated userland pointer formats:
  - `DYLD_CHAINED_PTR_ARM64E` (1)
  - `DYLD_CHAINED_PTR_64` (2)
  - `DYLD_CHAINED_PTR_64_OFFSET` (6)
  - `DYLD_CHAINED_PTR_ARM64E_USERLAND` (9)
  - `DYLD_CHAINED_PTR_ARM64E_USERLAND24` (12)
- Uses an explicit symbol-resolver interface; unresolved strong imports are rejected.
- Rejects authenticated/PAC pointers and shared-cache pointer formats instead of guessing their target addresses.
- Does not create executable memory or execute mapped machine code.

### Objective-C runtime metadata
- Reads Objective-C class lists and class metadata from a loaded image.
- Reads class names, superclass addresses, instance sizes and class/instance method metadata.
- Supports classic and relative/small method-list layouts.
- Supports registered Java bridge methods and basic selector lookup/dispatch.
- Native Objective-C IMP addresses are recorded, but they cannot be called until an ARM64 instruction backend exists.

### UIKit compatibility subset
- Android-backed `UIView`, `UILabel` and `UIButton` wrappers.
- Basic frames, subviews, text, colors, visibility, alpha, enabled state and touch-up-inside callbacks.
- This is a deliberately small Android view bridge, not Apple's complete UIKit implementation.

### Tests and CI
- Unit tests cover Mach-O/plist parsing, chained fixup decoding and walking, bind import metadata, dyld segment mapping, rebase/bind application, slide handling, export trie parsing, Objective-C classic/relative method lists and explicit rejection of unsupported pointer-authentication/shared-cache cases.
- GitHub Actions runs unit tests, builds a debug APK and uploads the APK artifact.

## Not implemented yet

- AArch64 instruction interpreter or JIT, and safe invocation of native ARM64 code.
- Complete dependency loading and symbol resolution across the app's full dylib/framework graph.
- Pointer-authentication signing/authenticated chained fixups.
- Shared-cache integration and dyld closure support.
- Legacy `LC_DYLD_INFO` rebase/bind opcode interpreter.
- Full Objective-C semantics: categories, protocols, ivar layout/access, blocks, ARC/runtime edge cases and native IMP invocation.
- Foundation, CoreFoundation, CoreGraphics, UIKit view controllers, Auto Layout, event loop and broad API coverage.
- iOS services such as sandbox, keychain, entitlements, notifications, networking integration, media and app lifecycle.
- End-to-end IPA launch and compatibility testing with real third-party apps.

ARM64 support does not by itself make an iOS binary executable on Android. A working app needs the CPU/ABI layer, dyld-compatible loading, Objective-C dispatch, frameworks and OS services to agree.

## Build and tests

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Next engineering milestones

1. Build an AArch64 execution backend with strict memory permissions and instruction-level tests.
2. Implement dependency graph loading and symbol resolution for a controlled set of system libraries.
3. Extend Objective-C runtime metadata and native method dispatch on top of the CPU backend.
4. Expand Foundation/CoreFoundation and graphics/event-loop primitives.
5. Increase UIKit coverage in small, testable API groups.
6. Only then attempt an end-to-end app launch, starting with a purpose-built sample binary.
