# IPA Runtime Android

Independent Android research project for inspecting iOS IPA bundles and developing the foundations of an Android-side compatibility runtime.

## Current status — alpha 0.6 (ARM64 chained-pointer decoding)

**This is not yet an iOS emulator and does not execute IPA applications.** The current APK inspects app bundles, validates selected ARM64 Mach-O metadata, parses chained-fixup tables and decodes supported pointer words in isolation. It does not apply relocations or binds to mapped memory.

### Implemented
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing for common app metadata.
- Mach-O thin 32/64-bit and FAT/Universal architecture recognition.
- Load-command parsing for dylibs, RPATHs, segments, entry points, symbols, code-signature and encryption metadata.
- Platform, minimum iOS version, SDK version, UUID and dyld metadata.
- Chained-fixups data-range discovery in thin and FAT ARM64 Mach-O files.
- Chained-fixups header, starts-in-image, starts-in-segment, page-start and import-table validation.
- Bitfield decoding for common chained pointer formats: ARM64E, ARM64E userland/userland24, PTR_64, PTR_64_OFFSET and PTR_32.
- ARM64 Mach-O load-map preflight:
  - validate load-command bounds and ARM64 image headers
  - validate segment file/virtual ranges and page offsets
  - detect overlapping virtual segments and invalid entry-point placement
  - report segment read/write/execute permissions
- GitHub Actions tests for Mach-O, FAT byte order, plist parsing, load-map checks and chained-fixup pointer decoding.
- GitHub Actions builds and uploads a debug APK.

### Not implemented yet
- Chained pointer words are decoded in isolation but **not walked through every page chain or applied**.
- No segment memory mapper, relocation engine or executable-code runtime.
- No dyld-compatible dynamic linker or complete dependency resolver.
- No Objective-C runtime, Foundation, UIKit, CoreGraphics or iOS kernel/service compatibility.
- No app sandbox, keychain, signing, notifications, media or lifecycle emulation.
- Modern iOS Instagram and Telegram cannot run in this version.

## Build and tests

CI runs:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Next engineering milestones

1. Walk page chains from real Mach-O segment data and validate next-pointer offsets.
2. Apply supported rebase/bind fixups in a guarded test memory image.
3. Build a restricted native loader test harness for a purpose-built ARM64 sample.
4. Resolve dependencies and symbols for a self-contained sample image.
5. Prototype Objective-C runtime and a minimal Foundation subset.
6. Add graphics/event-loop compatibility only after code loading and runtime calls are proven.

ARM64 support alone does not imply iOS compatibility: iOS binaries also depend on Apple ABI, runtime libraries and OS services that Android does not provide.
