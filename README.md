# IPA Runtime Android

Independent Android research project for inspecting iOS IPA bundles and developing the foundations of an Android-side compatibility runtime.

## Current status — alpha 0.10 (read-only chained-pointer and import-symbol analysis)

**This is not yet an iOS emulator and does not execute IPA applications.** The APK inspects app bundles, validates selected ARM64 Mach-O metadata, and performs a bounded, read-only walk of supported chained-pointer pages. It does not map executable memory or apply relocations.

### Implemented
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing for common app metadata.
- Mach-O thin 32/64-bit and FAT/Universal architecture recognition.
- Load-command parsing for dylibs, RPATHs, segments, entry points, symbols, code-signature and encryption metadata.
- Platform, minimum iOS version, SDK version, UUID and dyld metadata.
- Chained-fixups data-range discovery in thin and FAT ARM64 Mach-O files.
- Chained-fixups header, starts-in-image, starts-in-segment, page-start and import-table validation.\n- Maps bind ordinals to imported symbol names, library ordinals, weak/strong flags and addends for supported import-table formats.
- Bitfield decoding for common chained pointer formats, including ARM64E/userland/shared-cache, PTR_64, PTR_64_OFFSET, PTR_32, PTR_32_CACHE and PTR_32_FIRMWARE.
- Bounded read-only chain walking for the first embedded ARM64 Mach-O executable up to 64 MiB:
  - scans page starts and multi-start chain entries
  - validates pointer-word, page and file bounds
  - classifies rebase/bind/non-pointer entries
  - reports a small sample of decoded pointer words
  - does not alter the binary or apply fixups
- ARM64 Mach-O load-map preflight:
  - validate load-command bounds and ARM64 image headers
  - validate segment file/virtual ranges and page offsets
  - detect overlapping virtual segments and invalid entry-point placement
  - report segment read/write/execute permissions
- GitHub Actions tests for Mach-O, FAT byte order, plist parsing, load-map checks, pointer formats (including 32-bit cache/firmware), page-chain walking and bind-to-symbol mapping.
- GitHub Actions builds and uploads a debug APK.

### Not implemented yet
- Chained pointer words are decoded and walked read-only; **rebases and binds are not applied**.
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

1. Add more chain layouts and decode supported pointer types with real sample binaries.
2. Resolve chained bind ordinals against the import table without applying them.
3. Build a restricted native loader test harness for a purpose-built ARM64 sample.
4. Resolve dependencies and symbols for a self-contained sample image.
5. Prototype Objective-C runtime and a minimal Foundation subset.
6. Add graphics/event-loop compatibility only after code loading and runtime calls are proven.

ARM64 support alone does not imply iOS compatibility: iOS binaries also depend on Apple ABI, runtime libraries and OS services that Android does not provide.
