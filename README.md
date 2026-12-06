# IPA Runtime Android

Independent Android research project for inspecting iOS IPA bundles and developing the foundations of an Android-side compatibility runtime.

## Current status — alpha 0.5 (Mach-O / dyld metadata preflight)

**This is not yet an iOS emulator and does not execute IPA applications.** The current APK inspects app bundles, validates selected ARM64 Mach-O metadata, and parses chained-fixup structures. It does not map code into memory or apply fixups.

### Implemented
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing for common app metadata.
- Mach-O thin 32/64-bit and FAT/Universal architecture recognition.
- Load-command parsing for dylibs, RPATHs, segments, entry points, symbols, code-signature and encryption metadata.
- Platform, minimum iOS version, SDK version, UUID and dyld metadata.
- Chained-fixups data range discovery in thin and FAT ARM64 Mach-O files.
- Chained-fixups header, starts-in-image, starts-in-segment, page-start and import-table validation.
- ARM64 Mach-O load-map preflight:
  - validate load-command bounds and ARM64 image headers
  - validate segment file/virtual ranges and page offsets
  - detect overlapping virtual segments and invalid entry-point placement
  - report segment read/write/execute permissions
- GitHub Actions tests for Mach-O, FAT byte order, plist parsing, load-map checks and chained-fixups metadata.
- GitHub Actions builds and uploads a debug APK.

### Not implemented yet
- Chained fixups are inspected but **not applied** to mapped pointers.
- No dyld-compatible dynamic linker or complete dependency resolver.
- No Mach-O memory mapper, relocation engine, or executable-code runtime.
- No Objective-C runtime, Foundation, UIKit, CoreGraphics, or iOS kernel/service compatibility.
- No app sandbox, keychain, signing, notifications, media, or lifecycle emulation.
- Modern iOS Instagram and Telegram cannot run in this version.

## Build and tests

CI runs:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Next engineering milestones

1. Implement supported chained-pointer formats and ARM64 fixup decoding with strict bounds tests.
2. Build a restricted native loader test harness for a purpose-built ARM64 sample.
3. Resolve dependencies and symbols for a self-contained sample image.
4. Prototype Objective-C runtime and a minimal Foundation subset.
5. Add graphics/event-loop compatibility only after code loading and runtime calls are proven.
6. Maintain an app compatibility matrix; commercial apps remain unsupported until tested end-to-end.

ARM64 support alone does not imply iOS compatibility: iOS binaries also depend on Apple ABI, runtime libraries and OS services that Android does not provide.
