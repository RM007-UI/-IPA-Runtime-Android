# IPA Runtime Android

Independent Android research project for inspecting iOS IPA bundles and developing the foundations of a native compatibility runtime.

## Current status — alpha 0.4 (ARM64 load-map preflight)

**This is not yet an iOS emulator and does not execute IPA applications.** The APK currently inspects app bundles and validates metadata needed by a future loader.

### Implemented
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing for common app metadata.
- Mach-O thin 32/64-bit and FAT/Universal architecture recognition.
- Load-command parsing for linked dylibs, RPATH, segments, entry point, symbol table, code-signature and encryption metadata.
- Platform, minimum iOS version, SDK version, UUID, dyld info and chained-fixup/export-trie metadata.
- ARM64 Mach-O load-map preflight:
  - validate 64-bit ARM64 images and load-command bounds
  - validate segment file ranges and virtual-memory ranges
  - detect overlapping segments and invalid entry-point placement
  - report segment read/write/execute permissions
- GitHub Actions unit tests for Mach-O, FAT byte order, binary plist and load-map validation.
- GitHub Actions builds and uploads a debug APK.

### Not implemented yet
- No segment memory mapping or relocation processing.
- No chained-fixup application or full dyld-compatible dependency resolver.
- No Objective-C runtime, Foundation, UIKit, CoreGraphics, or iOS kernel/service compatibility.
- No application signing, keychain, sandbox, notifications, media, or lifecycle emulation.
- Modern iOS Instagram and Telegram cannot run in this version.

## Build and tests

CI runs:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Next engineering milestones

1. Parse and apply supported ARM64 Mach-O relocation and chained-fixup types.
2. Implement actual segment mapping in a constrained native test harness.
3. Resolve dependent dylibs for a purpose-built sample image.
4. Prototype Objective-C runtime and a minimal Foundation subset.
5. Add graphics/event-loop compatibility only after native code loading is proven.
6. Maintain an app compatibility matrix; commercial apps are unsupported until tested end-to-end.

ARM64 support does not imply iOS compatibility: Mach-O binaries also depend on Apple ABI, runtime libraries and system services which Android does not provide.
