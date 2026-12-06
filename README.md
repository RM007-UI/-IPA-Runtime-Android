# IPA Runtime Android

Independent Android research project for inspecting iOS IPA bundles and developing the foundations of a native compatibility runtime.

## Current status — alpha 0.3 (analysis milestone)

**This is not yet an iOS emulator and does not execute IPA applications.** The current deliverable is an APK that inspects app bundles and executable metadata.

### Implemented
- Android file picker for IPA archives.
- ZIP bundle scan and primary `Payload/*.app` discovery.
- XML and binary `Info.plist` parsing for common app metadata.
- Mach-O thin 32/64-bit and FAT/Universal architecture recognition.
- Load-command parsing for:
  - linked dylibs and RPATH entries
  - ARM64 segments and virtual/file ranges
  - entry-point and symbol-table metadata
  - code-signature and encryption flags
  - platform, minimum iOS version, SDK version and UUID
  - dyld info, chained-fixup and exports-trie metadata
- CI unit tests for Mach-O parsing and binary plist handling.
- GitHub Actions builds and uploads a debug APK.

### Not implemented yet
- Mach-O images are **not mapped or executed**.
- No dyld-compatible dynamic linker or relocation/fixup engine.
- No Objective-C runtime, Foundation, UIKit, CoreGraphics, or iOS kernel/service compatibility.
- No application signing, keychain, sandbox, notification, media, or lifecycle emulation.
- Modern iOS Instagram and Telegram cannot run in this version.

## Build and tests

CI runs:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Next engineering milestones

1. Parse all required Mach-O load commands, chained-fixup structures and relocation types.
2. Build a safe segment-map planner and validate an ARM64 image layout without executing it.
3. Prototype a minimal loader against a purpose-built test binary.
4. Add dyld-style dependency resolution and Objective-C runtime compatibility.
5. Implement carefully scoped Foundation and graphics/event-loop subsets.
6. Maintain an app compatibility matrix; commercial apps are not considered supported until tested end-to-end.

Do not interpret ARM64 support as iOS compatibility: Mach-O binaries depend on Apple ABI, runtime libraries and system services which Android does not provide.
