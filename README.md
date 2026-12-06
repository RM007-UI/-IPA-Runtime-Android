# IPA Runtime Android

An independent Android research project for inspecting iOS IPA packages and, eventually, researching a native compatibility runtime.

## Current status — alpha1

- Android app with document picker for .ipa files
- Reads IPA as ZIP and checks the conventional Payload app bundle layout
- Reports package entries
- GitHub Actions workflow builds a debug APK

**Important:** this alpha does not execute iOS applications. Selecting or inspecting an IPA is not the same as running it. Modern Instagram and Telegram iOS builds require a substantial iOS compatibility layer that does not exist in this project yet.

## Build

Open with Android Studio or run:

```bash
gradle assembleDebug
```

APK: `app/build/outputs/apk/debug/app-debug.apk`

## Roadmap

1. Parse binary/XML Info.plist reliably.
2. Parse thin/fat Mach-O headers and list ARM64 slices.
3. Resolve load commands, dylibs, frameworks and minimum OS metadata.
4. Build a test harness for harmless sample binaries.
5. Research an Objective-C runtime and carefully scoped Foundation/UIKit compatibility layer.

No proprietary Apple frameworks or app binaries are bundled.
