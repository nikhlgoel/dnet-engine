# DNet for Android

The phone app (ADR-0016, ADR-0017). Kotlin shell in `app/`, screens in `apps/dnet-tray/src/mobile`, shared Rust in
`crates/dnet-mobile` and `crates/dnet-filter`.

## Build

Needs JDK 17 or later, the Android SDK with NDK 28.2.13676358, Go (the version the core pins), the Rust targets
`aarch64-linux-android` and `x86_64-linux-android`, and Node with pnpm.

```powershell
powershell -File apps/dnet-android/build-android.ps1
```

The script builds the page, the Rust libraries and the core, then the debug APKs under
`app/build/outputs/apk/debug`. Pass `-Gradle <path to gradle.bat>` if Gradle is not on the path.

## Release

```powershell
$env:DNET_KEYSTORE_PROPERTIES = '<folder outside the repository>\keystore.properties'
powershell -File apps/dnet-android/build-android.ps1 -Release
```

The file names `storeFile`, `storePassword`, `keyAlias` and `keyPassword`. Without it the release is unsigned.
Every release must be signed with the same key, or phones refuse the update.

## Test

```powershell
cargo test -p dnet-mobile -p dnet-filter
```

The screens are tested with the rest of the window (`cd apps/dnet-tray; pnpm test`).
