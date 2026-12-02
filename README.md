# Keep: FROST threshold signer for Android

[Keep](https://github.com/privkeyio/keep-android) is a [FROST](docs/frost.md) (Flexible Round-Optimized Schnorr Threshold Signatures) threshold signing app and dedicated Nostr event signer for Android. It allows users to hold FROST key shares on their phone and sign Nostr events without any single device ever holding the full private key. Keep implements the [NIP-55](https://github.com/nostr-protocol/nips/blob/master/55.md) Android Signer protocol and [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) remote signing, so any compatible Nostr client can request signatures directly.

Keep serves as a dedicated Nostr event signer that keeps private key material segregated from client apps, implementing NIP-55 and NIP-46 with per-app permissions, background signing, and multiple account support. Keep goes further by splitting keys into FROST threshold shares (2-of-3, 3-of-5, etc.) so that no single device ever holds the complete private key.

<div align="center">

[![CI](https://img.shields.io/github/actions/workflow/status/privkeyio/keep-android/ci.yml?labelColor=27303D)](https://github.com/privkeyio/keep-android/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/privkeyio/keep-android?labelColor=27303D&color=0877d2)](/LICENSE)

</div>

# Features

- FROST threshold signing (2-of-3, 3-of-5, etc.)
- NIP-55 Android Signer protocol (intents + content provider)
- NIP-46 remote signing (bunker service)
- Import and export FROST shares via QR code or text
- Import existing nsec keys
- Multiple account support
- Per-app signing permissions and policies
- Signing history and audit log
- Biometric and PIN authentication
- Hardware-backed key storage (Android Keystore)
- Kill switch for emergency key deletion
- SOCKS proxy support (Tor)
- NIP-44 encryption and decryption
- Background signing with configurable rate limits
- Certificate pinning for relay connections
- Encrypted backup and restore
- Bitcoin wallet descriptor coordination (multisig)

# Download

[<img src="./assets/zapstore.svg"
alt="Get it on Zapstore"
height="70">](https://zapstore.dev/apps/io.privkey.keep)
[<img src="./assets/obtainium.png"
alt="Get it on Obtainium"
height="70">](https://github.com/ImranR98/Obtainium)
[<img src="https://github.com/machiav3lli/oandbackupx/raw/034b226cea5c1b30eb4f6a6f313e4dadcbb0ece4/badge_github.png"
alt="Get it on GitHub"
height="70">](https://github.com/privkeyio/keep-android/releases)
[<img src="https://fdroid.gitlab.io/artwork/badge/get-it-on.png"
alt="Get it on F-Droid"
height="70">](https://f-droid.org/en/packages/io.privkey.keep/)

# Usage

Any Nostr client that supports NIP-55 or NIP-46 can use Keep for signing.

Supported NIP-55 operations: `get_public_key`, `sign_event`, `nip04_encrypt`, `nip04_decrypt`, `nip44_encrypt`, `nip44_decrypt`, `nip44v3_encrypt`, `nip44v3_decrypt`, `decrypt_zap_event`.

# Building

Exact toolchain versions are required. The build fails fast on any mismatch.

- Rust `1.89.0` (pinned in `keep/rust-toolchain.toml`, auto-selected by rustup)
- Android NDK `29.0.14206865` (install via `sdkmanager "ndk;29.0.14206865"`)
- `cargo-ndk` `4.1.2`: `cargo install --locked cargo-ndk --version 4.1.2`
- JDK 21
- cmake and ninja (`apt-get install cmake ninja-build` on Debian or Ubuntu)
- `ANDROID_HOME` exported to the SDK root. The Rust build does not read `local.properties`.

```bash
git clone https://github.com/privkeyio/keep keep
git -C keep checkout "$(tr -d '[:space:]' < keep.version)"
./gradlew assembleDebug
```

The `keep` checkout must sit at the commit pinned in `keep.version` with a clean worktree, or the build stops and prints how to fix it. Set `KEEP_REPO` if the checkout lives elsewhere. Gradle rebuilds the Rust libraries automatically when sources change.

The debug build writes one APK per ABI to `app/build/outputs/apk/debug/`. To build a release APK and check it against a published one, follow [REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md).

## Typechecking against a changed core

Changing keep-mobile's FFI leaves the generated Kotlin bindings stale, and regenerating them normally means a full Android cross-compile even though the Kotlin itself is platform independent. To refresh them from a plain host build instead:

```bash
KEEP_REPO=../keep ./scripts/refresh-bindings.sh
./gradlew compileDebugKotlin
```

This needs no NDK, no `cargo-ndk` and no Android targets. It writes no `jniLibs`, so the app compiles but fails at runtime with an `UnsatisfiedLinkError`. Use it while iterating on a core change, and `./gradlew assembleDebug` to run anything.

Run `scripts/check-toolchain-pins.sh` to verify pinned versions are consistent across build scripts and CI workflows.

# Contributing

[GitHub issues](https://github.com/privkeyio/keep-android/issues) and [pull requests](https://github.com/privkeyio/keep-android/pulls) are welcome.

Translations are welcome. Seed locales (Portuguese (Brazil), Spanish, German, Japanese) live under `app/src/main/res/values-<lang>[-r<REGION>]/strings.xml`; store listings live under `fastlane/metadata/android/<locale>/`. A managed translation platform (Crowdin or Weblate) is on the backlog; until it lands, translations are contributed via pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full translator workflow. `scripts/check-locale-drift.sh` fails CI if a locale is missing any translatable key from the default `values/strings.xml`.

By contributing to this repository, you agree to license your work under the MIT license. Any work contributed where you are not the original author must contain its license header with the original author(s) and source.

# License

MIT
