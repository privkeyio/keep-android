# Reproducible Builds

This document describes how to independently rebuild an official keep-android release from source and confirm that its APKs match the ones published on the corresponding [GitHub release](https://github.com/privkeyio/keep-android/releases). The payload of each APK is reproducible byte for byte. Only the signing block differs, because it needs the release signing key.

The recipe is pinned, self-contained, and does not require contacting the maintainers. The `.github/workflows/reproducibility.yml` job runs the same recipe weekly and on every release tag. It rebuilds the latest release in the pinned container and compares each APK against the published one. A pull request labeled `reproducibility` runs the container build too, without the comparison. If your build does not match, that job is the reference and your environment drift is the likely cause.

## Overview

A reproducible keep-android build requires:

1. Source at the exact commit of the release tag.
2. The `keep` Rust workspace at the SHA pinned in `keep.version`.
3. Exact toolchain versions (JDK, Android SDK build-tools and platform, Android NDK, Rust, cargo-ndk).
4. `SOURCE_DATE_EPOCH` derived from the later of the two repos' HEAD commit times.
5. Path remapping in `rustc` (already encoded in `build-rust.sh`).

Two paths are supported:

- **Container build** (Section 4), the canonical path. Releases are built this way, in `Dockerfile.reproducible` at the repo root.
- **Host build** (Section 3), with the pinned toolchain installed on your own machine.

After building, compare against the release APKs with `apksigcopier` (Section 5).

## 1. Pinned Toolchain (source of truth)

`scripts/check-toolchain-pins.sh` cross-validates the Rust, cargo-ndk, NDK, JDK major, build-tools, and Android platform pins across every file where they appear, including `Dockerfile.reproducible`, and reports the AGP, Kotlin Compose plugin, and KSP versions. CI runs it on every pull request. Do not substitute.

| Component                  | Version                                  | Source of truth                                  |
|----------------------------|------------------------------------------|--------------------------------------------------|
| Container base             | Debian 13 trixie-slim (digest-pinned, linux/amd64) | `Dockerfile.reproducible` (`FROM debian@sha256:...`) |
| JDK                        | 21 (OpenJDK from Debian in the container, Temurin in CI) | `build.gradle.kts` (`expectedJavaMajor = 21`) |
| Android SDK build-tools    | 37.0.0                                   | `.github/workflows/release.yml` (`BUILD_TOOLS_VERSION`) |
| Android platform           | `android-37.0`                           | `Dockerfile.reproducible` (`ANDROID_PLATFORM`)   |
| Android `compileSdk`       | 37                                       | `app/build.gradle.kts`                           |
| Android `targetSdk`        | 36                                       | `app/build.gradle.kts`                           |
| Android `minSdk`           | 33                                       | `app/build.gradle.kts`                           |
| Android NDK                | 29.0.14206865                            | `build.gradle.kts` (`expectedNdkVersion`)        |
| Rust (rustc/cargo)         | 1.89.0                                   | `build-rust.sh` (`EXPECTED_RUST`) / `keep/rust-toolchain.toml` |
| cargo-ndk                  | 4.1.2                                    | `build-rust.sh` (`CARGO_NDK_VERSION`)            |
| Android Gradle Plugin      | 9.5.3                                    | `build.gradle.kts`                               |
| Kotlin Compose plugin      | 2.5.0                                    | `build.gradle.kts`                               |
| KSP                        | 2.3.15                                   | `build.gradle.kts`                               |

The container build is the canonical reproducibility path. Its base image is pinned by digest, and the Gradle distribution and the Android build-tools, platform, NDK, and cargo-ndk downloads are pinned by SHA-256. It does not use `sdkmanager` or accept SDK licenses, so the Android Gradle Plugin cannot download a missing SDK component on its own. Every Maven dependency, AGP's own tools included, is checked against its SHA-256 in `gradle/verification-metadata.xml`, and Gradle fails the build on a missing or mismatched entry. Dependabot does not update this file, so a Gradle dependency PR fails CI until the file is regenerated on its branch. Regenerate from an empty Gradle cache so it hashes fresh downloads, not whatever is already cached. With `GRADLE_USER_HOME=$(mktemp -d)` exported, run `./gradlew --write-verification-metadata sha256 assembleDebug testDebugUnitTest lintDebug assembleDebugAndroidTest connectedDebugAndroidTest` with an emulator or device attached, since lint and the instrumented test runner resolve some of their artifacts only when they run. Then, in a separate run with `SOURCE_DATE_EPOCH` set, run `./gradlew --write-verification-metadata sha256 assembleRelease`. Gradle records aapt2 only for the host OS, so after an AGP bump add the hashes of the other two of `aapt2-<version>-linux.jar`, `aapt2-<version>-osx.jar` and `aapt2-<version>-windows.jar` to the aapt2 entry by hand. Check each new hash against the `.sha1` or `.sha256` the repository publishes beside the artifact before committing. The Rust toolchain is still trusted on TLS alone, since rustup checks components against a channel manifest it fetches without a signature check. Host builds on other distros may not produce byte-identical APKs even with matching tool versions, since the aws-lc native build uses the host's cmake and gcc, and aapt2 and the dex tooling can embed host libc strings and tzdata.

## 2. Pinned Source

- **keep-android**: check out the tag of the release you are reproducing (e.g. `v1.5.1`). The `keep` pin lives in [`keep.version`](https://github.com/privkeyio/keep-android/blob/main/keep.version) at that tag. Read it with `tr -d '[:space:]' < keep.version`.
- **keep** (Rust workspace): checked out at the 40-character hex SHA in `keep.version`. The Gradle task `verifyKeepVersion` aborts the build if the checkout is at another commit or has a dirty worktree, so you cannot silently reproduce against the wrong sources.

> **Trust model.** The recipe pins `keep` by commit SHA, which defeats post-hoc tampering of the `keep` repo, but does not by itself attest to who authored that commit. Before trusting a reproduction, verify the release's `SHA256SUMS.asc` against the signer fingerprints in Section 5.3. That signature is the anchor this guide pins, and it covers the published APKs, not the source. A reproduction does not authenticate the tag or the scripts it runs, so check the tag's own signature first, as Section 5.4 shows. Both build paths run `build-rust.sh`, Gradle, and the Dockerfile from the checked-out tag before anything is verified, so build in the container or another disposable environment rather than on a machine holding keys you care about.

Clone both:

```bash
# Pick the release tag you want to reproduce.
TAG=v1.5.1  # example, substitute the release you are verifying

git clone https://github.com/privkeyio/keep-android.git
# Check the tag's signature (Section 5.4) before checking it out.
git -C keep-android checkout "$TAG"

KEEP_SHA="$(tr -d '[:space:]' < keep-android/keep.version)"
git clone https://github.com/privkeyio/keep.git
git -C keep checkout "$KEEP_SHA"
```

For a host build, `keep` must be at `keep-android/keep`, or `KEEP_REPO` must point at it, as Section 3.2 does for the sibling layout above. The container build clones `keep` itself and needs only the keep-android checkout.

## 3. Host Build

### 3.1 Install the pinned toolchain

- **JDK 21**: install from your package manager or [Adoptium](https://adoptium.net/). Ensure `java -version` reports 21. Gradle refuses to run on any other major version.
- **Android SDK**: install `cmdline-tools`, then run:
  ```bash
  sdkmanager --install "platforms;android-37.0" \
                      "build-tools;37.0.0" \
                      "ndk;29.0.14206865"
  ```
  Export `ANDROID_HOME` to the SDK root.
- **cmake and ninja**: `build-rust.sh` builds the aws-lc native code with them and stops if `ninja` is missing. On Debian or Ubuntu, `apt-get install cmake ninja-build`.
- **Rust 1.89.0 + cargo-ndk 4.1.2**:
  ```bash
  rustup toolchain install 1.89.0
  cargo install --locked cargo-ndk --version 4.1.2
  ```
  `keep/rust-toolchain.toml` selects 1.89.0 automatically, and `build-rust.sh` adds the `aarch64-linux-android` and `x86_64-linux-android` targets itself.

`scripts/check-toolchain-pins.sh` checks that the pins agree with each other, not what is installed on your machine. `build-rust.sh` and Gradle check the installed Rust, cargo-ndk, NDK, and JDK versions and fail fast on a mismatch.

### 3.2 Build the APK

```bash
cd keep-android

export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
export KEEP_REPO="$PWD/../keep"
export AWS_LC_SYS_CMAKE_BUILDER=1

# Deterministic timestamp (later of the two repos' HEAD commit times).
# derive-sde.sh echoes an existing value unchanged, so clear any left over
# from building another release.
unset SOURCE_DATE_EPOCH
export SOURCE_DATE_EPOCH="$(./scripts/derive-sde.sh)"

# Native libs + UniFFI Kotlin bindings.
./build-rust.sh

./gradlew assembleRelease --no-daemon
```

Output: per-ABI APKs in `app/build/outputs/apk/release/`, namely `app-arm64-v8a-release.apk` and `app-x86_64-release.apk`. If no `KEYSTORE_FILE` is exported, Gradle signs them with the debug key. The payload is the same either way.

## 4. Container Build

`Dockerfile.reproducible` encapsulates the whole build. It pins a Debian base image by digest and installs the exact toolchain versions. The release workflow and the reproducibility workflow both build with it.

The container build requires `.git` to exist in the keep-android checkout, because `scripts/derive-sde.sh` reads the commit time from it. The shipped `.dockerignore` preserves `.git/`, so do not exclude it.

```bash
cd keep-android

# BuildKit is required for the `--output` export stage.
DOCKER_BUILDKIT=1 docker build \
    --build-arg KEEP_SHA="$(tr -d '[:space:]' < keep.version)" \
    --output type=local,dest=out \
    -f Dockerfile.reproducible \
    .

ls out/   # app-arm64-v8a-release.apk  app-x86_64-release.apk
```

The container:

1. Starts from a digest-pinned Debian 13 slim base, forced to linux/amd64 (BuildKit emulates it through QEMU on other hosts).
2. Installs OpenJDK 21, cmake, gcc, and rustup from Debian, then Android build-tools 37.0.0, platform `android-37.0`, NDK 29.0.14206865, Rust 1.89.0, and cargo-ndk 4.1.2.
3. Copies the keep-android sources in and clones `keep` at the pinned SHA.
4. Derives `SOURCE_DATE_EPOCH` with `scripts/derive-sde.sh`, then runs `build-rust.sh` and `./gradlew assembleRelease`.
5. Exports the signed per-ABI release APKs to `./out/`, signed with a per-build throwaway keystore unless a keystore is supplied (see Section 4.1).

### 4.1 Optional build-args and secrets

- `KEEP_SHA` (default: read from `keep.version`): 40-character hex commit SHA of the `keep` Rust workspace to check out. It must match `keep.version` in the build context, because `verifyKeepVersion` stops the build on any other commit. To build against a different pin for forensic use, change `keep.version` to the same SHA first.
- `KEEP_REMOTE` (default: `https://github.com/privkeyio/keep.git`): the remote to clone `keep` from. Only https URLs are accepted. Useful when mirroring the source behind a restricted network.
- `SOURCE_DATE_EPOCH` (default: derived by `scripts/derive-sde.sh` inside the container): deterministic timestamp for the build. The literal value `0` is accepted and honored verbatim (1970-01-01).
- A release keystore, through BuildKit secrets so it never lands in an image layer or in `docker history`. Pass all four: `--secret id=keystore,src=/path/to/keystore.jks`, `--secret id=keystore_pass,src=...`, `--secret id=key_alias,src=...`, and `--secret id=key_pass,src=...`, where each `src` file holds that one value.
- `KEYSTORE_FILE` / `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD` as build-args also work, but leave the values in `docker history`, so prefer the secrets above. `KEYSTORE_FILE` must be a path inside the container. A host path does not exist there, and the build then silently falls back to the throwaway key. `.dockerignore` also keeps `*.jks` and `*.keystore` out of the build context. When the file does exist, the other three must be set too or the build fails fast.

Without a keystore, a throwaway keystore is generated and used. Never ship an APK signed with it.

## 5. Verify the Result

### 5.1 Check the published APKs

The checks below run on your host, so they need the Android SDK build-tools even after a container build. Install the SDK command-line tools, run `sdkmanager --install "build-tools;37.0.0"`, and export `ANDROID_HOME` to the SDK root.

Download the APKs, `SHA256SUMS`, `SHA256SUMS.asc`, and `privkeyio-signing-key.asc` from the release. Each release publishes one APK per ABI, named `keep-android-<tag>-<abi>.apk`.

```bash
sha256sum -c SHA256SUMS
```

The official APKs are signed with APK signature scheme v2/v3. Many system `apksigner` packages (e.g. Debian's 0.9) are too old to verify those, so use the one from the Android SDK build-tools:

```bash
"$ANDROID_HOME/build-tools/37.0.0/apksigner" verify --print-certs \
    keep-android-v1.5.1-arm64-v8a.apk
```

The release signing certificate's SHA-256 digest is `3eb0e6f6f4e0962ebd717f84eea47428b73087b686c956633d6a9fcc4c854f50`. The release workflow refuses to publish an APK signed with any other certificate.

### 5.2 Compare against the release APK

`apksigcopier compare` checks that two APKs are identical apart from their signatures. It is the comparison F-Droid performs, and the one `.github/workflows/reproducibility.yml` runs. It calls `apksigner` from `PATH`. `scripts/apksigcopier-requirements.txt` pins apksigcopier and its one dependency by wheel SHA-256, and the reproducibility workflow installs from the same file.

```bash
# Release tags older than this file lack it, so read it from the default branch.
git show origin/main:scripts/apksigcopier-requirements.txt > /tmp/apksigcopier-requirements.txt
python3 -m venv ~/.venvs/apksigcopier
~/.venvs/apksigcopier/bin/pip install --only-binary :all: --require-hashes \
    -r /tmp/apksigcopier-requirements.txt
export PATH="$HOME/.venvs/apksigcopier/bin:$ANDROID_HOME/build-tools/37.0.0:$PATH"

apksigcopier compare keep-android-v1.5.1-arm64-v8a.apk out/app-arm64-v8a-release.apk
apksigcopier compare keep-android-v1.5.1-x86_64.apk out/app-x86_64-release.apk
```

Each command exits zero when the payloads match. For a host build, compare against the APKs in `app/build/outputs/apk/release/` instead of `out/`.

If a comparison fails, `diffoscope` shows where:

```bash
diffoscope --text diffoscope.txt \
    keep-android-v1.5.1-arm64-v8a.apk \
    out/app-arm64-v8a-release.apk
```

In a reproducible build, every `classes*.dex`, `resources.arsc`, `AndroidManifest.xml`, native `.so` library, and asset file is byte-identical, and only the signing block differs. If anything else differs, your environment has drifted from the pins.

You can also check that two builds of your own from the same sources produce identical bytes, without the published APKs at all. Run the container build twice into different `--output` directories, adding `--no-cache` to the second run so BuildKit does not hand back the first build's cached output, and compare the APKs with `apksigcopier compare`. Each build signs with its own throwaway key, so their SHA-256 hashes differ even when the payloads match.

### 5.3 Verify the release signature

`SHA256SUMS.asc` holds one or more GPG signatures over `SHA256SUMS`. A release is valid when at least one signature verifies and its key is one of the release signers below. `privkeyio-signing-key.asc`, attached to each release and kept in `keys/` in this repo, contains all of their public keys.

| Signer | Primary key fingerprint |
|--------|-------------------------|
| Kyle Santiago | `A47D 99B6 DB0D 715D 40C5  9A20 23AE 8A8E A7E2 4E38` |
| William K Santiago | `09AD A021 9D51 7F68 5D6D  ECDB 9316 FAD2 4096 C115` |

A good signature alone is not enough, because whoever can replace the release assets can also replace `privkeyio-signing-key.asc` with their own key. Check that each `VALIDSIG` line ends in a fingerprint from the table above.

```bash
gpg --import privkeyio-signing-key.asc
gpg --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS | grep VALIDSIG
# The last field of each VALIDSIG line is the signer's primary fingerprint.
# It must match a row in the table (ignore spaces).
sha256sum -c SHA256SUMS
```

Maintainers sign a published release with `scripts/sign-release.sh <tag>`. It checks the release tag as in Section 5.4 against the signer fingerprints in `$XDG_CONFIG_HOME/keep-android/release-signers.txt` (by default `~/.config/keep-android/release-signers.txt`, or the file named by `KEEP_RELEASE_SIGNERS`), one per line, a list each maintainer keeps outside the repo so that no change to the repo or the tag can widen it. It then re-checks the APKs against `SHA256SUMS`, rebuilds the tagged commit with the container build in Section 4, and refuses to sign unless every APK in `SHA256SUMS` is signed by the release certificate from Section 5.1 alone and matches the rebuild under `apksigcopier compare`. Only then does it append the signature to any already on the release and upload the result, so a signature means the signer reproduced the APKs from the signed tag and found them signed with the release key. It needs Docker with BuildKit, plus `apksigcopier` and `apksigner` on `PATH` as in Section 5.2. The script itself runs from your checkout, so review every change to `scripts/` and `keys/` before running it on a release. To add a signer, append their armored public key to `keys/privkeyio-signing-key.asc`, their fingerprint to `keys/release-signers.txt`, and a row to the table above, all in the same PR, and each maintainer adds the fingerprint to their own pinned list.

### 5.4 Verify the release tag

Each release tag is an annotated tag with a GPG signature from one of the release signers in Section 5.3. The release workflow refuses to build a tag that fails this check. Check it yourself before building, using the keys from a copy of `keys/privkeyio-signing-key.asc` you already trust, not from the checkout you are verifying.

```bash
gpg --import privkeyio-signing-key.asc
# The signed name must be the tag you asked for, or an old release could be passed off as a new one.
[ "$(git -C keep-android cat-file tag "$TAG" | sed -n '1,/^$/s/^tag //p')" = "$TAG" ] && echo "tag name matches"
git -C keep-android -c gpg.format=openpgp verify-tag --raw "$TAG" 2>&1 | grep -E 'GOODSIG|VALIDSIG'
# Expect a GOODSIG line, and the last field of VALIDSIG must match a fingerprint in the Section 5.3 table.
```

`scripts/verify-release-tag.sh <tag>` runs the same check against the keys and signer list in the repo, in a throwaway GPG home.

These earlier tags carry an SSH signature instead, which this check rejects: `v0.5.0`, `v0.5.1`, `v0.5.2`, `v0.6.1`, `v0.6.3`, `v1.5.0`, and `v1.5.1`. For those releases, `SHA256SUMS.asc` (Section 5.3) is the only signature this guide can anchor to.

## 6. Sources of Nondeterminism Addressed

1. **Build timestamps.** `scripts/derive-sde.sh` sets `SOURCE_DATE_EPOCH` to the later of the two repos' HEAD commit times, and it reaches cargo, AGP's packaging, and APK signing. Gradle refuses to build a release when it is unset, because AGP reads it from the Gradle process environment.
2. **Absolute paths in Rust debuginfo.** `build-rust.sh` passes `--remap-path-prefix` for the `keep` workspace, `keep-mobile`, `CARGO_HOME`, and the cargo registry and git checkouts.
3. **Play dependency metadata.** `dependenciesInfo { includeInApk = false; includeInBundle = false }` strips the encrypted dependency metadata blob, which carries a signing timestamp.
4. **Native library packaging.** `jniLibs.useLegacyPackaging = false` stores the `.so` files uncompressed and page-aligned.
5. **Locale, timezone, and file modes.** `build-rust.sh` sets `LC_ALL=C`, `TZ=UTC`, and `umask 022` before it writes anything.

## 7. Troubleshooting

- **`SOURCE_DATE_EPOCH is not set`**: you invoked `assembleRelease` without exporting it. Always run `export SOURCE_DATE_EPOCH="$(./scripts/derive-sde.sh)"` first.
- **`rustc version mismatch`**: rustup selected a different toolchain than `rust-toolchain.toml` pins. Run `rustup toolchain install 1.89.0` and ensure no `RUSTUP_TOOLCHAIN` override is set.
- **`keep checkout ... is at ... but keep.version pins ...`**: run the `Fix:` command the error prints, which checks out the pinned commit in the checkout Gradle used.
- **`cargo-ndk version mismatch`**: run `cargo install --locked cargo-ndk --version 4.1.2 --force`.
- **NDK missing**: `sdkmanager --install "ndk;29.0.14206865"`, and export `ANDROID_HOME`. `build-rust.sh` does not read `sdk.dir` from `local.properties`.
- **`ninja not found`**: install ninja (`apt-get install ninja-build` on Debian or Ubuntu).
- **`JDK 21 is required`**: set `JAVA_HOME` to a JDK 21 install.
- **`apksigner` verify reports v2/v3 unsupported**: your system `apksigner` is too old. Use `$ANDROID_HOME/build-tools/37.0.0/apksigner`.

## 8. Reporting Reproducibility Failures

If you followed the recipe exactly and cannot reproduce a release, file an issue at <https://github.com/privkeyio/keep-android/issues> with:

- The release tag you were reproducing.
- The exact commands you ran (prefer the container build).
- The `apksigcopier compare` output and the `diffoscope --text` output.
- The output of `scripts/check-toolchain-pins.sh` and `rustc --version`, `cargo ndk --version`, `java -version`, `sdkmanager --list_installed`.
