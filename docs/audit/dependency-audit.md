# Dependency Audit

Audit of the release dependency tree for proprietary and tracker libraries, as a prerequisite for F-Droid and IzzyOnDroid.

## Status

Last checked 2026-12-02, on `main` after the 1.5.1 release.

- **Proprietary artifacts in `releaseRuntimeClasspath`:** none.
- **Trackers in the release APKs:** none. See the [Exodus scan](exodus-report.md).

## History

- **Pre-swap audit (#244):** identified 17 proprietary artifacts transitively pulled in by `com.google.mlkit:barcode-scanning` (ML Kit, Play Services, Firebase, DataTransport, ODML).
- **Swap (#248):** replaced Google ML Kit barcode scanning with [ZXing](https://github.com/zxing/zxing), removing all 17 proprietary artifacts from the release classpath.
- **Post-swap re-audit (#244):** confirmed zero flagged artifacts.
- **Exodus scan (#250):** confirmed zero trackers in the built release APK, documented in the [Exodus scan](exodus-report.md).

## Reproduce

With JDK 21 and `ANDROID_HOME` set:

```sh
./gradlew :app:verifyNoProprietaryDeps
```

The task walks the release runtime classpath, which is what ships in the APK, and the release compile classpath, so a `compileOnly` dependency that never ships but still needs non-free code to build is caught too. It fails on any artifact from a forbidden group, such as Google Play Services, Firebase, ML Kit, ODML, or DataTransport. `forbiddenDependencyGroups` in `app/build.gradle.kts` is the source of truth for the list. CI runs it on every pull request, and every release build runs it in the container. A proprietary or tracking SDK outside that list is still disqualifying and must have a replacement issue filed.

To see the full tree, run `./gradlew :app:dependencies --configuration releaseRuntimeClasspath`.

Open-source Google libraries are permitted. The current tree pulls in these:

- `com.google.zxing:core` (QR scanning)
- `com.google.crypto.tink:tink-android`
- `com.google.guava:guava`, `com.google.guava:failureaccess`, `com.google.guava:listenablefuture`
- `com.google.code.gson:gson`
- `com.google.dagger:dagger`
- `com.google.auto.value:auto-value-annotations`, `com.google.code.findbugs:jsr305`, `com.google.errorprone:error_prone_annotations`, `com.google.j2objc:j2objc-annotations`

A new `com.google.*` artifact needs its license checked before it ships.
