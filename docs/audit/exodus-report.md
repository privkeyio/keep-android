# Exodus Privacy Scan

Static tracker analysis of the published release APKs, performed with [exodus-standalone](https://github.com/Exodus-Privacy/exodus-standalone).

## Result

**0 trackers detected** in either APK.

Raw JSON: [`exodus-report-arm64-v8a.json`](exodus-report-arm64-v8a.json), [`exodus-report-x86_64.json`](exodus-report-x86_64.json)

## Scan metadata

| Field | Value |
| --- | --- |
| App | `io.privkey.keep` |
| Version scanned | 1.5.1, the published `keep-android-v1.5.1-arm64-v8a.apk` (code 342) and `keep-android-v1.5.1-x86_64.apk` (code 344) |
| arm64-v8a APK SHA-256 | `d9a5e6ed65d66a081f67682f8b2fa17aa4e6ab3a0e422feca9f392690617aeee` |
| x86_64 APK SHA-256 | `1bb3011138ec334edf50b3864b9b5e0ee5d872586639fd0eac505dfa695ccd47` |
| Scanner | `exodusprivacy/exodus-standalone` (Docker) |
| Image digest | `sha256:a6531be9a6b666a8ffb6aec98b409cf6faf65536c5b9597e5b99195ca9422b88` |
| Scanner tag | v1.5.0 |
| Scan date | 2026-12-02 |

The first scan, on 0.6.3 (code 11) in April 2026, also found 0 trackers.

## Reproduce

Download the APKs from the [release](https://github.com/privkeyio/keep-android/releases). Then, from the directory holding them:

```sh
for apk in keep-android-v1.5.1-*.apk; do
  docker run --rm -v "$(pwd):/app:ro" \
    exodusprivacy/exodus-standalone@sha256:a6531be9a6b666a8ffb6aec98b409cf6faf65536c5b9597e5b99195ca9422b88 \
    "/app/$apk" -j
done
```

To scan APKs you built yourself (see [Reproducible Builds](../REPRODUCIBLE_BUILDS.md)), use the same command with the glob `app-*-release.apk`. Or upload an APK to the hosted scanner at <https://reports.exodus-privacy.eu.org/en/analysis/submit/>.

## Context

This scan is the runtime confirmation of the static [dependency audit](dependency-audit.md) (issue #244, resolved in #248 by replacing Google ML Kit with ZXing). The audit established that `releaseRuntimeClasspath` contains zero artifacts from Google Play Services, ML Kit, Firebase, or DataTransport. This scan confirms that property holds against the published APKs.
