# Keep for Android

Keep is a FROST threshold signing app and dedicated Nostr event signer for Android. It holds FROST key shares, or an imported nsec, on the phone and signs Nostr events for other apps without handing them the key. Any Nostr client that supports [NIP-55](https://github.com/nostr-protocol/nips/blob/master/55.md) (the Android signer protocol) or [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) (remote signing through a bunker) can use it.

The signing, key storage policy, and protocol handling live in the [keep](https://github.com/privkeyio/keep) Rust core, which the app builds from the commit pinned in `keep.version`. The Android app is the shell around it. That means the screens, the Android Keystore, biometric and PIN prompts, and the NIP-55 intents and content provider.

## In this book

- [What is FROST?](frost.md) explains threshold signing and why Keep uses it.
- [Reproducible Builds](REPRODUCIBLE_BUILDS.md) shows how to rebuild a release from source, check it against the published APKs, and verify the release signatures.
- The [dependency audit](audit/dependency-audit.md) and [Exodus scan](audit/exodus-report.md) record that the release APKs carry no proprietary libraries or trackers.

## Get the app

Keep is on [Zapstore](https://zapstore.dev/apps/io.privkey.keep), [F-Droid](https://f-droid.org/en/packages/io.privkey.keep/), and [GitHub releases](https://github.com/privkeyio/keep-android/releases). The source, build instructions, and issue tracker are at [privkeyio/keep-android](https://github.com/privkeyio/keep-android).
