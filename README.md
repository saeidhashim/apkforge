# apkforge

Paste code, get an Android APK with that code inside it. Everything happens in the browser: the page assembles the APK and signs it locally. No server, no upload, no account.

Live: https://saeidhashim.github.io/apkforge/

## What it does

1. You paste code in the editor (one or more files).
2. You set the app name and package id.
3. Build. The page rewrites the template app's manifest, adds your files as `assets/`, and signs the result with a key that lives in your browser.
4. The `.apk` downloads. Install it on the phone like any other app.

The installed app is a small viewer: it lists the files inside the APK and lets you read, copy and share them. It does not run the code. It is a container for your source.

## How it works

- `template.apk` is a tiny Android app (minSdk 21, targetSdk 34) that lists its own assets. Source is in `src/app.src.js` notes below.
- On build, `src/app.src.js` rewrites the binary `AndroidManifest.xml` string pool (package id, app label, version name) and patches the `versionCode` int attribute.
- Your files are written into the zip as `assets/<name>`.
- The APK is signed with JAR v1 + APK Signature Scheme v2 + v3, all in JavaScript/WebCrypto, using [apk_sign_ts](https://www.npmjs.com/package/apk_sign_ts) (ISC licence).
- The signing key is generated in the browser on first build and kept in `localStorage`. It is never part of this site. "Back up key file" in the app writes it to a small JSON file; keep that file, because a later build can only install over an earlier one if it is signed with the same key.

## Limits

- Android will ask you to allow installing unknown apps, and Play Protect may warn. That is normal for any APK not from the Play Store.
- Losing the key means future builds count as a different app: uninstall the old one first.
- The APK carries code as text. It does not run it.
- Works on Android 5.0 and up.

## Rebuilding

```bash
npm install
npx esbuild src/app.src.js --bundle --format=esm --minify --target=chrome90 --outfile=app.js
```

`template.apk` is built from a single-file Android app (plain `Activity`, no dependencies) with `aapt2`, `javac` and `d8`. To change the viewer UI, rebuild that app and replace `template.apk`.
