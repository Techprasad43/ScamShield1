# ScamShield

On-device scam warnings with reasons. The app has no internet permission.

## Build and run in VS Code

Install **JDK 17** and set `JAVA_HOME` to its install directory. Install the Android SDK components **Android 14 / API 34**, **Android SDK Build-Tools 34.0.0**, and **Android SDK Platform-Tools**. Set `ANDROID_HOME` to your SDK directory (and add its `platform-tools` directory to `PATH` for `adb`). The app supports Android 8.0 / API 26 and newer. The Gradle 8.7 wrapper is included; no separate Gradle installation is needed.

Open this repository folder in VS Code, open a terminal, connect an Android device with USB debugging enabled, then run:

```powershell
.\gradlew.bat assembleDebug
.\gradlew.bat installDebug
adb shell monkey -p com.scamshield 1
```

The APK is also available at `app\build\outputs\apk\debug\app-debug.apk`. On macOS or Linux, use `./gradlew` instead of `.\gradlew.bat`. The wrapper downloads the pinned Gradle distribution on its first run.

GitHub Actions builds the same debug APK on pushes and manual runs. Download `ScamShield-apk` from the completed **Build APK** workflow run.

## On the phone

Tap **Allow notification access**. If it is greyed out: Settings > Apps > ScamShield > menu > Allow restricted settings.

## Demo

Tap **Run KYC scam demo** to show the three-message Attack Chain.

## Limits

- Detection is rule-based and mostly English. No trained ML model yet.
- Warnings arrive just after the original notification.
- The "Link" demo step is sample page text; the app does not open or scan web pages.
- Screenshot text reading supports Latin script only.
