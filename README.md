# Matter BLE Provisioner

Matter BLE Provisioner is an Android app for commissioning Matter-over-Wi-Fi and Matter-over-Thread devices directly from a phone. It scans for the device over Bluetooth, uses the device's QR or manual pairing code, sends your Wi-Fi credentials or your border router's Thread operational dataset, completes the Matter commissioning run, and can hand the finished device straight to a configured Home Assistant instance.

That direct path matters. The Home Assistant companion app cannot perform this kind of local Matter hand-off on its own; it delegates the step to Google Play Services, taking device identity and commissioning state through Google's stack before the device ever becomes another local fabric administrator. For a platform whose pitch is local control, that is a privacy hole: the device first passes through a Google-mediated path rather than staying on the LAN. This app keeps the whole path on-device — discovery, pairing, commissioning, and hand-off — with no Google Play Services or Android companion-device pairing required. It is designed to run on GrapheneOS and other de-Googled Android operating systems.

<p align="center">
  <img src="images/screenshot-1.png" alt="Device discovery screen" width="18%">
  <img src="images/screenshot-2.png" alt="Setup code screen" width="18%">
  <img src="images/screenshot-3.png" alt="Wi-Fi setup screen" width="18%">
  <img src="images/screenshot-4.png" alt="Commissioning progress screen" width="18%">
  <img src="images/screenshot-5.png" alt="Hand-off screen" width="18%">
</p>

## Build

You need JDK 17, the Gradle wrapper included here, and an Android SDK with platform 36 and matching build tools. Point Gradle at the SDK with `ANDROID_HOME`, `ANDROID_SDK_ROOT`, or a local `local.properties` file.

```sh
./gradlew assembleDebug
./gradlew installDebug
```

The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

A release variant is also available. It is minified but signed with the debug key for local installs:

```sh
./gradlew assembleRelease
```

The release APK is written to `app/build/outputs/apk/release/app-release.apk`.

To run the JVM test suite:

```sh
./gradlew test
```

## Device requirements

The app targets Android 12+ devices, currently uses Android SDK 36, and expects a Matter-over-Wi-Fi or Matter-over-Thread device in commissioning mode. Bluetooth Low Energy, nearby-device permission, and local network access are needed for the commissioning path; camera permission is optional for QR scanning.

For the detailed protocol and commissioning-flow notes, see [BEHAVIOR.md](BEHAVIOR.md).

## License

This project is licensed under the GNU General Public License v3.0 or later. See [LICENSE](LICENSE) for the full text.
