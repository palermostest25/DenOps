# Phone apps

Get them from the [latest release](https://github.com/palermostest25/DenOps/releases/latest). To pair, open **Settings → Add the phone app** in DenOps on a computer and scan the code. It works once, for 10 minutes. Remove a lost phone on the same page and it is signed out at once.

**Android** (11 or later): install `DenOps-android.apk`. Later versions install over it.

**iPhone** (iOS 17 or later): Apple only installs apps signed for you, so sign it yourself:

- **Feather:** under **Sources**, add `https://github.com/palermostest25/DenOps/releases/latest/download/feather.json`. DenOps and its later versions then appear there, ready to sign. AltStore and SideStore read the same address.
- **Any other tool:** sign `DenOps-ios-unsigned.ipa`.

With a free Apple ID it needs renewing every 7 days.

**iPhone without sideloading:** open DenOps in Safari, install its certificate (`/ca.crt`, then Settings → General → About → Certificate Trust Settings), and choose Share → Add to Home Screen. You get the same interface and real push notifications.

The apps keep their token in the phone's secure storage, trust only the server they were paired with, and use Face ID, fingerprint or the screen lock to confirm sensitive changes. They check for alerts in the background when the phone allows it, roughly every 15 minutes on Android and less often on iPhone. For urgent alerts use Telegram, ntfy or web push.

Away from home, use your own VPN. DenOps should not be exposed to the internet.
