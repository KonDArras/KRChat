# The general Android app

One KaraChat app for every server. On first launch it asks for the server's domain and saves it. After that it opens that server in the phone's own browser engine as a Trusted Web Activity, full screen. To change server, hold down the app icon and choose **Change server**.

**Status: not finished.** The source is here and its address check is tested, but the app hasn't been built or tried on a phone, and servers don't offer it yet.

- **No WebView, and no permissions of its own.** The browser shows the site, so passkeys and keys stay where they are.
- **Full screen** needs each server to list this app's key in `/.well-known/assetlinks.json`. Without it, the address bar shows.
- **Notifications** come from the browser, not from the app's own icon.
- **A malicious server can appear full screen too,** so only type the address of a server you trust.

`scripts/build-general-apk.sh` builds it. It uses the same tools folder as `scripts/build-apk.sh` and creates its own signing key there. Back that key up: without it, nobody can update the installed app.
