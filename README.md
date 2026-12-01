# Phone NAS

A password-protected web app, hosted free on GitHub Pages, that turns one phone into shared storage for a group of paired phones. It installs to the home screen on iPhone and Android.

| Page        | What it does |
|-------------|--------------|
| `/upload`   | Pick photos, videos or any other files and send them to the NAS |
| `/download` | Browse everything on the NAS (with thumbnails), preview, save to Photos/Files, delete your own uploads |
| `/settings` | Pair phones (6-digit code, like Bluetooth), see paired devices, choose which phone is the NAS storage, install help, password tools |

## Deploy on GitHub Pages

1. Create a repo and push the **contents** of this folder to it (keep `.nojekyll`).
2. In the repo go to **Settings → Pages → Build and deployment**, pick **Deploy from a branch**, then `main` / `/ (root)`.
3. Open `https://<user>.github.io/<repo>/`. The default password is **`changeme`**. Change it right away (see below).

## First-time setup

1. **NAS phone** (the one that stores files): open the site, add it to the home screen, open it from the icon, unlock, then go to **Settings → Use this device as NAS**. Turn on **Keep screen awake** and leave the phone plugged in.
2. **Every other phone**: open the site, add it to the home screen, open it from the icon, unlock, then go to **Settings → Pair with NAS**. A code appears on both phones. If they match, tap **Accept** on the NAS phone.
3. **Moving storage to another phone**: on the current NAS, go to **Settings → Paired devices → Make NAS**. The new phone confirms, every file is copied to it, and it takes over.

> iPhone: the home-screen app keeps its own storage, separate from Safari. Pair from the home-screen app, not from a Safari tab.

## Change the password

Go to **Settings → Security → Generate a new password verifier**, paste the line it prints into `config.js`, then commit and push. Each phone then unlocks with the new password and pairs again. The NAS keeps its files.

## How it works and its limits

- **No real Bluetooth.** Web pages can't move files over Bluetooth. iPhone browsers have no Bluetooth access at all, and Android Chrome can only reach low-energy accessories. So "pairing" copies the Bluetooth flow (request → matching code → accept), but files travel **directly phone-to-phone over Wi-Fi or mobile data** using encrypted WebRTC.
- **GitHub only serves the app.** Files never touch GitHub. The free PeerJS server (`0.peerjs.com`) only introduces the phones to each other. You can run your own server via `PEER_OPTIONS` in `config.js`.
- **The NAS must be open.** iOS and Android pause web apps when the screen locks or the app goes to the background. Members can reach the NAS only while the app is in the foreground on the NAS phone.
- **Security.** The password is never stored in plain text. PBKDF2 (210k rounds) derives the lock-screen check, the device-authentication key and the NAS's secret network address from it. Only approved devices can transfer files. `config.js` is public, so use a long password.
- **Storage.** Files live in the NAS phone's browser storage (IndexedDB). Installing to the home screen gives more room and protects it from Safari's 7-day cleanup. Settings shows how much space is used and available.
- **Strict networks.** Some mobile carriers block direct connections. PeerJS falls back to its public relay. For reliability you can add your own TURN server in `ICE_SERVERS`.

## Files

```
index.html, upload/, download/, settings/   same app shell (real /upload etc. URLs)
app.js        all app logic        app.css     styles
config.js     password verifier & network options
sw.js         offline app shell    manifest.webmanifest, icons/   home-screen install
vendor/peerjs.min.js               WebRTC helper library (PeerJS 1.5.4, MIT)
```
