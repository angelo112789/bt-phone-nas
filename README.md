# Phone NAS

A password-protected web app, hosted free on GitHub Pages, that turns one phone into shared storage for a group of paired phones. It installs to the home screen on iPhone and Android.

| Page        | What it does |
|-------------|--------------|
| `/upload`   | **Home page after login.** Pick photos, videos or any other files and send them to the NAS |
| `/download` | Browse everything on the NAS (with thumbnails), preview, save to Photos/Files, delete your own uploads |
| `/settings` | **NAS device only** (open to everyone while no NAS is set up). Set up the NAS, see connected devices, hand the NAS role to another device, background mode, install help, password tools |

## Deploy on GitHub Pages

1. Create a repo and push the **contents** of this folder to it (keep `.nojekyll`).
2. In the repo go to **Settings → Pages → Build and deployment**, pick **Deploy from a branch**, then `main` / `/ (root)`.
3. Open `https://<user>.github.io/<repo>/`. The default password is **`changeme`**. Change it right away (see below).

## First-time setup

1. **NAS phone** (the one that stores files): open the site, add it to the home screen, open it from the icon and unlock. Then go to **Settings → Use this device as NAS**. Turn on **Background mode** and leave the phone plugged in. An Android phone works best for this (see below).
2. **Lock it in:** set `NAS_LOCKED: true` in `config.js` and push. From then on, no other device can set itself up as NAS, even while the NAS is offline.
3. **Every other phone**: open the site, add it to the home screen, open it from the icon and unlock. It joins the NAS automatically, with no pairing step.
4. **Moving storage to another device**: only the NAS can do this. On the NAS, go to **Settings → Devices → Make NAS** next to an online device. That device accepts, every file is copied to it, and it becomes the only NAS.

**Only one NAS, ever.** "Use this device as NAS" appears only while no NAS has been set up. Three things enforce this:
- Only one device at a time can claim the NAS's network address, so two NASes can't be online together.
- Every device that has connected once remembers the NAS and never shows the button again, even while the NAS is offline.
- `NAS_LOCKED: true` covers brand-new devices too.

**Lost the NAS phone?** Change `NAS_EPOCH` (for example 1 → 2) and set `NAS_LOCKED: false` in `config.js`, push, then set up a new NAS. If the old phone comes back, it steps down to a normal member.

> iPhone: the home-screen app keeps its own storage, separate from Safari. Pair from the home-screen app, not from a Safari tab.

## Releasing a change

Bump the same number in three places: `APP_VERSION` in `app.js`, `"v"` in `version.json`, and `VERSION` in `sw.js`. Then push. Members' phones notice within a few minutes, or when the app is reopened, and reload themselves. The NAS never reloads by itself; it shows an **Update** button instead. Every phone shows its version at the bottom of each page.

## Change the password

Go to **Settings → Security → Generate a new password verifier**, paste the line it prints into `config.js`, then commit and push. Each phone then unlocks with the new password and pairs again. The NAS keeps its files.

## How it works and its limits

- **No Bluetooth.** Web pages can't move files over Bluetooth (iPhone browsers have no Bluetooth access at all). Files travel **directly device-to-device over Wi-Fi or mobile data** using encrypted WebRTC. The group password is the membership: anyone who unlocks the app joins.
- **GitHub only serves the app.** Files never touch GitHub. The free PeerJS server (`0.peerjs.com`) only introduces the phones to each other. You can run your own server via `PEER_OPTIONS` in `config.js`.
- **Screen off (Background mode).** Phones freeze web pages when the screen turns off, unless the page is playing media. Background mode loops an inaudible audio track so the NAS keeps running with the screen off, on Wi-Fi or mobile data. A "NAS is online" media notification shows while it runs, and pausing it there turns the mode off.
  - **Android (recommended NAS):** usually works, though some phone makers (Xiaomi, Huawei, some Samsung modes) kill background apps aggressively. Set Chrome (and the installed app) to Battery → **Unrestricted**, keep the phone charging, and don't swipe the app away from Recents. Screen off is fine; closing the app is not.
  - **iPhone:** best effort only. iOS can still suspend web apps in the background. If an iPhone is the NAS, keep its screen on (**Keep screen awake**) while plugged in.
  - After a reboot or app restart, the phone needs one tap in the app (a "Resume" banner) before audio is allowed to start again.
- **Security.** The password is never stored in plain text. PBKDF2 (210k rounds) derives the lock-screen check, the device-authentication key and the NAS's secret network address from it. Only devices that prove they know the password can transfer files. `config.js` is public, so use a long password.
- **Storage.** Files live in the NAS phone's browser storage (IndexedDB). Installing to the home screen gives more room and protects it from Safari's 7-day cleanup. Settings shows how much space is used and available.
- **Mobile data and other networks need a relay (TURN) server.** Home routers and mobile carriers block direct links from outside, so a phone that isn't on the NAS's Wi-Fi shows **"Can't reach NAS"** without one. The main relay is **Cloudflare Realtime TURN** (about 1000 GB/month free), reached through a tiny Worker that keeps the secret off the public site. The Metered credentials in `ICE_SERVERS` are the backup.

  **Cloudflare setup (once):**
  1. Cloudflare dashboard → **Realtime → TURN** → create a key. Copy the **Key ID** and **API token**.
  2. **Workers & Pages → Create → Worker**, name it (e.g. `phone-nas-turn`) → Deploy → **Edit code**, paste `turn-worker/worker.js` → Deploy.
  3. Worker → **Settings → Variables and Secrets**: add Secrets `TURN_KEY_ID` and `TURN_KEY_API_TOKEN`, and Text `ALLOWED_ORIGINS` = `https://<user>.github.io`.
  4. Put the Worker's URL in `TURN_URL` in `config.js` and push.

## Files

```
index.html, upload/, download/, settings/   same app shell (real /upload etc. URLs)
app.js        all app logic        app.css     styles
config.js     password verifier & network options
sw.js         offline app shell    manifest.webmanifest, icons/   home-screen install
version.json  current version: phones check it and update themselves
turn-worker/worker.js              Cloudflare Worker that hands out relay credentials (deploy on Cloudflare, not GitHub)
vendor/peerjs.min.js               WebRTC helper library (PeerJS 1.5.4, MIT)
```
