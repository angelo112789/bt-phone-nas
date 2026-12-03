# Phone NAS

A password-protected web app, hosted free on GitHub Pages, for sharing photos, videos and files with a group. It installs to the home screen on iPhone and Android.

Files are stored on an **always-on Mac (or any laptop/PC)** as normal files in a folder. Phones reach it over HTTPS from **any Wi-Fi or mobile data**.

| Page        | What it does |
|-------------|--------------|
| `/upload`   | **Home page after login.** Pick photos, videos or any other files and send them to the NAS |
| `/download` | Browse everything on the NAS, grouped by who uploaded it. Thumbnails, photo and video preview (videos stream), save to Photos/Files, delete your own uploads |
| `/settings` | **Admin devices only.** Device name, NAS storage and folder, devices list, home-screen install, password tools |

```
Phone (app on GitHub Pages) ──HTTPS──▶ Tailscale Funnel ──▶ Mac: server/nas_server.py ──▶ ~/PhoneNAS/<person>/<file>
```

## 1. Set up the NAS computer (Mac)

1. **Install the server.** Open Terminal in this folder and run:
   ```
   bash server/install.sh
   ```
   It asks for the group password, your GitHub Pages address (e.g. `https://yourname.github.io`) and a name for the NAS. Then it:
   - starts the server, and starts it again at every login or if it crashes
   - keeps the Mac awake while it's plugged in
   - prints the **admin code**

   Only Python 3, which comes with macOS, is needed.
2. **Put it on the internet with Tailscale Funnel.** It's free and needs no domain or router changes. Nothing is installed on the phones.
   1. Install [Tailscale for Mac](https://tailscale.com/download/mac) and sign in.
   2. Run `tailscale funnel --bg 8787`. If Tailscale asks you to enable Funnel or HTTPS for your tailnet, approve it.
   3. It prints an address like `https://my-mac.tail1234.ts.net`.
3. **Tell the app where the NAS is.** Put that address in `config.js` as `NAS_URL: 'https://my-mac.tail1234.ts.net',`, then commit and push.
4. **Keep the Mac on.**
   - Plug it in.
   - In System Settings → Energy (or Battery → Options), turn on **Prevent automatic sleeping when the display is off**.
   - A MacBook with its lid closed sleeps unless an external display is connected, so leave the lid open.

To stop the server and remove the auto-start, run `bash server/install.sh uninstall`. Your files stay.

## 2. Deploy the app on GitHub Pages

1. Push the **contents** of this folder to a GitHub repo (keep `.nojekyll`). The `server/` folder can be in the repo; it runs only on the Mac.
2. In the repo go to **Settings → Pages**, choose **Deploy from a branch**, then `main` / `/ (root)`.
3. Open `https://<user>.github.io/<repo>/` on each phone, add it to the home screen and log in. The default password is **`changeme`**; change it (see below).

## Where files are saved

```
~/PhoneNAS/
  Alice's iPhone/IMG_1234.jpg
  Bob/video.mp4
  .nas/      index, thumbnails, half-finished uploads, server.log (don't edit)
```

- Each person's uploads go in a folder named after their device. Rename a device in Settings → This device.
- A file with the same name gets ` (2)`.
- Deleting a file in Finder removes it from the app too.
- Time Machine backs up the folder like any other.

## Admin

The admin code is printed by the installer and appears at the top of `~/PhoneNAS/.nas/server.log`. To make a device an admin, tap **Admin** at the bottom of any page and enter the code.

**Admins:**
- get the **Settings** tab
- can remove devices: they're logged out, their files stay, and they can log in again with the password
- can delete anyone's files

**Everyone else:** sees only Upload and Download, and can delete only their own uploads.

## Change the password

1. In the app, go to **Settings → Security → Change the group password**, then paste the verifier it prints into `config.js` and push.
2. On the Mac, run `python3 ~/.phone-nas/nas_server.py setup` with the new password.
3. Everyone logs in again. Files stay where they are.

## Moving from the old phone NAS

Open the app on the phone that used to be the NAS. **Settings** shows **Files from the old phone NAS**.
1. Tap **Move them to the NAS**. Each file goes to the Mac with its original uploader and date. Running it again skips files already moved.
2. Then tap **Clear phone storage**.

## How it works and its limits

- **Security.** The password is never stored. PBKDF2 (210k rounds) turns it into the lock-screen check and an API token. The Mac stores only a hash of that token.
  - Every request needs the token.
  - Traffic is HTTPS end to end through Tailscale Funnel.
  - The server accepts requests only from your GitHub Pages site.
  - `config.js` is public, so use a long password.
- **Uploads** go in 4 MB pieces. If the connection drops or the Mac goes offline, the upload waits and continues where it stopped once the NAS is back. Keep the app open while uploading.
- **Videos** stream, so they play before they've fully downloaded.
- **Updating the app:** bump the same number in three places (`APP_VERSION` in `app.js`, `"v"` in `version.json`, `VERSION` in `sw.js`), then push. Phones reload themselves within a few minutes or when the app is reopened. Each page shows its version at the bottom.
- **Another computer instead of a Mac:** `server/nas_server.py` runs anywhere with Python 3.8+ (`python3 nas_server.py setup`, then `python3 nas_server.py serve`). Use Tailscale Funnel or Cloudflare Tunnel to put it online.

## Files

```
index.html, upload/, download/, settings/   same app shell (real /upload etc. URLs)
app.js        all app logic        app.css     styles
config.js     password verifier and NAS address
sw.js         offline app shell    manifest.webmanifest, icons/   home-screen install
version.json  current version: phones check it and update themselves
server/nas_server.py   the NAS server (runs on the Mac)
server/install.sh      installs it on a Mac: auto-start, keep awake
```
