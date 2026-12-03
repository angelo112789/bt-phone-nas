/*
 * Phone NAS configuration.
 *
 * PASSWORD_VERIFIER is a PBKDF2 hash of the group password (NOT the password itself).
 * Set up together with the NAS server (server/install.sh).
 * Change it: open the app → Settings → Security → "Change the group password",
 * paste the result here, commit and push, then run the server setup on the NAS computer
 * with the new password. Use a long password (this file is public).
 *
 * GROUP_NAME is mixed into every key. It must match the group name used in the server setup.
 */
window.NAS_CONFIG = {
  APP_NAME: 'Phone NAS',
  GROUP_NAME: 'friends',
  PASSWORD_VERIFIER: 'dd11d76675d36503c798073e27954dc05aedd5a980454697cacc291e4fc3ed40',

  // Public HTTPS address of the NAS computer (the Mac/laptop running server/nas_server.py),
  // e.g. its Tailscale Funnel address: 'https://my-mac.tail1234.ts.net'
  NAS_URL: 'https://angelos-macbook-air.tail72162f.ts.net',
};
