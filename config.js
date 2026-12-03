/*
 * Phone NAS configuration.
 *
 * PASSWORD_VERIFIER is a PBKDF2 hash of the group password (NOT the password itself).
 * The default below is for the password:  changeme
 * Change it: open the app → Settings → Security → "Change the group password",
 * paste the result here, commit and push, then run the server setup on the NAS computer
 * with the new password. Use a long password (this file is public).
 *
 * GROUP_NAME is mixed into every key. It must match the group name used in the server setup.
 */
window.NAS_CONFIG = {
  APP_NAME: 'Phone NAS',
  GROUP_NAME: 'family',
  PASSWORD_VERIFIER: '0a34269442c24e164ac64e247e163979fd1b62942ff95d7f3836a4f8c8d64bdc',

  // Public HTTPS address of the NAS computer (the Mac/laptop running server/nas_server.py),
  // e.g. its Tailscale Funnel address: 'https://my-mac.tail1234.ts.net'
  NAS_URL: 'https://angelos-macbook-air.tail72162f.ts.net',
};
