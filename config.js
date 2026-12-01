/*
 * Phone NAS configuration.
 *
 * PASSWORD_VERIFIER is a PBKDF2 hash of the group password (NOT the password itself).
 * The default below is for the password:  changeme
 * Change it: open the app → Settings → Security → "Generate a new password verifier",
 * paste the result here, commit and push. Use a long password (this file is public).
 *
 * GROUP_NAME is mixed into every key. Changing it (or the password) creates a brand-new,
 * empty group – every device unlocks with the new password and joins again.
 */
window.NAS_CONFIG = {
  APP_NAME: 'Phone NAS',
  GROUP_NAME: 'family',
  PASSWORD_VERIFIER: '0a34269442c24e164ac64e247e163979fd1b62942ff95d7f3836a4f8c8d64bdc',

  // Only one device can be the NAS. Once you've chosen it (Settings → Use this device as NAS),
  // set this to true and push: then no other device can set itself up as NAS, even while
  // the NAS is offline. The NAS can still hand its role over (Settings → Devices → Make NAS).
  NAS_LOCKED: false,

  // NAS phone lost or broken? Change this number (e.g. 1 → 2) AND set NAS_LOCKED back to
  // false, push, then set up a new NAS. The old NAS steps down if it ever comes back.
  NAS_EPOCH: 1,

  // Optional: your own PeerJS signalling server (default: free public 0.peerjs.com).
  // PEER_OPTIONS: { host: 'peer.example.com', port: 443, path: '/', secure: true },

  // Optional: custom STUN/TURN servers. Add a TURN server if some phones on
  // strict mobile networks can't connect.
  // ICE_SERVERS: [
  //   { urls: 'stun:stun.l.google.com:19302' },
  //   { urls: 'turn:turn.example.com:3478', username: 'user', credential: 'pass' },
  // ],
};
