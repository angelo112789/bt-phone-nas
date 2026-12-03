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
  NAS_LOCKED: true,

  // NAS phone lost or broken? Change this number (e.g. 1 → 2) AND set NAS_LOCKED back to
  // false, push, then set up a new NAS. The old NAS steps down if it ever comes back.
  NAS_EPOCH: 1,

  // Optional: your own PeerJS signalling server (default: free public 0.peerjs.com).
  // PEER_OPTIONS: { host: 'peer.example.com', port: 443, path: '/', secure: true },

  // Relay (TURN) server: needed for phones on MOBILE DATA (and some strict Wi-Fi) to reach the NAS.
  // Without one, those phones show "Can't reach NAS". These are your ExpressTURN
  // and metered.ca (free plan) credentials.
  // This file is public, so anyone could use your relay quota. Stay on the free plan so nobody can
  // run up a bill. If the quota runs out or you reset the credentials, paste the new ones here.
  ICE_SERVERS: [
    { urls: 'stun:stun.relay.metered.ca:80' },
    { urls: 'stun:stun.l.google.com:19302' },
    // ExpressTURN free (1000 GB/month) works but is throttled to ~7 KB/s (a 5 MB photo ≈ 12 min),
    // so it's switched off. Remove the // on the next two lines to use it.
    // { urls: 'turn:free.expressturn.com:3478',               username: '000000002111629139', credential: 'n9qpoYZolxqgStjF6Rn7NJSa6sk=' },
    // { urls: 'turn:free.expressturn.com:3478?transport=tcp', username: '000000002111629139', credential: 'n9qpoYZolxqgStjF6Rn7NJSa6sk=' },
    // Metered (fast)
    { urls: 'turn:global.relay.metered.ca:80',                username: 'b5d5c0ab39172ff428c573f7', credential: 'narG3Fj5b9XiwK3G' },
    { urls: 'turn:global.relay.metered.ca:80?transport=tcp',  username: 'b5d5c0ab39172ff428c573f7', credential: 'narG3Fj5b9XiwK3G' },
    { urls: 'turn:global.relay.metered.ca:443',               username: 'b5d5c0ab39172ff428c573f7', credential: 'narG3Fj5b9XiwK3G' },
    { urls: 'turns:global.relay.metered.ca:443?transport=tcp', username: 'b5d5c0ab39172ff428c573f7', credential: 'narG3Fj5b9XiwK3G' },
  ],
};
