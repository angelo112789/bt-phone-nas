/*
 * Phone NAS – Cloudflare Worker that hands out short-lived Cloudflare TURN credentials.
 * The TURN API token stays here (as a Worker secret), never in the public website.
 *
 * Worker settings → Variables and Secrets:
 *   TURN_KEY_ID         (Secret) your Realtime TURN key ID
 *   TURN_KEY_API_TOKEN  (Secret) that key's API token
 *   ALLOWED_ORIGINS     (Text)   your site's origin, e.g. https://yourname.github.io
 *                                (comma-separate several; no path, no trailing slash)
 */
export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
    const ok = allowed.length === 0 || allowed.includes(origin);
    const cors = {
      'Access-Control-Allow-Origin': ok && origin ? origin : 'null',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Cache-Control': 'no-store',
      Vary: 'Origin',
    };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!ok) return new Response('Forbidden', { status: 403, headers: cors });

    const r = await fetch(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ttl: 172800 }), // 48 hours
      },
    );
    if (!r.ok) return new Response(`Cloudflare TURN error ${r.status}`, { status: 502, headers: cors });
    const data = await r.json();
    // Drop port-53 URLs: browsers block them and they only slow down connecting.
    const iceServers = [].concat(data.iceServers || [])
      .map((s) => ({ ...s, urls: [].concat(s.urls).filter((u) => !/:53(\?|$)/.test(u)) }))
      .filter((s) => s.urls.length);
    return Response.json({ iceServers }, { headers: cors });
  },
};
