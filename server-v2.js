// MailScope backend. Node 18+, no dependencies. Emails are never written to disk or logged.
const http = require('http'), fs = require('fs'), path = require('path');
const crypto = require('crypto'), dns = require('dns').promises;
try { for (const l of fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split('\n')) {
  const m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/); if (m && m[2]) process.env[m[1]] ||= m[2]; } } catch {}
const { HIBP_API_KEY, GRAVATAR_API_KEY, GITHUB_TOKEN, PORT = 3000, DEMO_MOCK } = process.env;

const DISPOSABLE_DOMAINS = new Set([
  'tempmail.com', '10minutemail.com', 'guerrillamail.com', 'mailinator.com',
  'throwaway.email', 'yopmail.com', 'getnada.com', 'sharklasers.com'
]);

const SERVICES = {
  Instagram: ['instagram.com'], TikTok: ['tiktok.com'], Facebook: ['facebook.com'],
  Snapchat: ['snapchat.com'], Discord: ['discord.com', 'discordapp.com'], Reddit: ['reddit.com'],
  Spotify: ['spotify.com'], Pinterest: ['pinterest.com'], LinkedIn: ['linkedin.com'],
  GitHub: ['github.com'], Google: ['google.com', 'gmail.com'], Microsoft: ['microsoft.com', 'live.com', 'outlook.com']
};

async function getJSON(url, headers = {}) {
  const r = await fetch(url, { headers: { 'User-Agent': 'MailScope', ...headers }, signal: AbortSignal.timeout(8000) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}
const bearer = t => t ? { Authorization: 'Bearer ' + t } : {};

const sources = {
  async gravatar(email) {
    const sha = crypto.createHash('sha256').update(email).digest('hex');
    const prof = await getJSON('https://api.gravatar.com/v3/profiles/' + sha, bearer(GRAVATAR_API_KEY));
    if (prof) return prof;
    const md5 = crypto.createHash('md5').update(email).digest('hex');
    return getJSON('https://api.gravatar.com/v3/profiles/' + md5, bearer(GRAVATAR_API_KEY));
  },
  async hibp(email) {
    if (!HIBP_API_KEY) return 'off';
    return (await getJSON('https://haveibeenpwned.com/api/v3/breachedaccount/' + encodeURIComponent(email) + '?truncateResponse=false',
      { 'hibp-api-key': HIBP_API_KEY })) || [];
  },
  async github(email) {
    const found = await getJSON('https://api.github.com/search/users?q=' + encodeURIComponent(`"${email}" in:email`), bearer(GITHUB_TOKEN));
    for (const u of (found?.items || []).slice(0, 3)) {
      const p = await getJSON(u.url, bearer(GITHUB_TOKEN));
      if (p?.email?.toLowerCase() === email) return { url: p.html_url, exact: true };
    }
    return found?.items?.length ? { url: found.items[0].html_url, exact: false } : {};
  },
  async mail(email) {
    const domain = email.split('@')[1];
    const disposable = DISPOSABLE_DOMAINS.has(domain);
    const mxRecords = await dns.resolveMx(domain).catch(() => []);
    const mx = mxRecords.map(m => m.exchange.toLowerCase()).join(' ');
    const txtRecords = await dns.resolveTxt(domain).catch(() => []);
    const txtFlat = txtRecords.map(r => r.join('').toLowerCase());
    const hasSpf = txtFlat.some(t => t.includes('v=spf1'));
    const hasDmarc = await dns.resolveTxt('_dmarc.' + domain)
      .then(r => r.some(x => x.join('').toLowerCase().includes('v=dmarc1')))
      .catch(() => false);
    let provider = '';
    if (/(^|\.)(google|googlemail)\.com/.test(mx)) provider = 'Google';
    else if (/outlook\.com/.test(mx)) provider = 'Microsoft';
    return { provider, disposable, hasMx: mxRecords.length > 0, hasSpf, hasDmarc };
  }
};

function mockResults(email) {
  return {
    email,
    sources: { gravatar: 'mock', hibp: 'mock', github: 'mock', mail: 'mock' },
    results: Object.keys(SERVICES).map((name, i) => ({
      name,
      status: i === 0 ? 'Confirmed' : i === 1 ? 'Possible' : 'Not detected',
      evidence: i === 0 ? 'Strong' : i === 1 ? 'Moderate' : 'None',
      note: 'Demo mock output (DEMO_MOCK=1). Not a real account check.',
      url: i === 0 ? 'https://gravatar.com/' : ''
    }))
  };
}

async function scan(email) {
  if (DEMO_MOCK === '1') return mockResults(email);
  const names = Object.keys(sources);
  const settled = await Promise.allSettled(names.map(n => sources[n](email)));
  const data = {}, state = {};
  settled.forEach((s, i) => {
    const n = names[i];
    data[n] = s.status === 'fulfilled' ? s.value : null;
    state[n] = s.status === 'rejected' ? 'failed' : s.value === 'off' ? 'not configured' : 'checked';
  });
  const ok = n => state[n] === 'checked';
  const mailInfo = ok('mail') && typeof data.mail === 'object' ? data.mail : {};

  const results = Object.entries(SERVICES).map(([name, domains]) => {
    const make = (status, evidence, note, url) => ({ name, status, evidence, note, url });
    const matches = value => { try { const h = new URL(value).hostname.replace(/^www\./, '');
      return domains.some(d => h === d || h.endsWith('.' + d)); } catch { return false; } };
    const verified = (data.gravatar?.verified_accounts || []).find(a =>
      a.service_type?.toLowerCase() === name.toLowerCase() || matches(a.url));
    if (verified) return make('Confirmed', 'Strong', 'Listed as a verified account on the Gravatar profile for this email.', verified.url);
    if (name === 'GitHub' && data.github?.exact) return make('Confirmed', 'Strong', 'This GitHub profile publishes this exact email.', data.github.url);
    const breaches = ok('hibp') && Array.isArray(data.hibp) ? data.hibp.filter(b => domains.includes(b.Domain?.toLowerCase())) : [];
    if (breaches.length) return make('Possible', 'Moderate',
      `Email appears in breach data: ${breaches.map(b => `${b.Title} (${b.BreachDate.slice(0, 4)})`).join(', ')}. The account may no longer exist.`,
      'https://haveibeenpwned.com/');
    if (name === 'GitHub' && data.github?.url) return make('Possible', 'Weak', 'GitHub search returned a match that the profile does not confirm.', data.github.url);
    if (mailInfo.disposable) return make('Possible', 'Weak', 'Domain is on the disposable/temporary email list.');
    if (mailInfo.provider === name) {
      const dnsNote = `SPF:${mailInfo.hasSpf ? 'yes' : 'no'}, DMARC:${mailInfo.hasDmarc ? 'yes' : 'no'}`;
      return make('Possible', 'Weak', `The domain's mail is handled by ${name} (${dnsNote}). This does not prove that the mailbox or an account exists.`);
    }
    if ((ok('gravatar') && ok('hibp')) || (name === 'GitHub' && ok('github')))
      return make('Not detected', 'None', 'The sources checked showed nothing. An account may still exist.');
    return make('Unknown', 'None', 'Too few sources were available to judge.');
  });
  return { results, sources: state, domainChecks: mailInfo };
}

function resolveIndexHtml() {
  const candidates = [
    path.join(__dirname, 'public', 'index.html'),
    path.join(__dirname, 'index.html')
  ];
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) return fs.readFileSync(p);
    } catch {}
  }
  return null;
}

const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();

http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' });
    res.end(type === 'application/json' ? JSON.stringify(body) : body);
  };
  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    const html = resolveIndexHtml();
    if (!html) return send(404, { error: 'index.html not found' });
    return send(200, html, 'text/html; charset=utf-8');
  }
  if (req.method !== 'POST' || req.url !== '/api/scan') return send(404, { error: 'Not found' });
  const ip = req.socket.remoteAddress;
  hits.set(ip, (hits.get(ip) || 0) + 1);
  if (hits.get(ip) > 5) return send(429, { error: 'Too many scans. Wait a minute and try again.' });
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 1000) return send(413, { error: 'Request too large' }); }
  try {
    const { email, consent } = JSON.parse(raw);
    const clean = String(email).trim().toLowerCase();
    if (consent !== true) return send(400, { error: 'Confirm that you are allowed to scan this address.' });
    if (clean.length > 254 || !/^[^\s@"]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(clean)) return send(400, { error: 'Enter a valid email address.' });
    send(200, { email: clean, ...(await scan(clean)) });
  } catch { send(400, { error: 'The scan could not be completed.' }); }
}).listen(PORT, '0.0.0.0', () => console.log('MailScope running at http://0.0.0.0:' + PORT));
