import express from 'express';
import http from 'http';
import httpProxy from 'http-proxy';
import compression from 'compression';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);
const proxy = httpProxy.createProxyServer({
  changeOrigin: true,
  ws: true,
  secure: false, // Allows proxying sites with self-signed or weird certs
  autoRewrite: true,
  followRedirects: false // We manually rewrite redirects below
});

// Optimize bandwidth & CPU
app.use(compression());
app.use(express.static(path.join(__dirname, 'public')));

// Encode / Decode helpers (Base64URL safe)
const decodeTarget = (encoded) => {
  try {
    return Buffer.from(encoded, 'base64url').toString('utf8');
  } catch {
    return null;
  }
};

const encodeTarget = (urlStr) => Buffer.from(urlStr, 'utf8').toString('base64url');

// Strip headers that break iframes or force direct connections
proxy.on('proxyRes', (proxyRes, req, res) => {
  const headersToRemove = [
    'content-security-policy',
    'content-security-policy-report-only',
    'x-frame-options',
    'strict-transport-security',
    'x-content-type-options',
    'cross-origin-embedder-policy',
    'cross-origin-opener-policy',
    'cross-origin-resource-policy'
  ];

  headersToRemove.forEach((header) => delete proxyRes.headers[header]);

  // Allow embedding anywhere (e.g., Google Sites, Apps Script)
  proxyRes.headers['access-control-allow-origin'] = '*';
  proxyRes.headers['access-control-allow-methods'] = 'GET, POST, PUT, DELETE, PATCH, OPTIONS';
  proxyRes.headers['access-control-allow-headers'] = '*';

  // Rewrite Location headers so 301/302 redirects stay inside the proxy
  if (proxyRes.headers.location) {
    try {
      const targetUrl = new URL(req._targetUrl);
      const redirectedUrl = new URL(proxyRes.headers.location, targetUrl).href;
      proxyRes.headers.location = `/go/${encodeTarget(redirectedUrl)}`;
    } catch {
      // Leave intact if unparseable
    }
  }

  // Relax cookie domains so logins/sessions actually stick
  if (proxyRes.headers['set-cookie']) {
    proxyRes.headers['set-cookie'] = proxyRes.headers['set-cookie'].map((cookie) =>
      cookie
        .replace(/Domain=[^;]+;?/gi, '')
        .replace(/Secure;?/gi, '')
        .replace(/SameSite=[^;]+;?/gi, 'SameSite=Lax;')
    );
  }
});

// Prevent server crashes on broken target sites
proxy.on('error', (err, req, res) => {
  if (res.writeHead && !res.headersSent) {
    res.writeHead(502, { 'Content-Type': 'text/plain' });
    res.end(`Proxy Connection Error: ${err.message}`);
  }
});

// Main Proxy Route: /go/<base64url-encoded-url>
app.use('/go/:encodedUrl', (req, res) => {
  let rawUrl = decodeTarget(req.params.encodedUrl);
  if (!rawUrl) {
    return res.status(400).send('Invalid proxy URL.');
  }

  if (!rawUrl.startsWith('http://') && !rawUrl.startsWith('https://')) {
    rawUrl = 'https://' + rawUrl;
  }

  try {
    const parsed = new URL(rawUrl);
    req._targetUrl = parsed.href;
    // Strip the /go/<encodedUrl> prefix while preserving subpaths & query strings
    const subPath = req.url === '/' ? '' : req.url;
    req.url = parsed.pathname + parsed.search + (subPath !== '' && !subPath.startsWith('?') ? '' : subPath);

    proxy.web(req, res, { target: parsed.origin });
  } catch {
    res.status(400).send('Malformed target URL.');
  }
});

// Handle WebSocket Upgrades (critical for games & live apps)
server.on('upgrade', (req, socket, head) => {
  if (req.url.startsWith('/go/')) {
    const parts = req.url.split('/');
    const encoded = parts[2];
    const rawUrl = decodeTarget(encoded);
    if (rawUrl) {
      try {
        const parsed = new URL(rawUrl);
        req.url = parsed.pathname + parsed.search;
        return proxy.ws(req, socket, head, { target: parsed.origin });
      } catch {
        socket.destroy();
      }
    }
  }
  socket.destroy();
});

// Render Health Check endpoint (keeps deploys fast and green)
app.get('/healthz', (req, res) => res.status(200).send('OK'));

// Render requires binding to 0.0.0.0 and process.env.PORT (default 10000)
const PORT = process.env.PORT || 10000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`Jupiter Proxy running on http://0.0.0.0:${PORT}`);
});
