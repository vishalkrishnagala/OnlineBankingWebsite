import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { HttpError, PROD, loadSession } from './security.js';
import { auth } from './auth.js';
import { bank } from './bank.js';
import { DbStore } from './limits.js';

const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY)); // number of proxies in front

app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: {
    defaultSrc: ["'self'"], scriptSrc: ["'self'"], scriptSrcAttr: ["'none'"],
    styleSrc: ["'self'"], styleSrcAttr: ["'unsafe-inline'"], // the pages use style="" attributes
    imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'none'"],
    formAction: ["'self'"], frameAncestors: ["'none'"], ...(PROD && { upgradeInsecureRequests: [] }),
  } },
  strictTransportSecurity: PROD && { maxAge: 63072000, includeSubDomains: true },
  xFrameOptions: { action: 'deny' },
  referrerPolicy: { policy: 'no-referrer' },
}));
app.use((_req, res, next) => {
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  next();
});

const modules = new URL('../node_modules/', import.meta.url);
const files = path => express.static(fileURLToPath(new URL(path, modules)));
app.use('/vendor/bootstrap', files('bootstrap/dist'));
app.use('/vendor/icons', files('bootstrap-icons/font'));
app.use(express.static(fileURLToPath(new URL('../public', import.meta.url))));

app.use('/api', rateLimit({ windowMs: 60_000, limit: 300, store: new DbStore('api'), standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many requests. Please slow down.' } }));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  // CSRF: a page on another site cannot add this header without a CORS preflight, and none is ever approved.
  if (req.method !== 'GET' && (req.get('x-paylum') !== '1' || !req.is('json')
      || !['same-origin', undefined].includes(req.get('sec-fetch-site'))))
    throw new HttpError(403, 'Cross-site request blocked.');
  next();
});
app.use('/api', express.json({ limit: '10kb' }), loadSession);
app.use('/api/auth', auth);
app.use('/api', bank);
app.use((_req, res) => res.status(404).json({ error: 'Not found.' }));
app.use((err, _req, res, _next) => {
  const status = err.status ?? 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'Something went wrong. Please try again.' : err.message, ...err.extra });
});

const port = process.env.PORT ?? 3000;
app.listen(port, process.env.HOST ?? (PROD ? '0.0.0.0' : '127.0.0.1'), e => {
  if (e) throw e;
  console.log(`Paylum running at http://localhost:${port}`);
});
