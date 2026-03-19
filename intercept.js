'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');

const LOG_FILE = process.env.NETWORK_LOG || path.resolve(__dirname, 'network_log.json');
const MAX_BODY = 200 * 1024;

// --- helpers ---

const tryJSON = s => { try { return JSON.parse(s); } catch { return s; } };

const trunc = (s, n = MAX_BODY) =>
  typeof s === 'string' && s.length > n
    ? s.slice(0, n) + `\n...[truncated, ${s.length} total bytes]`
    : s;

const redact = h => {
  if (!h || typeof h !== 'object') return h;
  const o = { ...h };
  for (const k of Object.keys(o)) {
    if (/^(authorization|x-api-key|anthropic-api-key|cookie|set-cookie)$/i.test(k)) {
      const v = String(o[k]);
      o[k] = v.length > 12 ? v.slice(0, 6) + '****' + v.slice(-4) : '****';
    }
  }
  return o;
};

let logs = [];
try { logs = JSON.parse(fs.readFileSync(LOG_FILE, 'utf-8')); } catch {}

const save = () => {
  try { fs.writeFileSync(LOG_FILE, JSON.stringify(logs, null, 2)); } catch {}
};

const record = e => {
  e.pid = process.pid;
  logs.push(e);
  save();
  const short = `${e.method} ${e.url}`;
  const status = e.status ? ` -> ${e.status}` : e.error ? ` -> ERR: ${e.error}` : '';
  process.stderr.write(`\x1b[36m[net]\x1b[0m ${short}${status}\n`);
};

// --- patch http & https ---

for (const [mod, scheme] of [[http, 'http'], [https, 'https']]) {
  const origReq = mod.request;

  mod.request = function (...args) {
    let req;
    try { req = origReq.apply(this, args); } catch (err) { throw err; }

    const entry = {
      ts: new Date().toISOString(),
      via: scheme,
      method: req.method || 'GET',
      url: `${scheme}://${req.getHeader('host') || 'unknown'}${req.path || '/'}`,
      reqHeaders: redact(typeof req.getHeaders === 'function' ? req.getHeaders() : {}),
    };

    // capture request body
    const bufs = [];
    const _w = req.write.bind(req);
    const _e = req.end.bind(req);

    req.write = function (chunk, ...rest) {
      try {
        if (chunk != null) bufs.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      } catch {}
      return _w(chunk, ...rest);
    };

    req.end = function (...endArgs) {
      try {
        const c = endArgs[0];
        if (c != null && typeof c !== 'function')
          bufs.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c)));
        if (bufs.length) entry.reqBody = tryJSON(trunc(Buffer.concat(bufs).toString()));
      } catch {}
      return _e(...endArgs);
    };

    // capture response
    try {
      req.prependOnceListener('response', res => {
        entry.status = res.statusCode;
        entry.resHeaders = redact(res.headers);
        const chunks = [];
        let sz = 0;
        res.on('data', d => {
          if (sz < MAX_BODY) { chunks.push(d); sz += d.length; }
        });
        res.on('end', () => {
          try {
            entry.resBody = tryJSON(trunc(Buffer.concat(chunks).toString()));
          } catch {}
          record(entry);
        });
      });
    } catch {}

    req.on('error', err => {
      entry.error = err.message;
      record(entry);
    });

    return req;
  };

  // https.get/http.get call a local `request` ref, not exports.request,
  // so we must also patch .get to route through our patched .request
  mod.get = function (...args) {
    const req = mod.request(...args);
    req.end();
    return req;
  };
}

// --- patch global fetch ---

function patchFetch() {
  if (typeof globalThis.fetch !== 'function') return;
  const orig = globalThis.fetch;

  globalThis.fetch = async function (input, init = {}) {
    const url = typeof input === 'string' ? input
      : input instanceof URL ? input.href
      : (input && input.url) || String(input);
    const method = init.method || (typeof Request !== 'undefined' && input instanceof Request ? input.method : 'GET');

    const entry = {
      ts: new Date().toISOString(),
      via: 'fetch',
      method,
      url,
    };

    // headers
    try {
      if (init.headers) {
        entry.reqHeaders = redact(
          init.headers instanceof Headers
            ? Object.fromEntries(init.headers.entries())
            : typeof init.headers === 'object'
              ? { ...init.headers }
              : {}
        );
      }
    } catch {}

    // request body
    try {
      if (init.body != null) {
        if (typeof init.body === 'string') {
          entry.reqBody = tryJSON(trunc(init.body));
        } else if (ArrayBuffer.isView(init.body) || init.body instanceof ArrayBuffer) {
          entry.reqBody = tryJSON(trunc(Buffer.from(init.body).toString()));
        } else {
          entry.reqBody = '[stream/unsupported body]';
        }
      }
    } catch {}

    try {
      const res = await orig.call(globalThis, input, init);
      entry.status = res.status;
      try {
        entry.resHeaders = redact(Object.fromEntries(res.headers.entries()));
      } catch {}

      // clone to read body without consuming the original
      const clone = res.clone();
      clone.text()
        .then(t => { entry.resBody = tryJSON(trunc(t)); record(entry); })
        .catch(() => record(entry));

      return res;
    } catch (err) {
      entry.error = err.message;
      record(entry);
      throw err;
    }
  };
}

patchFetch();

// --- lifecycle ---

process.on('exit', save);

process.stderr.write(
  `\x1b[33m[intercept] network logging active -> ${LOG_FILE}\x1b[0m\n`
);
