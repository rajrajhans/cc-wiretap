#!/usr/bin/env node
'use strict';

// MITM proxy that intercepts Claude CLI network traffic, saving:
//   ./data/network_captures/<version>/network.json  (raw log)
//   ./data/network_captures/<version>/prompt.md      (readable breakdown)

const http = require('http');
const https = require('https');
const tls = require('tls');
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const PORT = parseInt(process.env.PROXY_PORT || '9999', 10);
const MAX_BODY = 5 * 1024 * 1024; // 5MB — system prompts + tools are large
const CERT_DIR = path.join(__dirname, '.proxy-certs');

// --- detect claude version & set up output dir ---

function getClaudeVersion() {
  try {
    const raw = execSync('claude --version 2>/dev/null', { encoding: 'utf-8' }).trim();
    // "2.1.79 (Claude Code)" -> "2.1.79"
    const match = raw.match(/^([\d.]+)/);
    return match ? match[1] : raw.replace(/[^a-zA-Z0-9._-]/g, '_');
  } catch {
    return 'unknown';
  }
}

const VERSION = process.env.CLAUDE_VERSION || getClaudeVersion();
const OUT_DIR = path.resolve(__dirname, 'data', 'network_captures', VERSION);
fs.mkdirSync(OUT_DIR, { recursive: true });

const LOG_FILE = path.join(OUT_DIR, 'network.json');
const PROMPT_FILE = path.join(OUT_DIR, 'prompt.md');

// --- helpers ---

const tryJSON = s => { try { return JSON.parse(s); } catch { return s; } };

const trunc = (s, n = MAX_BODY) =>
  typeof s === 'string' && s.length > n
    ? s.slice(0, n) + `\n...[truncated, ${s.length} total]`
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

// --- cert generation ---

function ensureCerts() {
  if (!fs.existsSync(CERT_DIR)) fs.mkdirSync(CERT_DIR, { recursive: true });
  const caKey = path.join(CERT_DIR, 'ca.key');
  const caCrt = path.join(CERT_DIR, 'ca.crt');
  if (!fs.existsSync(caKey)) {
    console.log('Generating CA certificate...');
    execSync(`openssl req -x509 -newkey rsa:2048 -keyout "${caKey}" -out "${caCrt}" -days 1 -nodes -subj "/CN=NetLog Proxy CA" 2>/dev/null`);
  }
  return { caKey: fs.readFileSync(caKey), caCrt: fs.readFileSync(caCrt), caKeyPath: caKey, caCrtPath: caCrt };
}

const hostCertCache = {};
function getHostCert(hostname, ca) {
  if (hostCertCache[hostname]) return hostCertCache[hostname];
  const keyFile = path.join(CERT_DIR, `${hostname}.key`);
  const csrFile = path.join(CERT_DIR, `${hostname}.csr`);
  const crtFile = path.join(CERT_DIR, `${hostname}.crt`);
  const extFile = path.join(CERT_DIR, `${hostname}.ext`);
  fs.writeFileSync(extFile, `subjectAltName=DNS:${hostname}\n`);
  execSync(`openssl req -newkey rsa:2048 -keyout "${keyFile}" -out "${csrFile}" -nodes -subj "/CN=${hostname}" 2>/dev/null`);
  execSync(`openssl x509 -req -in "${csrFile}" -CA "${ca.caCrtPath}" -CAkey "${ca.caKeyPath}" -CAcreateserial -out "${crtFile}" -days 1 -extfile "${extFile}" 2>/dev/null`);
  const result = { key: fs.readFileSync(keyFile), cert: fs.readFileSync(crtFile) };
  hostCertCache[hostname] = result;
  try { fs.unlinkSync(csrFile); fs.unlinkSync(extFile); } catch {}
  return result;
}

// --- decompress ---

function decompress(buf, encoding) {
  try {
    const enc = (encoding || '').toLowerCase();
    if (enc === 'gzip') return zlib.gunzipSync(buf);
    if (enc === 'deflate') return zlib.inflateSync(buf);
    if (enc === 'br') return zlib.brotliDecompressSync(buf);
  } catch {}
  return buf;
}

// --- logging ---

const logs = [];

function saveJSON() {
  try { fs.writeFileSync(LOG_FILE, JSON.stringify(logs, null, 2)); } catch {}
}

function record(entry) {
  logs.push(entry);
  saveJSON();
  const status = entry.status ? `\x1b[32m${entry.status}\x1b[0m` : `\x1b[31mERR\x1b[0m`;
  console.log(`  ${entry.method} ${entry.url} -> ${status}`);
}

// ============================================================
// Markdown generation — extracts the /v1/messages call into
// a readable document with system prompt, tools, messages, etc.
// ============================================================

function extractTextFromContent(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return JSON.stringify(content, null, 2);
  return content
    .map(block => {
      if (block.type === 'text') return block.text;
      if (block.type === 'tool_use') return `**Tool Call: ${block.name}**\n\`\`\`json\n${JSON.stringify(block.input, null, 2)}\n\`\`\``;
      if (block.type === 'tool_result') {
        const inner = typeof block.content === 'string' ? block.content : JSON.stringify(block.content, null, 2);
        return `**Tool Result** (tool_use_id: \`${block.tool_use_id}\`):\n${inner}`;
      }
      return JSON.stringify(block, null, 2);
    })
    .join('\n\n');
}

function parseSSEResponse(sseText) {
  if (!sseText || typeof sseText !== 'string') return { text: String(sseText || ''), usage: null };
  const blocks = {};
  let usage = null;
  let stopReason = null;
  for (const line of sseText.split('\n')) {
    if (!line.startsWith('data: ')) continue;
    let data;
    try { data = JSON.parse(line.slice(6)); } catch { continue; }
    if (data.type === 'message_start' && data.message?.usage) {
      usage = data.message.usage;
    }
    if (data.type === 'content_block_start') {
      blocks[data.index] = { type: data.content_block.type, text: data.content_block.text || '' };
      if (data.content_block.type === 'tool_use') {
        blocks[data.index].name = data.content_block.name;
        blocks[data.index].id = data.content_block.id;
        blocks[data.index].inputJSON = '';
      }
    }
    if (data.type === 'content_block_delta') {
      if (data.delta.type === 'text_delta') {
        blocks[data.index].text += data.delta.text;
      }
      if (data.delta.type === 'input_json_delta') {
        blocks[data.index].inputJSON = (blocks[data.index].inputJSON || '') + data.delta.partial_json;
      }
      if (data.delta.type === 'thinking_delta') {
        blocks[data.index].text += data.delta.thinking;
      }
    }
    if (data.type === 'message_delta') {
      stopReason = data.delta?.stop_reason;
      if (data.usage) usage = { ...usage, ...data.usage };
    }
  }

  const parts = Object.values(blocks).map(b => {
    if (b.type === 'text') return b.text;
    if (b.type === 'thinking') return `<details>\n<summary>Thinking</summary>\n\n${b.text}\n\n</details>`;
    if (b.type === 'tool_use') {
      let input = b.inputJSON || '';
      try { input = JSON.stringify(JSON.parse(input), null, 2); } catch {}
      return `**Tool Call: ${b.name}**\n\`\`\`json\n${input}\n\`\`\``;
    }
    return JSON.stringify(b, null, 2);
  });

  return { text: parts.join('\n\n'), usage, stopReason };
}

function formatToolDef(tool, index) {
  const lines = [];
  lines.push(`### ${index + 1}. \`${tool.name}\``);
  lines.push('');
  if (tool.description) {
    // Show first paragraph of description, collapse the rest
    const desc = tool.description;
    const firstPara = desc.split('\n\n')[0];
    if (desc.length > 300) {
      lines.push(`> ${firstPara.split('\n').join('\n> ')}`);
      lines.push('');
      lines.push('<details>');
      lines.push('<summary>Full description</summary>');
      lines.push('');
      lines.push(desc);
      lines.push('');
      lines.push('</details>');
    } else {
      lines.push(`> ${desc.split('\n').join('\n> ')}`);
    }
    lines.push('');
  }
  if (tool.input_schema) {
    const props = tool.input_schema.properties || {};
    const required = new Set(tool.input_schema.required || []);
    const propNames = Object.keys(props);
    if (propNames.length) {
      lines.push('| Parameter | Type | Required | Description |');
      lines.push('|-----------|------|----------|-------------|');
      for (const name of propNames) {
        const p = props[name];
        const req = required.has(name) ? 'yes' : 'no';
        const desc = (p.description || '').split('\n')[0].slice(0, 120);
        lines.push(`| \`${name}\` | ${p.type || '—'} | ${req} | ${desc} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function generateMarkdown() {
  const messagesEntry = logs.find(e => e.url && e.url.includes('/v1/messages'));
  if (!messagesEntry) {
    return '# No /v1/messages call captured\n\nThe proxy did not intercept any Claude API calls.\n';
  }

  const req = messagesEntry.reqBody || {};
  const md = [];

  // --- Header ---
  md.push(`# Claude Code v${VERSION} — Captured Prompt`);
  md.push('');
  md.push(`| | |`);
  md.push(`|---|---|`);
  md.push(`| **Version** | ${VERSION} |`);
  md.push(`| **Date** | ${messagesEntry.ts} |`);
  md.push(`| **Model** | ${req.model || '?'} |`);
  md.push(`| **Endpoint** | \`${messagesEntry.method} ${messagesEntry.url}\` |`);
  md.push(`| **Max Tokens** | ${req.max_tokens || '?'} |`);
  md.push(`| **Stream** | ${req.stream ?? '?'} |`);
  if (req.thinking) {
    md.push(`| **Thinking** | budget_tokens: ${req.thinking.budget_tokens || '?'} |`);
  }
  md.push('');

  // --- System Prompt ---
  md.push('---');
  md.push('');
  md.push('## System Prompt');
  md.push('');
  const systemBlocks = req.system;
  if (typeof systemBlocks === 'string') {
    md.push(systemBlocks);
  } else if (Array.isArray(systemBlocks)) {
    for (let i = 0; i < systemBlocks.length; i++) {
      const block = systemBlocks[i];
      if (systemBlocks.length > 1) {
        const cacheNote = block.cache_control ? ` (cache: ${block.cache_control.type})` : '';
        md.push(`### System Block ${i + 1}${cacheNote}`);
        md.push('');
      }
      md.push(block.text || JSON.stringify(block, null, 2));
      md.push('');
    }
  }
  md.push('');

  // --- Tools ---
  const tools = req.tools || [];
  if (tools.length) {
    md.push('---');
    md.push('');
    md.push(`## Tools (${tools.length})`);
    md.push('');
    for (let i = 0; i < tools.length; i++) {
      md.push(formatToolDef(tools[i], i));
    }
  }

  // --- Messages (user prompt + any conversation) ---
  const messages = req.messages || [];
  if (messages.length) {
    md.push('---');
    md.push('');
    md.push('## Messages');
    md.push('');
    for (const msg of messages) {
      md.push(`### ${msg.role === 'user' ? 'User' : 'Assistant'}`);
      md.push('');
      md.push(extractTextFromContent(msg.content));
      md.push('');
    }
  }

  // --- Response ---
  md.push('---');
  md.push('');
  md.push('## Response');
  md.push('');
  const { text: responseText, usage, stopReason } = parseSSEResponse(messagesEntry.resBody);
  if (usage) {
    const parts = [];
    if (usage.input_tokens) parts.push(`input: ${usage.input_tokens}`);
    if (usage.cache_read_input_tokens) parts.push(`cache_read: ${usage.cache_read_input_tokens}`);
    if (usage.cache_creation_input_tokens) parts.push(`cache_creation: ${usage.cache_creation_input_tokens}`);
    if (usage.output_tokens) parts.push(`output: ${usage.output_tokens}`);
    md.push(`> **Tokens:** ${parts.join(' | ')}`);
    if (stopReason) md.push(`> **Stop reason:** ${stopReason}`);
    md.push('');
  }
  md.push(responseText || '*empty response*');
  md.push('');

  // --- Other network calls ---
  const otherCalls = logs.filter(e => !e.url?.includes('/v1/messages'));
  if (otherCalls.length) {
    md.push('---');
    md.push('');
    md.push(`## Other Network Calls (${otherCalls.length})`);
    md.push('');
    for (const e of otherCalls) {
      md.push(`### \`${e.method} ${e.url}\` → ${e.status || 'ERR'}`);
      md.push('');
      if (e.resBody && typeof e.resBody === 'object') {
        md.push('<details>');
        md.push('<summary>Response body</summary>');
        md.push('');
        md.push('```json');
        md.push(JSON.stringify(e.resBody, null, 2));
        md.push('```');
        md.push('');
        md.push('</details>');
      } else if (e.resBody && typeof e.resBody === 'string' && e.resBody.length > 0) {
        md.push('<details>');
        md.push('<summary>Response body</summary>');
        md.push('');
        md.push('```');
        md.push(e.resBody.slice(0, 2000));
        md.push('```');
        md.push('');
        md.push('</details>');
      }
      md.push('');
    }
  }

  return md.join('\n');
}

// --- proxy server ---

const ca = ensureCerts();
const proxy = http.createServer();

// Handle CONNECT for HTTPS (MITM)
proxy.on('connect', (req, clientSocket, head) => {
  const [hostname, portStr] = req.url.split(':');
  const targetPort = parseInt(portStr) || 443;

  clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');

  const hostCert = getHostCert(hostname, ca);

  const tlsSocket = new tls.TLSSocket(clientSocket, {
    isServer: true,
    key: hostCert.key,
    cert: hostCert.cert,
  });

  if (head && head.length) tlsSocket.unshift(head);

  const handler = http.createServer((proxyReq, proxyRes) => {
    const entry = {
      ts: new Date().toISOString(),
      method: proxyReq.method,
      url: `https://${hostname}${proxyReq.url}`,
      reqHeaders: redact({ ...proxyReq.headers }),
    };

    const bodyChunks = [];
    proxyReq.on('data', chunk => bodyChunks.push(chunk));
    proxyReq.on('end', () => {
      const bodyBuf = Buffer.concat(bodyChunks);
      if (bodyBuf.length) entry.reqBody = tryJSON(trunc(bodyBuf.toString()));

      const fwdHeaders = { ...proxyReq.headers };
      delete fwdHeaders['proxy-connection'];

      const realReq = https.request(
        { hostname, port: targetPort, path: proxyReq.url, method: proxyReq.method, headers: fwdHeaders },
        realRes => {
          entry.status = realRes.statusCode;
          entry.resHeaders = redact({ ...realRes.headers });
          proxyRes.writeHead(realRes.statusCode, realRes.headers);

          const resChunks = [];
          let resSize = 0;
          realRes.on('data', chunk => {
            proxyRes.write(chunk);
            if (resSize < MAX_BODY) { resChunks.push(chunk); resSize += chunk.length; }
          });
          realRes.on('end', () => {
            const raw = Buffer.concat(resChunks);
            const decoded = decompress(raw, realRes.headers['content-encoding']);
            entry.resBody = tryJSON(trunc(decoded.toString()));
            record(entry);
            proxyRes.end();
          });
        }
      );

      realReq.on('error', err => {
        entry.error = err.message;
        record(entry);
        try { proxyRes.writeHead(502); proxyRes.end(`Proxy error: ${err.message}`); } catch {}
      });

      realReq.end(bodyBuf);
    });
  });

  handler.emit('connection', tlsSocket);
  tlsSocket.on('error', () => {});
  clientSocket.on('error', () => {});
});

// Handle plain HTTP
proxy.on('request', (req, res) => {
  if (!req.url.startsWith('http://')) { res.writeHead(400); res.end('Bad request'); return; }

  const parsed = new URL(req.url);
  const entry = { ts: new Date().toISOString(), method: req.method, url: req.url, reqHeaders: redact({ ...req.headers }) };

  const bodyChunks = [];
  req.on('data', chunk => bodyChunks.push(chunk));
  req.on('end', () => {
    const bodyBuf = Buffer.concat(bodyChunks);
    if (bodyBuf.length) entry.reqBody = tryJSON(trunc(bodyBuf.toString()));

    const fwdReq = http.request(
      { hostname: parsed.hostname, port: parsed.port || 80, path: parsed.pathname + parsed.search, method: req.method, headers: { ...req.headers, host: parsed.host } },
      fwdRes => {
        entry.status = fwdRes.statusCode;
        entry.resHeaders = redact({ ...fwdRes.headers });
        res.writeHead(fwdRes.statusCode, fwdRes.headers);
        const resChunks = []; let resSize = 0;
        fwdRes.on('data', chunk => { res.write(chunk); if (resSize < MAX_BODY) { resChunks.push(chunk); resSize += chunk.length; } });
        fwdRes.on('end', () => { entry.resBody = tryJSON(trunc(Buffer.concat(resChunks).toString())); record(entry); res.end(); });
      }
    );
    fwdReq.on('error', err => { entry.error = err.message; record(entry); try { res.writeHead(502); res.end(); } catch {} });
    fwdReq.end(bodyBuf);
  });
});

proxy.on('error', err => console.error('Proxy error:', err.message));

// --- start ---

fs.writeFileSync(LOG_FILE, '[]');

proxy.listen(PORT, '127.0.0.1', () => {
  console.log(`\n\x1b[33m╔══════════════════════════════════════════╗`);
  console.log(`║       Network Logging MITM Proxy         ║`);
  console.log(`╚══════════════════════════════════════════╝\x1b[0m`);
  console.log(`  Claude version: ${VERSION}`);
  console.log(`  Listening:      http://127.0.0.1:${PORT}`);
  console.log(`  Output dir:     ${OUT_DIR}`);
  console.log(`  network.json:   ${LOG_FILE}`);
  console.log(`  prompt.md:      ${PROMPT_FILE}`);
  console.log(`\n  Waiting for connections...\n`);
});

function shutdown() {
  saveJSON();
  const markdown = generateMarkdown();
  try { fs.writeFileSync(PROMPT_FILE, markdown); } catch {}
  console.log(`\n  Captured ${logs.length} requests.`);
  console.log(`  \x1b[32m${LOG_FILE}\x1b[0m`);
  console.log(`  \x1b[32m${PROMPT_FILE}\x1b[0m`);
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
