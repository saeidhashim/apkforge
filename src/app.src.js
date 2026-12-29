/* apkforge — build and sign an APK entirely in the browser.
 *
 * Pipeline:
 *   template.apk  ->  rewrite AndroidManifest (package, label, version)
 *                 ->  add assets/<files>
 *                 ->  JAR v1 + APK signature v2 + v3 (apk_sign_ts, WebCrypto)
 *                 ->  .apk download
 *
 * Nothing leaves the page. The signing key is generated here and kept in
 * localStorage; it is never part of the site.
 */

import { ApkSigner, SigningKey } from 'apk_sign_ts/browser';
import * as pako from 'pako';

/* ------------------------------------------------------------------ bytes */

const enc = new TextEncoder();
const dec = new TextDecoder();

function cat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function u16(n) { return new Uint8Array([n & 0xff, (n >>> 8) & 0xff]); }
function u32(n) { return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]); }
function rd16(b, o) { return b[o] | (b[o + 1] << 8); }
function rd32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
function wr16(b, o, v) { b[o] = v & 0xff; b[o + 1] = (v >>> 8) & 0xff; }
function wr32(b, o, v) { b[o] = v & 0xff; b[o + 1] = (v >>> 8) & 0xff; b[o + 2] = (v >>> 16) & 0xff; b[o + 3] = (v >>> 24) & 0xff; }

function b64(bytes) {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function pem(label, der) {
  const s = b64(der).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  return `-----BEGIN ${label}-----\n${s}\n-----END ${label}-----\n`;
}
function sha256hex(bytes) {
  return crypto.subtle.digest('SHA-256', bytes).then(d => [...new Uint8Array(d)].map(x => x.toString(16).padStart(2, '0')).join(''));
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/* --------------------------------------------------------------- DER/X509 */

function derLen(n) {
  if (n < 0x80) return Uint8Array.of(n);
  const a = [];
  while (n > 0) { a.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Uint8Array.of(0x80 | a.length, ...a);
}
function tlv(tag, content) {
  return cat([Uint8Array.of(tag), derLen(content.length), content]);
}
const seq = (...c) => tlv(0x30, cat(c));
const set = (...c) => tlv(0x31, cat(c));
function derInt(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let v = bytes.subarray(i);
  if (v[0] & 0x80) v = cat([Uint8Array.of(0), v]);
  return tlv(0x02, v);
}
function derSmallInt(n) {
  const a = [];
  while (n > 0) { a.unshift(n & 0xff); n = Math.floor(n / 256); }
  return tlv(0x02, Uint8Array.from(a.length ? a : [0]));
}
const OID_SHA256_RSA = Uint8Array.of(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b);
const OID_CN = Uint8Array.of(0x55, 0x04, 0x03);
const algIdSha256Rsa = () => seq(tlv(0x06, OID_SHA256_RSA), tlv(0x05, new Uint8Array(0)));
function nameCn(cn) {
  return seq(set(seq(tlv(0x06, OID_CN), tlv(0x0c, enc.encode(cn)))));
}
function utcTime(d) {
  const p = n => String(n).padStart(2, '0');
  const s = p(d.getUTCFullYear() % 100) + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) +
    p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
  return tlv(0x17, enc.encode(s));
}

async function makeSelfSignedCert(privateKey, spkiDer, cn) {
  const now = new Date();
  const later = new Date(now.getTime() + 20 * 365 * 24 * 3600 * 1000);
  const serial = crypto.getRandomValues(new Uint8Array(9));
  serial[0] &= 0x7f;
  const subject = nameCn(cn);
  const tbs = seq(
    tlv(0xa0, derSmallInt(2)),
    derInt(serial),
    algIdSha256Rsa(),
    subject,
    seq(utcTime(now), utcTime(later)),
    subject,
    spkiDer
  );
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, tbs));
  const cert = seq(tbs, algIdSha256Rsa(), tlv(0x03, cat([Uint8Array.of(0), sig])));
  return pem('CERTIFICATE', cert);
}

/* ------------------------------------------------------------------- zip */

function readZip(bytes) {
  let eocd = -1;
  for (let i = bytes.length - 22; i >= 0; i--) {
    if (rd32(bytes, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('template is not a zip');
  const count = rd16(bytes, eocd + 10);
  const cdOff = rd32(bytes, eocd + 16);
  const entries = [];
  let p = cdOff;
  for (let i = 0; i < count; i++) {
    if (rd32(bytes, p) !== 0x02014b50) throw new Error('bad central directory');
    const method = rd16(bytes, p + 10);
    const time = rd16(bytes, p + 12);
    const date = rd16(bytes, p + 14);
    const crc = rd32(bytes, p + 16);
    const csize = rd32(bytes, p + 20);
    const usize = rd32(bytes, p + 24);
    const nameLen = rd16(bytes, p + 28);
    const extraLen = rd16(bytes, p + 30);
    const cmtLen = rd16(bytes, p + 32);
    const localOff = rd32(bytes, p + 42);
    const name = dec.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    const lNameLen = rd16(bytes, localOff + 26);
    const lExtraLen = rd16(bytes, localOff + 28);
    const dataOff = localOff + 30 + lNameLen + lExtraLen;
    const raw = bytes.subarray(dataOff, dataOff + csize);
    const data = method === 0 ? raw : pako.inflateRaw(raw);
    entries.push({ name, method, time, date, crc, usize, data });
    p += 46 + nameLen + extraLen + cmtLen;
  }
  return entries;
}

function writeZip(entries) {
  const locals = [];
  const central = [];
  let off = 0;
  for (const e of entries) {
    const name = enc.encode(e.name);
    const body = e.method === 0 ? e.data : pako.deflateRaw(e.data, { level: 9 });
    const crc = crc32(e.data);
    const lh = new Uint8Array(30);
    wr32(lh, 0, 0x04034b50); wr16(lh, 4, 20); wr16(lh, 6, 0x0800); wr16(lh, 8, e.method);
    wr16(lh, 10, e.time); wr16(lh, 12, e.date);
    wr32(lh, 14, crc); wr32(lh, 18, body.length); wr32(lh, 22, e.data.length);
    wr16(lh, 26, name.length); wr16(lh, 28, 0);
    locals.push(lh, name, body);

    const ch = new Uint8Array(46);
    wr32(ch, 0, 0x02014b50); wr16(ch, 4, 20); wr16(ch, 6, 20); wr16(ch, 8, 0x0800);
    wr16(ch, 10, e.method); wr16(ch, 12, e.time); wr16(ch, 14, e.date);
    wr32(ch, 16, crc); wr32(ch, 20, body.length); wr32(ch, 24, e.data.length);
    wr16(ch, 28, name.length); wr16(ch, 30, 0); wr16(ch, 32, 0);
    wr16(ch, 34, 0); wr16(ch, 36, 0); wr32(ch, 38, 0); wr32(ch, 42, off);
    central.push(ch, name);

    off += 30 + name.length + body.length;
  }
  const localBytes = cat(locals);
  const cdBytes = cat(central);
  const eocd = new Uint8Array(22);
  wr32(eocd, 0, 0x06054b50);
  wr16(eocd, 8, entries.length); wr16(eocd, 10, entries.length);
  wr32(eocd, 12, cdBytes.length); wr32(eocd, 16, localBytes.length); wr16(eocd, 20, 0);
  return cat([localBytes, cdBytes, eocd]);
}

/* ---------------------------------------------------------- binary manifest */

function parseStringPool(bytes, off) {
  const type = rd16(bytes, off);
  if (type !== 0x0001) throw new Error('manifest has no string pool');
  const headerSize = rd16(bytes, off + 2);
  const size = rd32(bytes, off + 4);
  const count = rd32(bytes, off + 8);
  const styleCount = rd32(bytes, off + 12);
  const flags = rd32(bytes, off + 16);
  const stringsStart = rd32(bytes, off + 20);
  const utf8 = (flags & 0x100) !== 0;
  const offsets = [];
  for (let i = 0; i < count; i++) offsets.push(rd32(bytes, off + headerSize + 4 * i));
  const base = off + stringsStart;
  const strings = [];
  for (let i = 0; i < count; i++) {
    let p = base + offsets[i];
    if (utf8) {
      let l = bytes[p++];
      if (l & 0x80) p++;
      let l2 = bytes[p++];
      if (l2 & 0x80) { l2 = ((l2 & 0x7f) << 8) | bytes[p]; p++; }
      strings.push(dec.decode(bytes.subarray(p, p + l2)));
    } else {
      const l = rd16(bytes, p); p += 2;
      let s = '';
      for (let k = 0; k < l; k++) s += String.fromCharCode(rd16(bytes, p + 2 * k));
      strings.push(s);
    }
  }
  return { off, size, count, styleCount, flags, utf8, strings };
}

function buildStringPool(strings, headerSize) {
  const parts = [];
  const offsets = [];
  let pos = 0;
  for (const s of strings) {
    while (pos % 4 !== 0 && false) pos++;
    offsets.push(pos);
    let b;
    if (true) {
      // UTF-16 pool (what aapt2 writes for these manifests)
      b = cat([u16(s.length), (() => {
        const out = new Uint8Array(s.length * 2);
        for (let i = 0; i < s.length; i++) wr16(out, i * 2, s.charCodeAt(i));
        return out;
      })(), u16(0)]);
      if (b.length % 2) b = cat([b, u16(0)]);
    }
    parts.push(b);
    pos += b.length;
  }
  while (pos % 4) { parts.push(Uint8Array.of(0)); pos++; }
  const data = cat(parts);
  const strStart = headerSize + 4 * strings.length;
  const total = strStart + data.length;
  const head = new Uint8Array(headerSize);
  wr16(head, 0, 0x0001); wr16(head, 2, headerSize); wr32(head, 4, total);
  wr32(head, 8, strings.length); wr32(head, 12, 0); wr32(head, 16, 0);
  wr32(head, 20, strStart); wr32(head, 24, 0);
  const offs = new Uint8Array(4 * strings.length);
  offsets.forEach((o, i) => wr32(offs, i * 4, o));
  return cat([head, offs, data]);
}

function rewriteManifest(bytes, opts) {
  const pool = parseStringPool(bytes, 8);
  const strings = pool.strings.slice();

  const replaceValue = (from, to) => {
    const i = strings.indexOf(from);
    if (i < 0) return -1;
    strings[i] = to;
    return i;
  };

  replaceValue(opts.packageFrom, opts.pkg);
  replaceValue(opts.labelFrom, opts.label);
  if (opts.versionName) replaceValue(opts.versionNameFrom, opts.versionName);

  const newPool = buildStringPool(strings, rd16(bytes, 8 + 2));
  const out = cat([bytes.subarray(0, pool.off), newPool, bytes.subarray(pool.off + pool.size)]);
  wr32(out, 4, out.length);

  // versionCode is a typed int attribute; patch it in place.
  if (opts.versionCode) {
    const idx = strings.indexOf('versionCode');
    if (idx >= 0) {
      let p = pool.off + newPool.length;
      while (p + 8 <= out.length) {
        const type = rd16(out, p);
        const hsize = rd16(out, p + 2);
        const size = rd32(out, p + 4);
        if (!size) break;
        if (type === 0x0102) {
          const attrCount = rd16(out, p + 12);
          for (let a = 0; a < attrCount; a++) {
            const ao = p + hsize + a * 20;
            if (rd32(out, ao + 4) === idx) wr32(out, ao + 16, opts.versionCode);
          }
        }
        p += size;
      }
    }
  }
  return out;
}

/* --------------------------------------------------------------- signing key */

const KEY_STORE = 'apkforge.key.v1';

async function generateKey(name) {
  const kp = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify']
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const cert = await makeSelfSignedCert(kp.privateKey, spki, name || 'Apkforge');
  return {
    name: name || 'apkforge-release-1',
    created: new Date().toISOString(),
    privatePem: pem('PRIVATE KEY', pkcs8),
    certPem: cert
  };
}

function loadKey() {
  try {
    const raw = localStorage.getItem(KEY_STORE);
    return raw ? JSON.parse(raw) : null;
  } catch (e) { return null; }
}
function saveKey(k) {
  localStorage.setItem(KEY_STORE, JSON.stringify(k));
}

/* ------------------------------------------------------------------- build */

let templateCache = null;
async function loadTemplate() {
  if (templateCache) return templateCache;
  const res = await fetch('template.apk', { cache: 'force-cache' });
  if (!res.ok) throw new Error('template.apk missing');
  templateCache = new Uint8Array(await res.arrayBuffer());
  return templateCache;
}

function safeName(name, fallback) {
  let n = String(name || '').replace(/[\\/:*?"<>|]+/g, '_').replace(/^\.+/, '').trim();
  if (!n) n = fallback;
  if (!/\.[a-z0-9]{1,6}$/i.test(n)) n += '.txt';
  return n.slice(0, 64);
}

async function buildApk({ appName, pkg, versionName, versionCode, files }) {
  const template = await loadTemplate();
  const entries = readZip(template);

  const manifestEntry = entries.find(e => e.name === 'AndroidManifest.xml');
  if (!manifestEntry) throw new Error('template manifest missing');
  manifestEntry.data = rewriteManifest(manifestEntry.data, {
    packageFrom: TEMPLATE_PACKAGE,
    labelFrom: TEMPLATE_LABEL,
    versionNameFrom: TEMPLATE_VERSION,
    pkg, label: appName, versionName, versionCode
  });

  const kept = entries.filter(e => !e.name.startsWith('META-INF/'));

  const used = new Set(kept.map(e => e.name));
  const now = new Date();
  const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xffff;
  const dosDate = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xffff;

  for (const f of files) {
    let name = 'assets/' + safeName(f.name, 'code.txt');
    let i = 2;
    while (used.has(name)) {
      const dot = name.lastIndexOf('.');
      name = 'assets/' + safeName(f.name, 'code.txt').replace(/(\.[^.]*)?$/, '') + '-' + i + (dot > 0 ? name.slice(dot) : '');
      i++;
    }
    used.add(name);
    kept.push({ name, method: 8, time: dosTime, date: dosDate, crc: 0, usize: 0, data: enc.encode(f.text) });
  }

  const unsigned = writeZip(kept);

  const key = loadKey();
  if (!key) throw new Error('no signing key');
  const signer = new ApkSigner({ signingKey: SigningKey.fromPEM(key.privatePem, key.certPem), digestAlgorithm: 'SHA-256' });
  const { signedApk } = await signer.sign(unsigned);
  return new Uint8Array(signedApk);
}

const TEMPLATE_PACKAGE = 'com.apkforge.viewer';
const TEMPLATE_LABEL = 'Apkforge';
const TEMPLATE_VERSION = '1.0';

/* --------------------------------------------------------------------- UI */

const $ = sel => document.querySelector(sel);
const state = {
  files: [{ name: 'code.txt', text: '' }],
  active: 0,
  builds: [],
  busy: false
};

function slug(name) {
  const s = String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  return s || 'app';
}

function autoPackage(name) {
  return 'com.saeid.' + slug(name);
}

function renderTabs() {
  const wrap = $('#tabs');
  wrap.innerHTML = '';
  state.files.forEach((f, i) => {
    const el = document.createElement('button');
    el.className = 'tab' + (i === state.active ? ' active' : '');
    el.innerHTML = `<span class="nm"></span><span class="x">×</span>`;
    el.querySelector('.nm').textContent = f.name;
    el.addEventListener('click', ev => {
      if (ev.target.classList.contains('x')) {
        if (state.files.length === 1) return;
        state.files.splice(i, 1);
        state.active = Math.max(0, Math.min(state.active, state.files.length - 1));
      } else {
        state.active = i;
      }
      syncEditor();
      renderTabs();
    });
    wrap.appendChild(el);
  });
  const add = document.createElement('button');
  add.className = 'add';
  add.textContent = '+ file';
  add.addEventListener('click', () => {
    const name = prompt('File name', 'notes.md');
    if (!name) return;
    state.files.push({ name: safeName(name, 'notes.md'), text: '' });
    state.active = state.files.length - 1;
    syncEditor();
    renderTabs();
  });
  wrap.appendChild(add);
}

function syncEditor() {
  const f = state.files[state.active];
  $('#code').value = f.text;
  $('#fileName').textContent = f.name;
  updateStats();
  renderGutter();
}

function updateStats() {
  const text = state.files[state.active].text;
  const bytes = enc.encode(text).length;
  const size = bytes < 1024 ? bytes + ' B' : (bytes / 1024).toFixed(1) + ' KB';
  const lines = text ? text.split('\n').length : 0;
  $('#stats').textContent = `${size} · ${lines} line${lines === 1 ? '' : 's'}`;
}

function renderGutter() {
  const text = $('#code').value;
  const lines = Math.max(text.split('\n').length, 1);
  const gutter = $('#gutter');
  if (gutter.childElementCount === lines) return;
  gutter.innerHTML = '';
  for (let i = 1; i <= lines; i++) {
    const d = document.createElement('div');
    d.textContent = i;
    gutter.appendChild(d);
  }
}

function setStatus(msg, kind) {
  const el = $('#status');
  el.textContent = msg || '';
  el.className = 'status' + (kind ? ' ' + kind : '');
}

function fmtSize(n) {
  return n < 1024 ? n + ' B' : (n / 1024).toFixed(1) + ' KB';
}

function download(bytes, filename) {
  const blob = new Blob([bytes], { type: 'application/vnd.android.package-archive' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 20000);
}

async function onBuild() {
  if (state.busy) return;
  const appName = $('#appName').value.trim();
  const pkg = $('#pkg').value.trim();
  const versionName = $('#versionName').value.trim() || '1.0';
  const versionCode = parseInt($('#versionCode').value, 10) || 1;

  if (!appName) { setStatus('Give the app a name first.', 'bad'); $('#appName').focus(); return; }
  if (!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkg)) {
    setStatus('Package id must look like com.saeid.myapp (lowercase, dots).', 'bad');
    $('#pkg').focus(); return;
  }
  if (/^(android|java)\./.test(pkg)) {
    setStatus('Package id cannot start with android. or java.', 'bad');
    return;
  }
  const files = state.files.filter(f => f.text.trim().length);
  if (!files.length) { setStatus('Paste some code first.', 'bad'); $('#code').focus(); return; }

  state.busy = true;
  $('#build').disabled = true;
  setStatus('Building…');
  const t0 = performance.now();
  try {
    if (!loadKey()) {
      setStatus('Making your signing key…');
      saveKey(await generateKey('Apkforge'));
      renderKeyChip();
    }
    const apk = await buildApk({ appName, pkg, versionName, versionCode, files });
    const ms = Math.round(performance.now() - t0);
    const filename = (slug(appName) + '-' + versionName).replace(/\.$/, '') + '.apk';
    const hash = await sha256hex(apk);
    download(apk, filename);
    const rec = { filename, size: apk.length, ms, hash, when: Date.now(), bytes: apk };
    state.builds.unshift(rec);
    state.builds = state.builds.slice(0, 4);
    renderBuilds();
    renderResult(rec, files);
    setStatus('Built in ' + (ms / 1000).toFixed(1) + ' s.', 'ok');
  } catch (err) {
    console.error(err);
    setStatus('Build failed: ' + (err && err.message ? err.message : err), 'bad');
  } finally {
    state.busy = false;
    $('#build').disabled = false;
  }
}

function renderResult(rec, files) {
  const card = $('#result');
  card.hidden = false;
  $('#resultName').textContent = rec.filename;
  $('#resultMeta').textContent = fmtSize(rec.size) + ' · ' + files.length + ' file' + (files.length === 1 ? '' : 's') + ' inside';
  $('#resultHash').textContent = rec.hash.replace(/(.{8})/g, '$1 ').trim();
  $('#resultFiles').innerHTML = '';
  for (const f of files) {
    const row = document.createElement('div');
    row.className = 'kv';
    const a = document.createElement('span'); a.textContent = 'assets/' + safeName(f.name, 'code.txt');
    const b = document.createElement('span'); b.textContent = fmtSize(enc.encode(f.text).length);
    row.append(a, b);
    $('#resultFiles').appendChild(row);
  }
  $('#resultDl').onclick = () => download(rec.bytes, rec.filename);
}

function renderBuilds() {
  const list = $('#recent');
  list.innerHTML = '';
  if (!state.builds.length) {
    list.innerHTML = '<div class="empty">Nothing built yet.</div>';
    return;
  }
  for (const b of state.builds) {
    const row = document.createElement('button');
    row.className = 'recent-row';
    const nm = document.createElement('span'); nm.className = 'nm'; nm.textContent = b.filename;
    const sz = document.createElement('span'); sz.className = 'mt'; sz.textContent = fmtSize(b.size);
    row.append(nm, sz);
    row.addEventListener('click', () => download(b.bytes, b.filename));
    list.appendChild(row);
  }
}

function renderKeyChip() {
  const k = loadKey();
  const chip = $('#keyChip');
  chip.innerHTML = k ? '<span class="dot"></span> key · this browser' : '<span class="dot amber"></span> no key yet';
  const created = k ? new Date(k.created) : null;
  $('#keyName').textContent = k ? k.name : 'none yet';
  $('#keySub').textContent = k
    ? 'RSA 2048 · made ' + created.toLocaleDateString() + ' · fingerprint ' + (k.hash || '')
    : 'A key is made the first time you build.';
}

function openKeySheet() {
  $('#keySheet').hidden = false;
  renderKeyChip();
}
function closeKeySheet() { $('#keySheet').hidden = true; }

function backupKey() {
  const k = loadKey();
  if (!k) return;
  const blob = new Blob([JSON.stringify(k, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'apkforge-key.json';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 20000);
}

async function restoreKey(file) {
  const text = await file.text();
  const k = JSON.parse(text);
  if (!k.privatePem || !k.certPem) throw new Error('not an apkforge key file');
  saveKey(k);
  renderKeyChip();
}

function wire() {
  $('#code').addEventListener('input', () => {
    state.files[state.active].text = $('#code').value;
    updateStats();
    renderGutter();
  });
  $('#code').addEventListener('scroll', () => {
    $('#gutter').style.transform = `translateY(${-$('#code').scrollTop}px)`;
  });
  $('#appName').addEventListener('input', () => {
    if ($('#pkg').dataset.auto !== '0') {
      $('#pkg').value = autoPackage($('#appName').value);
      $('#pkg').dataset.auto = '1';
    }
  });
  $('#pkg').addEventListener('input', () => { $('#pkg').dataset.auto = '0'; });
  $('#build').addEventListener('click', onBuild);
  $('#keyChip').addEventListener('click', openKeySheet);
  $('#keyClose').addEventListener('click', closeKeySheet);
  $('#keyBackup').addEventListener('click', backupKey);
  $('#keyNew').addEventListener('click', async () => {
    if (!confirm('Make a new signing key? APKs built with the old key can no longer install over these.')) return;
    saveKey(await generateKey('Apkforge'));
    renderKeyChip();
  });
  $('#keyRestore').addEventListener('click', () => $('#keyFile').click());
  $('#keyFile').addEventListener('change', async e => {
    const f = e.target.files[0];
    if (!f) return;
    try { await restoreKey(f); setStatus('Key restored.', 'ok'); closeKeySheet(); }
    catch (err) { alert('Could not read that key file: ' + err.message); }
  });
  $('#resultDismiss').addEventListener('click', () => { $('#result').hidden = true; });
  document.addEventListener('keydown', e => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); onBuild(); }
  });
}

function init() {
  renderTabs();
  syncEditor();
  renderBuilds();
  renderKeyChip();
  wire();
  $('#appName').value = '';
  $('#pkg').value = '';
  $('#pkg').dataset.auto = '1';
  $('#versionName').value = '1.0';
  $('#versionCode').value = '1';
}

window.apkforge = { buildApk, loadTemplate, loadKey, saveKey, generateKey, state, onBuild };

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
