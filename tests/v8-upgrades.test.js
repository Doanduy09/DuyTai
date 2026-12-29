// [VERIFIED-GOLDEN: v8-0-regression-suite | 2026-12-29 | DO NOT MODIFY UNLESS TARGETED]
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { once } = require('node:events');

const { DownloadJob, CloudResolver, parseGoogleDriveFolder } = require('../engine');
const idmFeatures = require('../idm-features');
const { makeRepairManifest, readRepairManifest, repairWithManifest, requestBlock } = require('../verified-repair');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function waitTerminal(job, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (fn, val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn(val);
    };
    const timer = setTimeout(() => finish(reject, new Error(`Timeout (${job.status}: ${job.error || ''})`)), timeoutMs);
    job.on('completed', () => finish(resolve, 'completed'));
    job.on('update', (s) => {
      if (s.status === 'error' || s.status === 'canceled') finish(resolve, s.status);
    });
  });
}

async function httpJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => null);
  return { status: res.status, ok: res.ok, data };
}

test('v8.0 Transactional intercept queue persists across restart, leases items, and ACKs cleanly', async (t) => {
  const dataDir = mkTmp('duytai-v8-int-');
  const port = 18000 + Math.floor(Math.random() * 15000);
  const token = 'v8-test-token-' + crypto.randomBytes(6).toString('hex');
  const base = `http://127.0.0.1:${port}`;
  const headers = { 'X-Duytai-Token': token, 'Content-Type': 'application/json' };

  const startServer = () => spawn(process.execPath, ['server.js'], {
    cwd: path.resolve(__dirname, '..'),
    env: {
      ...process.env,
      HYPER_IDM_PORT: String(port),
      DUYTAI_DATA_DIR: dataDir,
      DUYTAI_API_TOKEN: token,
      HYPER_IDM_HISTORY_FILE: path.join(dataDir, 'jobs-history.json')
    },
    stdio: 'ignore',
    windowsHide: true
  });

  const waitReady = async () => {
    for (let i = 0; i < 40; i++) {
      try {
        const r = await fetch(`${base}/api/jobs`, { headers });
        if (r.ok) return;
      } catch {}
      await new Promise(r => setTimeout(r, 150));
    }
    throw new Error('Test server failed to start');
  };

  let proc = startServer();
  t.after(() => {
    try { proc.kill(); } catch {}
    fs.rmSync(dataDir, { recursive: true, force: true });
  });
  await waitReady();

  // 1) POST /api/intercept persists item durably
  const created = await httpJson(`${base}/api/intercept`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ url: 'https://example.com/firmware.bin', fileName: 'firmware.bin' })
  });
  assert.equal(created.status, 201);
  assert.ok(created.data.id);
  const intId = created.data.id;

  // 2) First GET leases item; immediate second GET hides it while leased
  const q1 = await httpJson(`${base}/api/intercept-queue`, { headers });
  assert.equal(q1.data.items.length, 1);
  assert.equal(q1.data.items[0].id, intId);
  assert.equal(q1.data.items[0].state, 'leased');

  const q2 = await httpJson(`${base}/api/intercept-queue`, { headers });
  assert.equal(q2.data.items.length, 0);

  // 3) Release makes item visible again; verify survives daemon restart
  const rel = await httpJson(`${base}/api/intercept-ack`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ids: [intId], action: 'release' })
  });
  assert.equal(rel.data.updated, 1);

  await httpJson(`${base}/api/shutdown`, { method: 'POST', headers, body: '{}' }).catch(() => {});
  await new Promise(r => proc.once('close', r));

  proc = startServer();
  await waitReady();

  const qAfterRestart = await httpJson(`${base}/api/intercept-queue`, { headers });
  assert.equal(qAfterRestart.data.items.length, 1);
  assert.equal(qAfterRestart.data.items[0].id, intId);

  // 4) ACK dismissed removes permanently
  const ack = await httpJson(`${base}/api/intercept-ack`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ids: [intId], action: 'dismissed' })
  });
  assert.equal(ack.data.updated, 1);
  assert.equal(ack.data.remaining, 0);

  await httpJson(`${base}/api/shutdown`, { method: 'POST', headers, body: '{}' }).catch(() => {});
  await new Promise(r => proc.once('close', r));
});

test('v8.0 Crash-safe 2-generation journal recovers from .bak and rejects weak ETag', async (t) => {
  const dir = mkTmp('duytai-v8-bak-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const filePath = path.join(dir, 'asset.bin');
  await fsp.writeFile(filePath, Buffer.alloc(4096, 0x33));

  const job = new DownloadJob({ id: 'bak-js-1', url: 'https://example.test/asset.bin', saveDir: dir, maxConnections: 4 });
  job.filePath = filePath;
  job.stateFilePath = `${filePath}.hyper.json`;
  job.totalBytes = 4096;
  job.acceptRanges = true;
  job.etag = '"strong-etag-1"';
  job.segments = [
    { id: 0, start: 0, current: 2048, committed: 2048, end: 2047, status: 'completed' },
    { id: 1, start: 2048, current: 2048, committed: 2048, end: 4095, status: 'pending' }
  ];

  // Two saves populate .hyper.json and .hyper.json.bak
  await job._saveStateJournal(true);
  await job._saveStateJournal(true);
  assert.equal(fs.existsSync(`${filePath}.hyper.json.bak`), true);

  // Corrupt primary journal -> recover cleanly from .bak
  await fsp.writeFile(job.stateFilePath, '{truncated-json', 'utf8');
  const job2 = new DownloadJob({ id: 'bak-js-1', url: 'https://example.test/asset.bin', saveDir: dir, maxConnections: 4 });
  job2.filePath = filePath;
  job2.stateFilePath = `${filePath}.hyper.json`;
  job2.totalBytes = 4096;
  job2.etag = '"strong-etag-1"';
  assert.equal(await job2._tryLoadStateJournal(), true);
  assert.equal(job2.downloadedBytes, 2048);

  // Weak ETag must fail strict resume identity validation
  const job3 = new DownloadJob({ id: 'bak-js-1', url: 'https://example.test/asset.bin', saveDir: dir, maxConnections: 4 });
  job3.filePath = filePath;
  job3.stateFilePath = `${filePath}.hyper.json`;
  job3.totalBytes = 4096;
  job3.etag = 'W/"weak-etag-1"';
  assert.equal(await job3._tryLoadStateJournal(), false);
});

test('v8.0 RTT-aware AutoMax holds during warmup and rolls back after 2 plateau windows', () => {
  const job = new DownloadJob({ url: 'https://example.test/big.bin', connectionMode: 'auto', maxConnections: 64 });
  job.acceptRanges = true;
  job.totalBytes = 64 * 1024 * 1024;
  job.effectiveMaxConnections = 4;
  job.connectionBudget = 64;
  job._measuredRttMs = 400; // warmup = 1200ms

  job._tuneAutoMax(1000);
  job.downloadedBytes = 1024 * 1024;
  job._tuneAutoMax(2000);
  assert.equal(job.effectiveMaxConnections, 8);

  // Inside 1200ms warmup (t=2600 < 3200): flat rate must NOT roll back
  job.downloadedBytes = 1600 * 1024;
  job._tuneAutoMax(2600);
  assert.equal(job.effectiveMaxConnections, 8);

  // 1st post-warmup flat window (t=3300): still holds 8
  job.downloadedBytes = 2300 * 1024;
  job._tuneAutoMax(3300);
  assert.equal(job.effectiveMaxConnections, 8);
  assert.equal(job._autoPlateauCount, 1);

  // 2nd consecutive post-warmup flat window (t=4000): rolls back to 4
  job.downloadedBytes = 3000 * 1024;
  job._tuneAutoMax(4000);
  assert.equal(job.effectiveMaxConnections, 4);
  assert.equal(job.connectionReason, 'throughput-plateau');
});

test('v8.0 ProgressiveHasher honors Go native _nativeContiguousCommitted prefix', async (t) => {
  const dir = mkTmp('duytai-v8-hash-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const fp = path.join(dir, 'native.bin');
  const buf = crypto.randomBytes(256 * 1024);
  await fsp.writeFile(fp, buf);
  const job = {
    filePath: fp,
    segments: [{ id: 0, start: 0, current: 0, end: 100, status: 'downloading' }], // summarized placeholder
    _nativeContiguousCommitted: 128 * 1024,
    _globalPendingWriteBytes: 0,
    _ewmaWriteMs: 1
  };
  const hasher = new idmFeatures.ProgressiveHasher(job, 'sha256');
  await hasher.pump();
  assert.equal(hasher.offset, 128 * 1024);
  const digest = await hasher.finalize(buf.length);
  assert.equal(digest, sha256(buf));
});

test('v8.0 HLS handles redirected relative URLs, EXT-X-BYTERANGE 206, and rejects SAMPLE-AES DRM', async (t) => {
  const dir = mkTmp('duytai-v8-hls-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  // Build two valid 188-byte MPEG-TS packets with 0x47 sync byte
  const mkTsPkt = (fill) => {
    const b = Buffer.alloc(188, fill);
    b[0] = 0x47;
    return b;
  };
  const combined = Buffer.concat([mkTsPkt(0x11), mkTsPkt(0x22)]);

  const server = http.createServer((req, res) => {
    if (req.url === '/entry.m3u8') {
      res.writeHead(302, { Location: '/cdn/sub/playlist.m3u8' });
      return res.end();
    }
    if (req.url === '/cdn/sub/playlist.m3u8') {
      const m3u8 = [
        '#EXTM3U',
        '#EXT-X-VERSION:4',
        '#EXT-X-TARGETDURATION:2',
        '#EXTINF:2.0,',
        '#EXT-X-BYTERANGE:188@0',
        'all.ts',
        '#EXTINF:2.0,',
        '#EXT-X-BYTERANGE:188',
        'all.ts',
        '#EXT-X-ENDLIST'
      ].join('\n');
      res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl' });
      return res.end(m3u8);
    }
    if (req.url === '/cdn/sub/all.ts') {
      const m = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range || '');
      if (!m) {
        res.writeHead(200, { 'Content-Length': combined.length });
        return res.end(combined);
      }
      const s = Number(m[1]);
      const e = Number(m[2]);
      const slice = combined.subarray(s, e + 1);
      res.writeHead(206, {
        'Content-Range': `bytes ${s}-${e}/${combined.length}`,
        'Content-Length': slice.length
      });
      return res.end(slice);
    }
    if (req.url === '/drm.m3u8') {
      res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl' });
      return res.end('#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://fairplay"\n#EXTINF:2.0,\nseg.ts\n#EXT-X-ENDLIST\n');
    }
    res.writeHead(404).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(r => server.close(r)));
  const port = server.address().port;

  // 1) DRM playlist must fail closed with clear error
  const drmJob = new DownloadJob({ url: `http://127.0.0.1:${port}/drm.m3u8`, saveDir: dir, maxConnections: 2 });
  assert.equal(await (drmJob.start(), waitTerminal(drmJob)), 'error');
  assert.match(drmJob.error || '', /DRM|SAMPLE-AES/i);

  // 2) Redirected byte-range playlist completes with exact bytes (and never produces 0-byte or mismatched file)
  const hlsJob = new DownloadJob({ url: `http://127.0.0.1:${port}/entry.m3u8`, saveDir: dir, fileName: 'clip.ts', maxConnections: 2 });
  const st = await (hlsJob.start(), waitTerminal(hlsJob));
  assert.equal(st, 'completed', `HLS failed: ${hlsJob.error}`);
  const outBuf = await fsp.readFile(hlsJob.filePath);
  assert.equal(sha256(outBuf), sha256(combined));
});

test('v8.0 Parallel multi-mirror repairWithManifest repairs 16 damaged blocks concurrently', async (t) => {
  const blockSize = 64 * 1024;
  const totalBlocks = 16;
  const goodBuf = crypto.randomBytes(blockSize * totalBlocks);
  const corruptBuf = Buffer.from(goodBuf);
  for (let i = 0; i < totalBlocks; i++) corruptBuf[i * blockSize + 3] ^= 0xff;

  const dir = mkTmp('duytai-v8-repair-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const refPath = path.join(dir, 'ref.bin');
  const srcPath = path.join(dir, 'bad.bin');
  const outPath = path.join(dir, 'fixed.bin');
  const manPath = path.join(dir, 'manifest.json');
  await fsp.writeFile(refPath, goodBuf);
  await fsp.writeFile(srcPath, corruptBuf);

  let inFlight = 0;
  let peakInFlight = 0;
  const srv = http.createServer((req, res) => {
    const [, s, e] = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range).map(Number);
    inFlight++;
    if (inFlight > peakInFlight) peakInFlight = inFlight;
    const isBad = req.url === '/bad';
    const isSlow = req.url === '/slow';
    setTimeout(() => {
      inFlight--;
      const body = (isBad ? corruptBuf : goodBuf).subarray(s, e + 1);
      res.writeHead(206, {
        'Content-Range': `bytes ${s}-${e}/${goodBuf.length}`,
        'Content-Length': body.length
      });
      res.end(body);
    }, isSlow ? 60 : 15);
  });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  t.after(() => srv.closeAllConnections());
  t.after(() => new Promise(r => srv.close(r)));

  const base = `http://127.0.0.1:${srv.address().port}`;
  const validate = async (url) => Object.assign(new URL(url), { _resolvedAddresses: ['127.0.0.1'] });
  await makeRepairManifest(refPath, manPath, [`${base}/bad`, `${base}/slow`, `${base}/fast`], blockSize);
  const manifest = await readRepairManifest(manPath);
  const res = await repairWithManifest(srcPath, outPath, manifest, (url, start, len, size) =>
    requestBlock(url, start, len, size, { validate })
  );
  assert.ok(peakInFlight >= 4, `Expected parallel repair concurrency >= 4, got ${peakInFlight}`);
  assert.equal(res.sha256, sha256(goodBuf));
  assert.equal(sha256(await fsp.readFile(outPath)), sha256(goodBuf));
});

test('v8.0.1 Round-2 hardening: strict Content-Range mismatch rejected, malformed BYTERANGE rejected, ProgressiveHasher resets on regression', async (t) => {
  const dir = mkTmp('duytai-v801-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const srv = http.createServer((req, res) => {
    if (req.url === '/bad-cr.m3u8') {
      res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl' });
      return res.end('#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:2\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:10@0\ndata.bin\n#EXT-X-ENDLIST\n');
    }
    if (req.url === '/bad-syntax.m3u8') {
      res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl' });
      return res.end('#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:2\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:10\ndata.bin\n#EXT-X-ENDLIST\n');
    }
    if (req.url === '/data.bin') {
      // Deliberately return equal-length (10 bytes) WRONG Content-Range offset 5-14 instead of 0-9!
      res.writeHead(206, { 'Content-Range': 'bytes 5-14/100', 'Content-Length': '10' });
      return res.end(Buffer.alloc(10, 0x55));
    }
    res.writeHead(404).end();
  });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  t.after(() => new Promise(r => srv.close(r)));
  const port = srv.address().port;

  // 1) Wrong offset equal-length Content-Range MUST fail
  const j1 = new DownloadJob({ url: `http://127.0.0.1:${port}/bad-cr.m3u8`, saveDir: dir, fileName: 'badcr.ts', maxConnections: 1 });
  assert.equal(await (j1.start(), waitTerminal(j1)), 'error');
  assert.match(j1.error || '', /Content-Range mismatch/i);

  // 2) Missing @offset on first EXT-X-BYTERANGE MUST fail
  const j2 = new DownloadJob({ url: `http://127.0.0.1:${port}/bad-syntax.m3u8`, saveDir: dir, fileName: 'badsyn.ts', maxConnections: 1 });
  assert.equal(await (j2.start(), waitTerminal(j2)), 'error');
  assert.match(j2.error || '', /offset/i);

  // 3) ProgressiveHasher auto-resets when _nativeContiguousCommitted regresses to 0
  const fp = path.join(dir, 'reg.bin');
  const buf = crypto.randomBytes(64 * 1024);
  await fsp.writeFile(fp, buf);
  const pJob = { filePath: fp, segments: [], _nativeContiguousCommitted: 32 * 1024, _globalPendingWriteBytes: 0, _ewmaWriteMs: 1 };
  const hasher = new idmFeatures.ProgressiveHasher(pJob, 'sha256');
  await hasher.pump();
  assert.equal(hasher.offset, 32 * 1024);
  pJob._nativeContiguousCommitted = 0;
  await hasher.pump();
  assert.equal(hasher.offset, 0);
  const finalHash = await hasher.finalize(buf.length);
  assert.equal(finalHash, sha256(buf));
});

test('v8.0.1 Round-3 hardening: MediaFire and GDrive folder resolvers fail closed when proxyUrl is configured', async () => {
  await assert.rejects(
    () => CloudResolver.resolve('https://www.mediafire.com/file/abc123def456/test.zip/file', { proxyUrl: 'http://127.0.0.1:9999' }),
    /Proxy/i
  );
  await assert.rejects(
    () => parseGoogleDriveFolder('https://drive.google.com/drive/folders/1YqO8XeoYy_CYx3t-j_SufnTMDJ0PbPKx', 'http://127.0.0.1:9999'),
    /Proxy/i
  );
});
