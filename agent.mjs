#!/usr/bin/env node
/**
 * KZB Cloud VPS Download Agent (Node 22+, zero npm dependencies)
 * Supports aria2c (HTTP/HTTPS/BT/Magnet) + built-in HTTP streaming fallback.
 * Never receives R2 master credentials — uploads strictly via Worker pre-signed URLs.
 */

import fs from 'node:fs/promises';
import { createReadStream, createWriteStream, existsSync } from 'node:fs';
import { Readable } from 'node:stream';
import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import dns from 'node:dns/promises';
import { spawn, spawnSync } from 'node:child_process';

const API_URL = (process.env.API_URL || '').replace(/\/+$/, '');
const NODE_ID = process.env.NODE_ID || '';
const NODE_TOKEN = process.env.NODE_TOKEN || '';
const WORK_DIR = process.env.WORK_DIR || '/tmp/kzb-agent';
const DRIVE_DIR = path.join(WORK_DIR, 'drive');
const TMP_DIR = path.join(WORK_DIR, 'tmp');
const BIN_DIR = path.join(WORK_DIR, 'bin');
const DRIVE_PORT = Number(process.env.DRIVE_PORT || 18080);
const POLL_FALLBACK_WS_MS = Number(process.env.POLL_INTERVAL_MS || 60000);
const POLL_FALLBACK_OFFLINE_MS = Number(process.env.POLL_OFFLINE_INTERVAL_MS || 10000);
const HEARTBEAT_INTERVAL_MS = Number(process.env.HEARTBEAT_INTERVAL_MS || 60000);
const STALL_TIMEOUT_MS = Number(process.env.STALL_TIMEOUT_MS || 15 * 60_000);
const FETCH_READ_TIMEOUT_MS = Number(process.env.FETCH_READ_TIMEOUT_MS || 60_000);
const AGENT_VERSION = '0.7.0';

if (!API_URL || !NODE_ID || !NODE_TOKEN) {
  console.error('[agent] Missing required env vars: API_URL, NODE_ID, NODE_TOKEN');
  process.exit(1);
}

const NODE_TOKEN_HASH = crypto.createHash('sha256').update(NODE_TOKEN).digest('hex');
let driveSecret = NODE_TOKEN_HASH;
const HAS_ARIA2 = spawnSync('which', ['aria2c'], { stdio: 'ignore' }).status === 0;
const HAS_STDBUF = spawnSync('which', ['stdbuf'], { stdio: 'ignore' }).status === 0;
let maxConcurrency = 2;
let allowBt = false;
let driveEnabled = process.env.DRIVE_ENABLED === '1' || process.env.DRIVE_ENABLED === 'true';
let driveCustomUrl = (process.env.DRIVE_CUSTOM_URL || '').trim().replace(/\/+$/, '');
let tunnelPublicUrl = '';
let cachedDriveUsedBytes = 0;
const activeTasks = new Map();

function isPrivateIpv4Tuple(a, b, c, d) {
  if ([a, b, c, d].some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return true;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIp(ip) {
  const clean = ip.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (clean.includes(':')) {
    if (clean === '::' || clean === '::1') return true;
    const v4Dotted = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
    if (v4Dotted) return isPrivateIpv4Tuple(...v4Dotted.slice(1).map(Number));
    const v4Hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(clean);
    if (v4Hex) {
      const hi = parseInt(v4Hex[1], 16);
      const lo = parseInt(v4Hex[2], 16);
      return isPrivateIpv4Tuple((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff);
    }
    if (clean.startsWith('::ffff:')) return true;
    const first = clean.split(':')[0];
    if (/^fe[89ab][0-9a-f]?$/i.test(first)) return true;
    if (/^f[cd][0-9a-f]{0,2}$/i.test(first)) return true;
    if (/^ff[0-9a-f]{0,2}$/i.test(first)) return true;
    if (clean.startsWith('100::')) return true;
    return false;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (!m) return true;
  return isPrivateIpv4Tuple(...m.slice(1).map(Number));
}

async function assertSafePublicHost(urlStr) {
  const u = new URL(urlStr);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('Only HTTP/HTTPS supported for direct fetch');
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    throw new Error(`Blocked reserved hostname (${host}) for SSRF protection`);
  }
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) {
    throw new Error(`Blocked obfuscated IP (${host}) for SSRF protection`);
  }
  if (/^[\da-f:.]+$/i.test(host) && (host.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(host))) {
    if (isPrivateIp(host)) {
      throw new Error(`Blocked private/reserved IP (${host}) for SSRF protection`);
    }
    return;
  }
  const records = await dns.lookup(host, { all: true });
  if (!records.length) throw new Error('DNS resolution returned no records');
  for (const r of records) {
    if (isPrivateIp(r.address)) {
      throw new Error(`Blocked private/reserved IP (${r.address}) for SSRF protection`);
    }
  }
}

async function fetchWithSafeRedirects(startUrl, signal, maxRedirects = 5) {
  let currentUrl = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    await assertSafePublicHost(currentUrl);
    const res = await fetch(currentUrl, { signal, redirect: 'manual' });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      try {
        await res.body?.cancel();
      } catch {}
      if (!loc) throw new Error(`HTTP ${res.status} redirect missing Location`);
      currentUrl = new URL(loc, currentUrl).toString();
      continue;
    }
    return { res, finalUrl: currentUrl };
  }
  throw new Error('Too many HTTP redirects');
}

async function resolveSafeHttpUrlForAria2(startUrl, parentSignal) {
  const probeCtrl = new AbortController();
  const onParentAbort = () => probeCtrl.abort(parentSignal.reason);
  if (parentSignal) parentSignal.addEventListener('abort', onParentAbort, { once: true });
  try {
    const { res, finalUrl } = await fetchWithSafeRedirects(startUrl, probeCtrl.signal);
    probeCtrl.abort('Header probe complete');
    try {
      await res.body?.cancel();
    } catch {}
    await assertSafePublicHost(finalUrl);
    return finalUrl;
  } catch (err) {
    if (parentSignal?.aborted) throw err;
    // Fallback to initial host verification if probe failed for non-SSRF reasons
    if (err instanceof Error && err.message.includes('SSRF')) throw err;
    if (err instanceof Error && err.message.includes('Too many HTTP redirects')) throw err;
    await assertSafePublicHost(startUrl);
    return startUrl;
  } finally {
    if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);
  }
}

async function apiPost(endpoint, body) {
  const res = await fetch(`${API_URL}${endpoint}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': `KazeBox-Agent/${AGENT_VERSION}`,
      'X-Node-Id': NODE_ID,
      Authorization: `Bearer ${NODE_TOKEN}`,
    },
    body: JSON.stringify(body ?? {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `API ${endpoint} failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

async function getDiskStats() {
  try {
    await fs.mkdir(WORK_DIR, { recursive: true });
    const stat = await fs.statfs(WORK_DIR);
    return {
      diskFreeBytes: Number(stat.bavail) * Number(stat.bsize),
      diskTotalBytes: Number(stat.blocks) * Number(stat.bsize),
    };
  } catch {
    return { diskFreeBytes: 0, diskTotalBytes: 0 };
  }
}

function readCpuTotals() {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    idle += cpu.times.idle;
    total +=
      cpu.times.user + cpu.times.nice + cpu.times.sys + cpu.times.idle + cpu.times.irq;
  }
  return { idle, total, cores: cpus.length };
}

async function getMemoryStats() {
  let total = os.totalmem();
  let free = os.freemem();
  try {
    const meminfo = await fs.readFile('/proc/meminfo', 'utf8');
    const getKb = (key) => {
      const m = new RegExp(`^${key}:\\s+(\\d+)\\s+kB`, 'm').exec(meminfo);
      return m ? Number(m[1]) * 1024 : 0;
    };
    const mTotal = getKb('MemTotal');
    const mAvail = getKb('MemAvailable') || getKb('MemFree') + getKb('Buffers') + getKb('Cached');
    if (mTotal > 0) {
      total = mTotal;
      free = mAvail;
    }
  } catch {}

  // Respect cgroup v2 / v1 memory limit if running inside a memory-capped container
  try {
    const maxRaw = (await fs.readFile('/sys/fs/cgroup/memory.max', 'utf8')).trim();
    const curRaw = (await fs.readFile('/sys/fs/cgroup/memory.current', 'utf8')).trim();
    const cMax = Number(maxRaw);
    const cCur = Number(curRaw);
    if (Number.isFinite(cMax) && cMax > 0 && cMax < total && Number.isFinite(cCur)) {
      return { memTotalBytes: cMax, memUsedBytes: Math.min(cMax, cCur) };
    }
  } catch {}
  try {
    const maxRaw = (await fs.readFile('/sys/fs/cgroup/memory/memory.limit_in_bytes', 'utf8')).trim();
    const curRaw = (await fs.readFile('/sys/fs/cgroup/memory/memory.usage_in_bytes', 'utf8')).trim();
    const cMax = Number(maxRaw);
    const cCur = Number(curRaw);
    if (Number.isFinite(cMax) && cMax > 0 && cMax < total && Number.isFinite(cCur)) {
      return { memTotalBytes: cMax, memUsedBytes: Math.min(cMax, cCur) };
    }
  } catch {}

  return {
    memTotalBytes: total,
    memUsedBytes: Math.max(0, total - free),
  };
}

async function readNetDevTotals() {
  let rx = 0;
  let tx = 0;
  try {
    const raw = await fs.readFile('/proc/net/dev', 'utf8');
    for (const line of raw.split('\n').slice(2)) {
      const trimmed = line.trim();
      if (!trimmed || !trimmed.includes(':')) continue;
      const [iface, rest] = trimmed.split(':');
      if (iface.trim() === 'lo') continue;
      const cols = rest.trim().split(/\s+/);
      if (cols.length >= 9) {
        rx += Number(cols[0] || 0);
        tx += Number(cols[8] || 0);
      }
    }
  } catch {}
  return { rx, tx };
}

let prevCpu = readCpuTotals();
let prevNet = await readNetDevTotals();
let prevSampleTs = Date.now();
let latestMetrics = {
  activeTasks: 0,
  cpuPercent: 0,
  cpuCores: prevCpu.cores,
  cpuLoad: 0,
  memUsedBytes: 0,
  memTotalBytes: 0,
  diskFreeBytes: 0,
  diskTotalBytes: 0,
  netRxBps: 0,
  netTxBps: 0,
  netRxTotal: prevNet.rx,
  netTxTotal: prevNet.tx,
  uptimeSeconds: Math.floor(os.uptime()),
  osInfo: `${os.type()} ${os.arch()}`,
  version: AGENT_VERSION,
};

async function sampleSystemMetrics() {
  const now = Date.now();
  const elapsedSec = Math.max(0.2, (now - prevSampleTs) / 1000);
  prevSampleTs = now;

  const curCpu = readCpuTotals();
  const totalDiff = curCpu.total - prevCpu.total;
  const idleDiff = curCpu.idle - prevCpu.idle;
  const cpuPercent =
    totalDiff > 0 ? Number((((totalDiff - idleDiff) / totalDiff) * 100).toFixed(1)) : 0;
  prevCpu = curCpu;

  const curNet = await readNetDevTotals();
  const rxDiff = curNet.rx >= prevNet.rx ? curNet.rx - prevNet.rx : 0;
  const txDiff = curNet.tx >= prevNet.tx ? curNet.tx - prevNet.tx : 0;
  prevNet = curNet;

  const [{ diskFreeBytes, diskTotalBytes }, { memUsedBytes, memTotalBytes }] = await Promise.all([
    getDiskStats(),
    getMemoryStats(),
  ]);

  latestMetrics = {
    activeTasks: activeTasks.size,
    cpuPercent: Math.min(100, Math.max(0, cpuPercent)),
    cpuCores: curCpu.cores,
    cpuLoad: Number((os.loadavg()[0] || 0).toFixed(2)),
    memUsedBytes,
    memTotalBytes,
    diskFreeBytes,
    diskTotalBytes,
    netRxBps: Math.round(rxDiff / elapsedSec),
    netTxBps: Math.round(txDiff / elapsedSec),
    netRxTotal: curNet.rx,
    netTxTotal: curNet.tx,
    uptimeSeconds: Math.floor(os.uptime()),
    osInfo: `${os.type()} ${os.arch()}`,
    version: AGENT_VERSION,
    drivePublicUrl: driveCustomUrl || tunnelPublicUrl || '',
    driveUsedBytes: cachedDriveUsedBytes,
  };
  return latestMetrics;
}

async function sendHeartbeat() {
  try {
    cachedDriveUsedBytes = driveEnabled ? await computeDriveUsedBytes() : 0;
    const m = await sampleSystemMetrics();
    const res = await apiPost('/api/agent/heartbeat', m);
    if (res.maxConcurrency) maxConcurrency = res.maxConcurrency;
    if (typeof res.allowBt === 'boolean') allowBt = res.allowBt;
    if (typeof res.driveEnabled === 'boolean') driveEnabled = res.driveEnabled;
    if (typeof res.driveCustomUrl === 'string') {
      driveCustomUrl = res.driveCustomUrl.trim().replace(/\/+$/, '');
    }
    if (typeof res.driveSecret === 'string' && res.driveSecret) {
      driveSecret = res.driveSecret;
    }
    syncDriveServices().catch(() => {});
  } catch (err) {
    console.warn('[heartbeat]', err.message);
  }
}

// Adaptive WebSocket probe push (3s when browser watchers are open, 60s when idle) + instant task wakeup
let probeWs = null;
let probeIntervalMs = 60000;
let probeTimer = null;

function scheduleProbePush() {
  if (probeTimer) clearTimeout(probeTimer);
  probeTimer = setTimeout(() => {
    if (probeWs && probeWs.readyState === 1) {
      try {
        probeWs.send(JSON.stringify({ type: 'metrics', ...latestMetrics }));
      } catch {}
    }
    scheduleProbePush();
  }, probeIntervalMs);
}

async function connectProbeWs() {
  if (typeof WebSocket !== 'function') return;
  const wsBase = API_URL.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
  let wsUrl = '';
  try {
    const { ticket } = await apiPost('/api/agent/ws-ticket', {});
    if (ticket) {
      wsUrl = `${wsBase}/api/agent/probe-ws?nodeId=${encodeURIComponent(NODE_ID)}&ticket=${encodeURIComponent(ticket)}`;
    }
  } catch {
    setTimeout(connectProbeWs, 8000);
    return;
  }
  if (!wsUrl) {
    setTimeout(connectProbeWs, 8000);
    return;
  }
  try {
    const ws = new WebSocket(wsUrl);
    probeWs = ws;

    ws.addEventListener('open', () => {
      try {
        ws.send(JSON.stringify({ type: 'metrics', ...latestMetrics }));
      } catch {}
      scheduleNextPoll(0);
    });

    ws.addEventListener('message', async (ev) => {
      try {
        const msg = JSON.parse(String(ev.data));
        if (msg.type === 'wake_poll') {
          scheduleNextPoll(0);
          return;
        }
        if (msg.type === 'cadence' && Number(msg.intervalMs) >= 1000) {
          probeIntervalMs = Number(msg.intervalMs);
          scheduleProbePush();
          return;
        }
        if (msg.type === 'rpc_req' && msg.reqId && msg.op) {
          try {
            const data = await handleDriveRpc(msg.op, msg.payload || {});
            ws.send(JSON.stringify({ type: 'rpc_res', reqId: msg.reqId, ok: true, data }));
          } catch (err) {
            ws.send(
              JSON.stringify({
                type: 'rpc_res',
                reqId: msg.reqId,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              })
            );
          }
        }
      } catch {}
    });

    ws.addEventListener('close', () => {
      if (probeWs === ws) probeWs = null;
      setTimeout(connectProbeWs, 5000);
    });

    ws.addEventListener('error', () => {
      try {
        ws.close();
      } catch {}
    });
  } catch {
    setTimeout(connectProbeWs, 8000);
  }
}

// ==================== Local Disk Cloud Drive + Tunnel ====================

const MIME_MAP = {
  mp4: 'video/mp4',
  m4v: 'video/mp4',
  webm: 'video/webm',
  mov: 'video/quicktime',
  mkv: 'video/x-matroska',
  avi: 'video/x-msvideo',
  ogv: 'video/ogg',
  mp3: 'audio/mpeg',
  flac: 'audio/flac',
  wav: 'audio/wav',
  aac: 'audio/aac',
  ogg: 'audio/ogg',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  svg: 'image/svg+xml',
  pdf: 'application/pdf',
  txt: 'text/plain; charset=utf-8',
  json: 'application/json; charset=utf-8',
  zip: 'application/zip',
};

function sanitizeRelPath(raw) {
  return String(raw || '')
    .replace(/\\/g, '/')
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s && s !== '.' && s !== '..')
    .join('/');
}

function resolveSafeDrivePath(rel) {
  const clean = sanitizeRelPath(rel);
  const resolved = clean ? path.resolve(DRIVE_DIR, clean) : path.resolve(DRIVE_DIR);
  const root = path.resolve(DRIVE_DIR);
  if (resolved !== root && !resolved.startsWith(root + path.sep)) {
    throw new Error('Invalid path traversal');
  }
  return { clean, fullPath: resolved };
}

async function computeDriveUsedBytes(dir = DRIVE_DIR) {
  if (!existsSync(dir)) return 0;
  let total = 0;
  const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      total += await computeDriveUsedBytes(full);
    } else if (ent.isFile() && ent.name !== '.keep') {
      const st = await fs.stat(full).catch(() => null);
      if (st) total += st.size;
    }
  }
  return total;
}

function verifyDriveSig(payload, sigHex) {
  if (!sigHex || typeof sigHex !== 'string') return false;
  const expected = crypto.createHmac('sha256', driveSecret).update(payload).digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(sigHex, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function cleanupOrphanDriveUploads(dir = DRIVE_DIR, maxAgeMs = 12 * 3600 * 1000) {
  if (!existsSync(dir)) return;
  const cutoff = Date.now() - maxAgeMs;
  const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      await cleanupOrphanDriveUploads(full, maxAgeMs);
    } else if (ent.isFile() && ent.name.startsWith('.kzb-up-')) {
      const st = await fs.stat(full).catch(() => null);
      if (st && st.mtimeMs < cutoff) {
        await fs.rm(full, { force: true }).catch(() => {});
      }
    }
  }
}

async function handleDriveRpc(op, payload) {
  await fs.mkdir(DRIVE_DIR, { recursive: true });
  if (op === 'fs_list') {
    const { clean, fullPath } = resolveSafeDrivePath(payload.prefix || '');
    const entries = await fs.readdir(fullPath, { withFileTypes: true }).catch(() => []);
    const folders = [];
    const files = [];
    for (const ent of entries) {
      if (ent.name === '.keep' || ent.name.startsWith('.kzb-up-')) continue;
      const rel = clean ? `${clean}/${ent.name}` : ent.name;
      const entFull = path.join(fullPath, ent.name);
      if (ent.isDirectory()) {
        folders.push({ name: ent.name, path: rel });
      } else if (ent.isFile()) {
        const st = await fs.stat(entFull);
        files.push({
          name: ent.name,
          path: rel,
          size: st.size,
          lastModified: st.mtime.toISOString(),
          etag: `${st.size}-${Math.floor(st.mtimeMs)}`,
        });
      }
    }
    folders.sort((a, b) => a.name.localeCompare(b.name));
    files.sort((a, b) => a.name.localeCompare(b.name));
    cachedDriveUsedBytes = await computeDriveUsedBytes();
    const disk = await getDiskStats();
    return {
      folders,
      files,
      usedBytes: cachedDriveUsedBytes,
      diskFreeBytes: disk.diskFreeBytes,
      diskTotalBytes: disk.diskTotalBytes,
    };
  }

  if (op === 'fs_mkdir') {
    const { clean, fullPath } = resolveSafeDrivePath(payload.path || '');
    if (!clean) throw new Error('文件夹路径不能为空');
    await fs.mkdir(fullPath, { recursive: true });
    return { path: clean };
  }

  if (op === 'fs_rename') {
    const src = resolveSafeDrivePath(payload.fromPath || '');
    const dst = resolveSafeDrivePath(payload.toPath || '');
    if (!src.clean || !dst.clean || !existsSync(src.fullPath)) {
      throw new Error('源文件不存在');
    }
    await fs.mkdir(path.dirname(dst.fullPath), { recursive: true });
    await fs.rename(src.fullPath, dst.fullPath);
    return { path: dst.clean };
  }

  if (op === 'fs_delete') {
    if (payload.folderPrefix) {
      const target = resolveSafeDrivePath(payload.folderPrefix);
      if (!target.clean) throw new Error('无效文件夹路径');
      await fs.rm(target.fullPath, { recursive: true, force: true });
    } else if (Array.isArray(payload.paths)) {
      for (const p of payload.paths) {
        const target = resolveSafeDrivePath(p);
        if (target.clean) await fs.rm(target.fullPath, { recursive: true, force: true });
      }
    }
    cachedDriveUsedBytes = await computeDriveUsedBytes();
    return { usedBytes: cachedDriveUsedBytes };
  }

  if (op === 'fs_stat') {
    const target = resolveSafeDrivePath(payload.path || '');
    if (!target.clean) return { exists: false, size: 0 };
    const st = await fs.stat(target.fullPath).catch(() => null);
    if (!st || !st.isFile()) return { exists: false, size: 0 };
    const ext = path.extname(target.clean).slice(1).toLowerCase();
    cachedDriveUsedBytes = await computeDriveUsedBytes();
    return {
      exists: true,
      size: st.size,
      contentType: MIME_MAP[ext] || 'application/octet-stream',
      usedBytes: cachedDriveUsedBytes,
    };
  }

  throw new Error(`Unsupported RPC op: ${op}`);
}

let driveServer = null;
let tunnelChild = null;
let tunnelEnsuring = false;

function startDriveHttpServer() {
  if (driveServer) return;
  driveServer = http.createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, PUT, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Range');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Range, Accept-Ranges');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const u = new URL(req.url || '/', 'http://127.0.0.1');

    if ((req.method === 'GET' || req.method === 'HEAD') && u.pathname === '/__kzb/dl') {
      const rel = sanitizeRelPath(u.searchParams.get('path') || '');
      const exp = Number(u.searchParams.get('exp') || 0);
      const mode = u.searchParams.get('mode') === 'inline' ? 'inline' : 'attachment';
      const fn = u.searchParams.get('fn') || path.basename(rel) || 'download';
      const sig = u.searchParams.get('sig') || '';
      if (!rel || !Number.isFinite(exp) || Date.now() > exp) {
        res.writeHead(403);
        res.end('Link expired');
        return;
      }
      if (!verifyDriveSig(`dl|${rel}|${exp}|${mode}|${fn}`, sig)) {
        res.writeHead(403);
        res.end('Invalid signature');
        return;
      }
      let target;
      try {
        target = resolveSafeDrivePath(rel);
      } catch {
        res.writeHead(400);
        res.end('Invalid path');
        return;
      }
      const st = await fs.stat(target.fullPath).catch(() => null);
      if (!st || !st.isFile()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }

      const ext = path.extname(rel).slice(1).toLowerCase();
      const contentType = MIME_MAP[ext] || 'application/octet-stream';
      const disp = `${mode}; filename*=UTF-8''${encodeURIComponent(fn)}`;
      const rangeHeader = req.headers.range;

      if (rangeHeader) {
        const m = /bytes=(\d*)-(\d*)/.exec(rangeHeader);
        if (m) {
          let start = m[1] ? Number(m[1]) : 0;
          let end = m[2] ? Number(m[2]) : st.size - 1;
          if (!m[1] && m[2]) {
            start = Math.max(0, st.size - Number(m[2]));
            end = st.size - 1;
          }
          if (start >= st.size || end < start) {
            res.writeHead(416, { 'Content-Range': `bytes */${st.size}` });
            res.end();
            return;
          }
          end = Math.min(end, st.size - 1);
          res.writeHead(206, {
            'Content-Type': contentType,
            'Content-Length': String(end - start + 1),
            'Content-Range': `bytes ${start}-${end}/${st.size}`,
            'Accept-Ranges': 'bytes',
            'Content-Disposition': disp,
          });
          if (req.method === 'HEAD') {
            res.end();
            return;
          }
          createReadStream(target.fullPath, { start, end }).pipe(res);
          return;
        }
      }

      res.writeHead(200, {
        'Content-Type': contentType,
        'Content-Length': String(st.size),
        'Accept-Ranges': 'bytes',
        'Content-Disposition': disp,
      });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      createReadStream(target.fullPath).pipe(res);
      return;
    }

    if (req.method === 'PUT' && u.pathname === '/__kzb/up') {
      const rel = sanitizeRelPath(u.searchParams.get('path') || '');
      const exp = Number(u.searchParams.get('exp') || 0);
      const sig = u.searchParams.get('sig') || '';
      if (!rel || !Number.isFinite(exp) || Date.now() > exp) {
        res.writeHead(403);
        res.end('Upload link expired');
        return;
      }
      if (!verifyDriveSig(`up|${rel}|${exp}`, sig)) {
        res.writeHead(403);
        res.end('Invalid signature');
        return;
      }
      let target;
      try {
        target = resolveSafeDrivePath(rel);
      } catch {
        res.writeHead(400);
        res.end('Invalid path');
        return;
      }
      await fs.mkdir(path.dirname(target.fullPath), { recursive: true });
      const uploadIdRaw = u.searchParams.get('uploadId') || '';
      const uploadId = /^[a-zA-Z0-9_-]{4,64}$/.test(uploadIdRaw) ? uploadIdRaw : '';

      if (uploadId) {
        const offset = Math.max(0, Number(u.searchParams.get('offset') || 0));
        const finalize = u.searchParams.get('finalize') === '1';
        const tmpDest = path.join(path.dirname(target.fullPath), `.kzb-up-${uploadId}`);
        let handle = null;
        try {
          handle = await fs.open(tmpDest, offset === 0 && !existsSync(tmpDest) ? 'w+' : 'r+').catch(() =>
            fs.open(tmpDest, 'w+')
          );
          let pos = offset;
          for await (const chunk of req) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            await handle.write(buf, 0, buf.length, pos);
            pos += buf.length;
          }
          await handle.close();
          handle = null;
          if (finalize) {
            await fs.rename(tmpDest, target.fullPath);
            cachedDriveUsedBytes = await computeDriveUsedBytes();
            const st = await fs.stat(target.fullPath);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, size: st.size, finalized: true }));
          } else {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, offsetEnd: pos, finalized: false }));
          }
        } catch (err) {
          if (handle) await handle.close().catch(() => {});
          res.writeHead(500);
          res.end(String(err));
        }
        return;
      }

      const tmpDest = path.join(path.dirname(target.fullPath), `.kzb-up-${Date.now()}-${path.basename(target.fullPath)}`);
      const ws = createWriteStream(tmpDest);
      req.pipe(ws);
      ws.on('finish', async () => {
        try {
          await fs.rename(tmpDest, target.fullPath);
          cachedDriveUsedBytes = await computeDriveUsedBytes();
          const st = await fs.stat(target.fullPath);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, size: st.size }));
        } catch (err) {
          res.writeHead(500);
          res.end(String(err));
        }
      });
      ws.on('error', async (err) => {
        await fs.rm(tmpDest, { force: true }).catch(() => {});
        res.writeHead(500);
        res.end(String(err));
      });
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  driveServer.listen(DRIVE_PORT, '0.0.0.0', () => {
    console.log(`[drive] Local HTTP Range drive server listening on 0.0.0.0:${DRIVE_PORT}`);
  });
}

async function resolveCloudflaredBin() {
  if (spawnSync('which', ['cloudflared'], { stdio: 'ignore' }).status === 0) {
    return 'cloudflared';
  }
  const localBin = path.join(BIN_DIR, 'cloudflared');
  if (existsSync(localBin)) return localBin;

  const arch = os.arch() === 'arm64' ? 'arm64' : os.arch() === 'x64' ? 'amd64' : '';
  if (!arch || os.platform() !== 'linux') return null;

  await fs.mkdir(BIN_DIR, { recursive: true });
  const dlUrl = `https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${arch}`;
  console.log(`[drive] Downloading cloudflared (${arch}) for automatic HTTPS tunnel...`);
  const resp = await fetch(dlUrl, { redirect: 'follow' });
  if (!resp.ok || !resp.body) {
    throw new Error(`Failed to fetch cloudflared (${resp.status})`);
  }
  const tmpBin = `${localBin}.tmp`;
  const buf = Buffer.from(await resp.arrayBuffer());
  await fs.writeFile(tmpBin, buf, { mode: 0o755 });
  await fs.rename(tmpBin, localBin);
  return localBin;
}

async function syncDriveServices() {
  if (!driveEnabled) {
    if (tunnelChild) {
      tunnelChild.kill('SIGTERM');
      tunnelChild = null;
      tunnelPublicUrl = '';
    }
    return;
  }

  await fs.mkdir(DRIVE_DIR, { recursive: true });
  startDriveHttpServer();

  if (driveCustomUrl) {
    if (tunnelChild) {
      tunnelChild.kill('SIGTERM');
      tunnelChild = null;
      tunnelPublicUrl = '';
    }
    return;
  }

  if (tunnelChild || tunnelEnsuring) return;
  tunnelEnsuring = true;
  try {
    const bin = await resolveCloudflaredBin();
    if (!bin) {
      console.warn('[drive] cloudflared binary unavailable on this platform; set DRIVE_CUSTOM_URL');
      return;
    }
    const child = spawn(
      bin,
      ['tunnel', '--no-autoupdate', '--url', `http://127.0.0.1:${DRIVE_PORT}`],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    tunnelChild = child;

    const onOutput = (chunk) => {
      const txt = chunk.toString();
      const m = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i.exec(txt);
      if (m && m[0] !== tunnelPublicUrl) {
        tunnelPublicUrl = m[0];
        console.log(`[drive] Quick Tunnel online: ${tunnelPublicUrl}`);
        sendHeartbeat().catch(() => {});
      }
    };
    child.stdout.on('data', onOutput);
    child.stderr.on('data', onOutput);
    child.on('exit', () => {
      if (tunnelChild === child) {
        tunnelChild = null;
        tunnelPublicUrl = '';
      }
      if (driveEnabled && !driveCustomUrl) {
        setTimeout(() => syncDriveServices().catch(() => {}), 10000);
      }
    });
  } catch (err) {
    console.warn('[drive] Tunnel setup error:', err.message);
  } finally {
    tunnelEnsuring = false;
  }
}

async function moveFileToDrive(srcFull, destFull) {
  await fs.mkdir(path.dirname(destFull), { recursive: true });
  try {
    await fs.rename(srcFull, destFull);
  } catch (err) {
    if (err && err.code === 'EXDEV') {
      await fs.copyFile(srcFull, destFull);
      await fs.rm(srcFull, { force: true });
    } else {
      throw err;
    }
  }
}

async function collectFiles(dir, baseDir = dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const out = [];
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      out.push(...(await collectFiles(full, baseDir)));
    } else if (ent.isFile()) {
      if (ent.name.endsWith('.aria2') || ent.name === '.kzb-source.torrent') continue;
      const st = await fs.stat(full);
      out.push({
        fullPath: full,
        relativePath: path.relative(baseDir, full).replace(/\\/g, '/'),
        size: st.size,
      });
    }
  }
  return out;
}

function parseAria2Bytes(val, unit) {
  const n = Number(val || 0);
  if (!Number.isFinite(n)) return 0;
  const u = String(unit || '').toLowerCase();
  const mul =
    u === 'gib' || u === 'gb'
      ? 1024 ** 3
      : u === 'mib' || u === 'mb'
        ? 1024 ** 2
        : u === 'kib' || u === 'kb'
          ? 1024
          : 1;
  return Math.round(n * mul);
}

const TRACKERS_CACHE_FILE = path.join(WORK_DIR, 'trackers.txt');
const TRACKERS_TTL_MS = 24 * 3600 * 1000;
const PUBLIC_MAGNET_TRACKERS_FALLBACK = [
  'udp://tracker.opentrackr.org:1337/announce',
  'https://tracker.opentrackr.org:443/announce',
  'udp://open.stealth.si:80/announce',
  'udp://tracker.torrent.eu.org:451/announce',
  'udp://exodus.desync.com:6969/announce',
  'udp://tracker.bittor.pw:1337/announce',
  'udp://open.demonii.com:1337/announce',
  'udp://tracker.openbittorrent.com:6969/announce',
  'udp://explodie.org:6969/announce',
  'udp://tracker1.bt.moack.co.kr:80/announce',
  'udp://tracker2.dler.org:80/announce',
  'udp://tracker.theoks.net:6969/announce',
  'udp://bt1.archive.org:6969/announce',
  'udp://bt2.archive.org:6969/announce',
  'udp://tracker.tryhackx.org:6969/announce',
  'udp://p4p.arenabg.com:1337/announce',
  'udp://tracker.srv00.com:6969/announce',
  'https://tracker.tamersunion.org:443/announce',
  'https://tracker.gbitt.info:443/announce',
  'https://tracker.loligirl.cn:443/announce',
  'http://tracker.bt4g.com:2095/announce',
  'http://tracker.mywaifu.best:6969/announce',
].join(',');

async function loadEffectiveMagnetTrackers() {
  try {
    if (existsSync(TRACKERS_CACHE_FILE)) {
      const st = await fs.stat(TRACKERS_CACHE_FILE).catch(() => null);
      if (st && Date.now() - st.mtimeMs < TRACKERS_TTL_MS) {
        const cached = (await fs.readFile(TRACKERS_CACHE_FILE, 'utf8')).trim();
        if (cached) return cached;
      }
    }
    const sources = [
      'https://cf.trackerslist.com/best_aria2.txt',
      'https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_best.txt',
    ];
    for (const url of sources) {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(4500) });
        if (!res.ok) continue;
        const text = await res.text();
        const list = text
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter((s) => /^(udp|https?|wss?):\/\/\S+$/i.test(s))
          .slice(0, 45);
        if (list.length >= 5) {
          const joined = list.join(',');
          await fs.mkdir(WORK_DIR, { recursive: true });
          await fs.writeFile(TRACKERS_CACHE_FILE, joined, 'utf8').catch(() => {});
          return joined;
        }
      } catch {}
    }
    if (existsSync(TRACKERS_CACHE_FILE)) {
      const stale = (await fs.readFile(TRACKERS_CACHE_FILE, 'utf8')).trim();
      if (stale) return stale;
    }
  } catch {}
  return PUBLIC_MAGNET_TRACKERS_FALLBACK;
}

async function downloadWithAria2(task, taskDir, abortCtrl, sourceUrl = task.sourceUrl) {
  const enforceQuota = task.storageTarget !== 'node';
  if (enforceQuota && task.maxAllowedBytes <= 0) {
    throw new Error('Remaining quota is 0 bytes');
  }
  await fs.mkdir(WORK_DIR, { recursive: true });
  const isBt = task.sourceType === 'magnet' || task.sourceType === 'torrent';
  const args = [
    '--dir', taskDir,
    '--file-allocation=none',
    '--disk-cache=32M',
    '--async-dns=true',
    '--connect-timeout=25',
    '--timeout=60',
    '--max-tries=5',
    '--retry-wait=3',
    '--summary-interval=2',
    '--console-log-level=notice',
    '--allow-overwrite=true',
    '--auto-file-renaming=false',
  ];
  if (isBt) {
    args.push(
      '--seed-time=0',
      '--bt-detach-seed-only=true',
      '--bt-stop-timeout=1200',
      '--enable-dht=true',
      '--enable-dht6=true',
      `--dht-file-path=${path.join(WORK_DIR, 'dht.dat')}`,
      `--dht-file-path6=${path.join(WORK_DIR, 'dht6.dat')}`,
      '--dht-entry-point=dht.transmissionbt.com:6881',
      '--dht-entry-point6=dht.transmissionbt.com:6881',
      '--bt-enable-lpd=true',
      '--enable-peer-exchange=true',
      '--listen-port=6881-6999',
      '--dht-listen-port=6881-6999',
      '--bt-max-peers=120',
      '--bt-request-peer-speed-limit=256K',
      '--bt-tracker-connect-timeout=10',
      '--bt-tracker-timeout=15'
    );
    if (task.sourceType === 'magnet') {
      const trackers = await loadEffectiveMagnetTrackers();
      args.push(`--bt-tracker=${trackers}`);
    }
  } else {
    args.push(
      '--max-connection-per-server=16',
      '--split=16',
      '--min-split-size=2M',
      '--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    );
  }
  args.push(sourceUrl);

  const cmd = HAS_STDBUF ? 'stdbuf' : 'aria2c';
  const cmdArgs = HAS_STDBUF ? ['-oL', '-eL', 'aria2c', ...args] : args;
  const child = spawn(cmd, cmdArgs, { stdio: ['ignore', 'pipe', 'pipe'] });

  const onAbort = () => child.kill('SIGTERM');
  abortCtrl.signal.addEventListener('abort', onAbort, { once: true });

  let ariaTotalBytes = 0;
  let ariaDoneBytes = 0;
  let ariaSpeedBps = 0;
  let ariaConnections = 0;
  let ariaSeeders = 0;
  let isMetadataLine = false;

  const parseAriaChunk = (chunkText) => {
    const lines = chunkText.split(/[\r\n]+/);
    for (const line of lines) {
      if (!line.trim()) continue;
      if (/\[METADATA\]/i.test(line)) {
        isMetadataLine = true;
      }
      const cnMatch = /\bCN:(\d+)/i.exec(line);
      if (cnMatch) ariaConnections = Number(cnMatch[1] || 0);
      const sdMatch = /\bSD:(\d+)/i.exec(line);
      if (sdMatch) ariaSeeders = Number(sdMatch[1] || 0);

      const m =
        /([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB)\s*\/\s*([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB).*?DL:\s*([\d.]+)\s*(B|KiB|MiB|GiB|KB|MB|GB)/i.exec(
          line
        );
      if (m) {
        const done = parseAria2Bytes(m[1], m[2]);
        const tot = parseAria2Bytes(m[3], m[4]);
        const spd = parseAria2Bytes(m[5], m[6]);
        // Avoid recording tiny 16KiB metadata size as real payload total if payload hasn't started
        if (!(isMetadataLine && tot > 0 && tot < 512 * 1024 && ariaDoneBytes === 0)) {
          ariaDoneBytes = done;
          ariaTotalBytes = tot;
          ariaSpeedBps = spd;
          if (tot >= 512 * 1024) isMetadataLine = false;
        }
      }
    }
  };

  child.stdout.on('data', (d) => parseAriaChunk(d.toString()));

  let lastReport = Date.now();
  let lastDiskBytes = 0;
  let lastProgressBytes = 0;
  let lastProgressAt = Date.now();
  const checkTimer = setInterval(async () => {
    try {
      const files = await collectFiles(taskDir);
      const diskBytes = files.reduce((s, f) => s + f.size, 0);
      const downloadedBytes = Math.max(diskBytes, ariaDoneBytes);
      const totalBytes = Math.max(ariaTotalBytes, downloadedBytes);
      if (downloadedBytes > lastProgressBytes) {
        lastProgressBytes = downloadedBytes;
        lastProgressAt = Date.now();
      } else if (Date.now() - lastProgressAt >= STALL_TIMEOUT_MS) {
        abortCtrl.abort(
          new Error(`下载长时间无实质进展（超过 ${Math.round(STALL_TIMEOUT_MS / 60000)} 分钟无字节增长），已自动终止`)
        );
        return;
      }
      if (enforceQuota && (task.maxAllowedBytes <= 0 || totalBytes > task.maxAllowedBytes)) {
        abortCtrl.abort(new Error('Downloaded size exceeded allowed quota'));
        return;
      }
      const now = Date.now();
      if (now - lastReport >= 2000) {
        const elapsedSec = Math.max(0.2, (now - lastReport) / 1000);
        const fallbackSpeed = Math.round(Math.max(0, diskBytes - lastDiskBytes) / elapsedSec);
        const speedBps = ariaSpeedBps || fallbackSpeed;
        lastDiskBytes = diskBytes;
        lastReport = now;

        let phaseDetail = '直链高速拉取中';
        if (isBt) {
          if (totalBytes <= 0 && downloadedBytes <= 0) {
            phaseDetail =
              ariaConnections > 0 || ariaSeeders > 0
                ? `正在解析磁力元数据（连接 ${ariaConnections} · 做种 ${ariaSeeders}）`
                : '正在通过 DHT/Tracker 寻找做种节点...';
          } else {
            phaseDetail =
              ariaConnections > 0 || ariaSeeders > 0
                ? `BT 拉取中（连接 ${ariaConnections} · 做种 ${ariaSeeders}）`
                : 'BT 分片拉取中';
          }
        } else if (totalBytes <= 0 && downloadedBytes <= 0) {
          phaseDetail = '正在向源站发起下载连接...';
        }

        const prog = await apiPost(`/api/agent/tasks/${task.id}/progress`, {
          status: 'downloading',
          phaseDetail,
          fileName: files[0]?.relativePath || '',
          totalBytes,
          downloadedBytes,
          speedBps,
        });
        if (prog.cancelled) abortCtrl.abort(new Error('Cancelled by user'));
      }
    } catch {}
  }, 2000);

  await new Promise((resolve, reject) => {
    let stderr = '';
    child.stderr.on('data', (d) => {
      const s = d.toString();
      stderr += s;
      parseAriaChunk(s);
    });
    child.on('exit', (code) => {
      clearInterval(checkTimer);
      abortCtrl.signal.removeEventListener('abort', onAbort);
      if (abortCtrl.signal.aborted) {
        return reject(abortCtrl.signal.reason || new Error('Aborted'));
      }
      if (code !== 0) {
        return reject(new Error(`aria2c exited with code ${code}: ${stderr.slice(-240)}`));
      }
      resolve();
    });
  });
}

async function downloadWithNodeFetch(task, taskDir, abortCtrl) {
  const enforceQuota = task.storageTarget !== 'node';
  if (enforceQuota && task.maxAllowedBytes <= 0) {
    throw new Error('Remaining quota is 0 bytes');
  }
  const { res, finalUrl } = await fetchWithSafeRedirects(task.sourceUrl, abortCtrl.signal);
  if (!res.ok || !res.body) {
    throw new Error(`HTTP ${res.status} downloading source`);
  }

  const totalBytes = Number(res.headers.get('content-length') || 0);
  if (enforceQuota && (task.maxAllowedBytes <= 0 || totalBytes > task.maxAllowedBytes)) {
    throw new Error(`File size (${totalBytes}) exceeds remaining quota (${task.maxAllowedBytes})`);
  }

  let fileName = 'download.bin';
  const cd = res.headers.get('content-disposition') || '';
  const mUtf = /filename\*=UTF-8''([^;]+)/i.exec(cd);
  const mBasic = /filename="?([^";]+)"?/i.exec(cd);
  if (mUtf) fileName = decodeURIComponent(mUtf[1]);
  else if (mBasic) fileName = mBasic[1];
  else {
    const pathname = new URL(finalUrl).pathname;
    const base = path.basename(pathname);
    if (base) fileName = decodeURIComponent(base);
  }
  fileName = fileName.replace(/[\\/]/g, '_');

  const outPath = path.join(taskDir, fileName);
  const writer = createWriteStream(outPath);
  const reader = res.body.getReader();

  let downloadedBytes = 0;
  let lastBytes = 0;
  let lastReport = Date.now();
  let lastDataAt = Date.now();
  let stallCheckBusy = false;

  const watchdog = setInterval(async () => {
    if (stallCheckBusy || abortCtrl.signal.aborted) return;
    const now = Date.now();
    if (now - lastDataAt >= FETCH_READ_TIMEOUT_MS) {
      abortCtrl.abort(new Error(`下载连接超时（超过 ${Math.round(FETCH_READ_TIMEOUT_MS / 1000)} 秒未收到数据）`));
      return;
    }
    if (now - lastReport >= 4000) {
      stallCheckBusy = true;
      try {
        lastReport = now;
        const prog = await apiPost(`/api/agent/tasks/${task.id}/progress`, {
          status: 'downloading',
          phaseDetail: downloadedBytes > 0 ? '节点拉取中' : '正在连接源站',
          fileName,
          totalBytes: Math.max(totalBytes, downloadedBytes),
          downloadedBytes,
          speedBps: 0,
        });
        if (prog.cancelled) {
          abortCtrl.abort(new Error('Cancelled by user'));
        }
      } catch {
      } finally {
        stallCheckBusy = false;
      }
    }
  }, 4000);

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      lastDataAt = Date.now();
      downloadedBytes += value.byteLength;
      if (enforceQuota && (task.maxAllowedBytes <= 0 || downloadedBytes > task.maxAllowedBytes)) {
        throw new Error('File exceeded allowed quota during transfer');
      }
      if (!writer.write(value)) {
        await new Promise((r) => writer.once('drain', r));
      }
      const now = Date.now();
      if (now - lastReport >= 2000) {
        const elapsedSec = Math.max(0.1, (now - lastReport) / 1000);
        const speedBps = Math.round((downloadedBytes - lastBytes) / elapsedSec);
        lastBytes = downloadedBytes;
        lastReport = now;
        const prog = await apiPost(`/api/agent/tasks/${task.id}/progress`, {
          status: 'downloading',
          phaseDetail: '节点拉取中',
          fileName,
          totalBytes: Math.max(totalBytes, downloadedBytes),
          downloadedBytes,
          speedBps,
        });
        if (prog.cancelled) throw new Error('Cancelled by user');
      }
    }
  } finally {
    clearInterval(watchdog);
    writer.end();
    await new Promise((r) => writer.on('finish', r));
  }
}

async function uploadFileParts(task, fileItem, instruction, totalTaskBytes, uploadedAcc) {
  if (instruction.mode === 'single') {
    const res = await fetch(instruction.putUrl, {
      method: 'PUT',
      headers: { 'Content-Length': String(fileItem.size) },
      body: Readable.toWeb(createReadStream(fileItem.fullPath)),
      duplex: 'half',
    });
    if (!res.ok) throw new Error(`Single PUT failed (${res.status})`);
    uploadedAcc.bytes += fileItem.size;
    await apiPost(`/api/agent/tasks/${task.id}/progress`, {
      status: 'uploading',
      phaseDetail: `正在上传 ${fileItem.relativePath}`,
      totalBytes: totalTaskBytes,
      downloadedBytes: totalTaskBytes,
      uploadedBytes: uploadedAcc.bytes,
    });
    return { key: instruction.key };
  }

  // Multipart upload with on-demand part URL signing
  const partUrlMap = new Map(instruction.partUrls.map((p) => [p.partNumber, p.url]));
  const completedParts = [];
  const totalParts = instruction.totalParts;
  const partSize = instruction.partSize;

  for (let startPn = 1; startPn <= totalParts; startPn += 3) {
    const batchStartTs = Date.now();
    let batchBytes = 0;
    const batch = [];
    for (let p = startPn; p < startPn + 3 && p <= totalParts; p++) {
      batch.push(p);
    }
    const missing = batch.filter((p) => !partUrlMap.has(p));
    if (missing.length > 0) {
      const extra = await apiPost(`/api/agent/tasks/${task.id}/sign-parts`, {
        key: instruction.key,
        uploadId: instruction.uploadId,
        partNumbers: missing,
      });
      for (const item of extra.partUrls) partUrlMap.set(item.partNumber, item.url);
    }

    await Promise.all(
      batch.map(async (partNumber) => {
        const start = (partNumber - 1) * partSize;
        const end = Math.min(fileItem.size, start + partSize) - 1;
        const partLen = end - start + 1;
        const putRes = await fetch(partUrlMap.get(partNumber), {
          method: 'PUT',
          headers: { 'Content-Length': String(partLen) },
          body: Readable.toWeb(createReadStream(fileItem.fullPath, { start, end })),
          duplex: 'half',
        });
        if (!putRes.ok) {
          throw new Error(`UploadPart #${partNumber} failed (${putRes.status})`);
        }
        const etag = (putRes.headers.get('etag') || '').replace(/"/g, '');
        completedParts.push({ partNumber, etag });
        uploadedAcc.bytes += partLen;
        batchBytes += partLen;
      })
    );

    const elapsedSec = Math.max(0.2, (Date.now() - batchStartTs) / 1000);
    const prog = await apiPost(`/api/agent/tasks/${task.id}/progress`, {
      status: 'uploading',
      phaseDetail: `分片转存至 R2 (${completedParts.length}/${totalParts})`,
      totalBytes: totalTaskBytes,
      downloadedBytes: totalTaskBytes,
      uploadedBytes: uploadedAcc.bytes,
      speedBps: Math.round(batchBytes / elapsedSec),
    });
    if (prog.cancelled) throw new Error('Cancelled by user');
  }

  return { key: instruction.key, uploadId: instruction.uploadId, parts: completedParts };
}

async function runTask(task) {
  const taskDir = path.join(TMP_DIR, task.id);
  const abortCtrl = new AbortController();
  activeTasks.set(task.id, abortCtrl);

  try {
    await fs.mkdir(taskDir, { recursive: true });
    console.log(`[task:${task.id}] Start ${task.sourceType}: ${task.sourceUrl} (target=${task.storageTarget || 'r2'})`);

    if (task.sourceType === 'torrent') {
      if (!HAS_ARIA2) throw new Error('aria2c is not installed on this node for .torrent downloads');
      if (!allowBt) throw new Error('BT/Torrent is disabled by node policy');
      if (!task.torrentBase64) throw new Error('Missing torrent payload');
      const torrentPath = path.join(taskDir, '.kzb-source.torrent');
      await fs.writeFile(torrentPath, Buffer.from(task.torrentBase64, 'base64'));
      await downloadWithAria2(task, taskDir, abortCtrl, torrentPath);
    } else if (task.sourceType === 'magnet') {
      if (!HAS_ARIA2) throw new Error('aria2c is not installed on this node for Magnet/BT');
      if (!allowBt) throw new Error('BT/Magnet is disabled by node policy');
      await downloadWithAria2(task, taskDir, abortCtrl);
    } else if (HAS_ARIA2) {
      const safeUrl = await resolveSafeHttpUrlForAria2(task.sourceUrl, abortCtrl.signal);
      await downloadWithAria2(task, taskDir, abortCtrl, safeUrl);
    } else {
      await downloadWithNodeFetch(task, taskDir, abortCtrl);
    }

    const localFiles = await collectFiles(taskDir);
    if (!localFiles.length) throw new Error('No files downloaded');

    const totalTaskBytes = localFiles.reduce((s, f) => s + f.size, 0);

    if (task.storageTarget === 'node') {
      const cleanTargetDir = sanitizeRelPath(task.targetDir || '');
      for (const f of localFiles) {
        const destRel = cleanTargetDir ? `${cleanTargetDir}/${f.relativePath}` : f.relativePath;
        const { fullPath } = resolveSafeDrivePath(destRel);
        await moveFileToDrive(f.fullPath, fullPath);
      }
      cachedDriveUsedBytes = await computeDriveUsedBytes();
      const firstRel = sanitizeRelPath(localFiles[0].relativePath);
      const displayName =
        localFiles.length === 1
          ? path.basename(firstRel)
          : `${firstRel.split('/')[0]} (${localFiles.length} 个文件)`;
      await apiPost(`/api/agent/tasks/${task.id}/complete`, {
        storageTarget: 'node',
        fileName: displayName,
        totalBytes: totalTaskBytes,
        driveUsedBytes: cachedDriveUsedBytes,
      });
      console.log(`[task:${task.id}] Saved directly to local drive (${totalTaskBytes} bytes)`);
      return;
    }

    const initRes = await apiPost(`/api/agent/tasks/${task.id}/init-upload`, {
      files: localFiles.map((f) => ({ relativePath: f.relativePath, size: f.size })),
    });

    const uploadedAcc = { bytes: 0 };
    const completedFiles = [];
    for (const inst of initRes.files) {
      const local = localFiles.find((f) => f.relativePath === inst.relativePath);
      if (!local) throw new Error(`Missing local file for ${inst.relativePath}`);
      completedFiles.push(await uploadFileParts(task, local, inst, totalTaskBytes, uploadedAcc));
    }

    await apiPost(`/api/agent/tasks/${task.id}/complete`, { completedFiles });
    console.log(`[task:${task.id}] Completed & uploaded to R2 (${totalTaskBytes} bytes)`);
  } catch (err) {
    console.error(`[task:${task.id}] Failed:`, err.message);
    await apiPost(`/api/agent/tasks/${task.id}/fail`, { errorMessage: err.message }).catch(() => {});
  } finally {
    activeTasks.delete(task.id);
    if (existsSync(taskDir)) {
      await fs.rm(taskDir, { recursive: true, force: true }).catch(() => {});
    }
    if (activeTasks.size < maxConcurrency) {
      scheduleNextPoll(150);
    }
  }
}

let pollTimer = null;
let pollInFlight = false;
let pollRetryNeeded = false;

function scheduleNextPoll(delayMs) {
  const wait =
    typeof delayMs === 'number'
      ? Math.max(0, delayMs)
      : probeWs && probeWs.readyState === 1
        ? POLL_FALLBACK_WS_MS
        : POLL_FALLBACK_OFFLINE_MS;
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = setTimeout(() => {
    void pollLoop();
  }, wait);
}

async function pollLoop() {
  if (pollInFlight) {
    pollRetryNeeded = true;
    return;
  }
  pollInFlight = true;
  let claimedTask = false;
  try {
    if (activeTasks.size < maxConcurrency) {
      const res = await apiPost('/api/agent/poll', {
        activeTaskIds: Array.from(activeTasks.keys()),
      });
      if (res.task) {
        claimedTask = true;
        runTask(res.task);
      }
    }
  } catch (err) {
    console.warn('[poll]', err.message);
  } finally {
    pollInFlight = false;
    if (pollRetryNeeded || (claimedTask && activeTasks.size < maxConcurrency)) {
      pollRetryNeeded = false;
      scheduleNextPoll(200);
    } else {
      scheduleNextPoll();
    }
  }
}

console.log(`[agent] FlashBox Agent v${AGENT_VERSION} starting (aria2c=${HAS_ARIA2}, drive=${driveEnabled})`);
await fs.mkdir(TMP_DIR, { recursive: true });
if (driveEnabled) {
  await fs.mkdir(DRIVE_DIR, { recursive: true });
  await cleanupOrphanDriveUploads(DRIVE_DIR);
}
await sendHeartbeat();
await syncDriveServices();
loadEffectiveMagnetTrackers().catch(() => {});
setInterval(sampleSystemMetrics, 1000);
connectProbeWs();
scheduleProbePush();
setInterval(sendHeartbeat, HEARTBEAT_INTERVAL_MS);
scheduleNextPoll(200);
setInterval(() => {
  if (driveEnabled) cleanupOrphanDriveUploads(DRIVE_DIR).catch(() => {});
}, 3600_000);
