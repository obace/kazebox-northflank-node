#!/usr/bin/env node
/**
 * Northflank Container Wrapper for KazeBox Public Node Agent.
 * - Exposes HTTP /healthz & /readyz on PORT (default 8080) for Northflank probes.
 * - Cleans orphaned temp download caches on container boot.
 * - Optionally syncs latest /agent.mjs from API_URL on startup, with bundled fallback.
 * - Manages child agent lifecycle with graceful SIGTERM forwarding and restart backoff.
 */

import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const API_URL = (process.env.API_URL || '').trim().replace(/\/+$/, '');
const NODE_ID = (process.env.NODE_ID || '').trim();
const NODE_TOKEN = (process.env.NODE_TOKEN || '').trim();
const WORK_DIR = process.env.WORK_DIR || '/data';
const TMP_DIR = path.join(WORK_DIR, 'tmp');
const PORT = Number(process.env.PORT || process.env.HEALTH_PORT || 8080);
const DISABLE_HEALTH_SERVER = process.env.DISABLE_HEALTH_SERVER === '1';
const AUTO_UPDATE_AGENT = process.env.AUTO_UPDATE_AGENT !== '0';
const BUNDLED_AGENT = '/app/agent.mjs';
const LIVE_AGENT = '/tmp/kazebox-agent-live.mjs';

if (!API_URL || !NODE_ID || !NODE_TOKEN) {
  console.error('[northflank] Missing required env vars: API_URL, NODE_ID, NODE_TOKEN');
  process.exit(1);
}

let agentChild = null;
let agentRunning = false;
let shuttingDown = false;
let restartCount = 0;

async function cleanOrphanTmpDirs() {
  try {
    await fs.mkdir(WORK_DIR, { recursive: true });
    if (existsSync(TMP_DIR)) {
      const entries = await fs.readdir(TMP_DIR, { withFileTypes: true });
      for (const ent of entries) {
        await fs.rm(path.join(TMP_DIR, ent.name), { recursive: true, force: true }).catch(() => {});
      }
    }
    await fs.mkdir(TMP_DIR, { recursive: true });
  } catch (err) {
    console.warn('[northflank] Temp cleanup warning:', err.message);
  }
}

async function resolveAgentEntrypoint() {
  if (!AUTO_UPDATE_AGENT) return BUNDLED_AGENT;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10_000);
    const res = await fetch(`${API_URL}/agent.mjs`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const code = await res.text();
    if (!code.includes('AGENT_VERSION') || !code.includes('KazeBox')) {
      throw new Error('Unexpected agent.mjs payload');
    }
    await fs.writeFile(LIVE_AGENT, code, 'utf8');
    const syntax = spawnSync('node', ['--check', LIVE_AGENT], { stdio: 'pipe' });
    if (syntax.status !== 0) {
      throw new Error(`Syntax check failed: ${syntax.stderr?.toString()}`);
    }
    console.log('[northflank] Synced latest agent.mjs from API_URL');
    return LIVE_AGENT;
  } catch (err) {
    console.warn(`[northflank] Using bundled agent.mjs (${err.message})`);
    return BUNDLED_AGENT;
  }
}

function startHealthServer() {
  if (DISABLE_HEALTH_SERVER) return null;
  const server = http.createServer((req, res) => {
    const pathname = (req.url || '/').split('?')[0];
    if (pathname === '/' || pathname === '/healthz' || pathname === '/readyz') {
      const healthy = pathname === '/readyz' ? agentRunning : !shuttingDown;
      res.writeHead(healthy ? 200 : 503, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: healthy,
          service: 'kazebox-northflank-node',
          nodeId: NODE_ID,
          agentRunning,
          restartCount,
          uptimeSeconds: Math.floor(process.uptime()),
        })
      );
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[northflank] Health probe server listening on 0.0.0.0:${PORT} (/healthz)`);
  });
  return server;
}

async function launchAgentLoop() {
  while (!shuttingDown) {
    await cleanOrphanTmpDirs();
    const entry = await resolveAgentEntrypoint();
    agentRunning = true;

    const exitCode = await new Promise((resolve) => {
      const child = spawn('node', [entry], {
        stdio: 'inherit',
        env: {
          ...process.env,
          WORK_DIR,
          DRIVE_ENABLED: process.env.DRIVE_ENABLED || '0',
        },
      });
      agentChild = child;
      child.on('exit', (code, signal) => {
        agentChild = null;
        agentRunning = false;
        resolve(code ?? (signal ? 1 : 0));
      });
      child.on('error', (err) => {
        console.error('[northflank] Failed to spawn agent:', err.message);
        agentChild = null;
        agentRunning = false;
        resolve(1);
      });
    });

    if (shuttingDown) break;
    restartCount++;
    console.warn(`[northflank] Agent exited (code=${exitCode}), restarting in 3s...`);
    await new Promise((r) => setTimeout(r, 3000));
  }
}

const healthServer = startHealthServer();

function handleShutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[northflank] Received ${sig}, shutting down gracefully...`);
  if (agentChild) {
    try {
      agentChild.kill('SIGTERM');
    } catch {}
    setTimeout(() => {
      if (agentChild) {
        try {
          agentChild.kill('SIGKILL');
        } catch {}
      }
      if (healthServer) healthServer.close();
      process.exit(0);
    }, 5000).unref();
  } else {
    if (healthServer) healthServer.close();
    process.exit(0);
  }
}

process.on('SIGTERM', () => handleShutdown('SIGTERM'));
process.on('SIGINT', () => handleShutdown('SIGINT'));

launchAgentLoop().then(() => {
  if (healthServer) healthServer.close();
  process.exit(0);
});
