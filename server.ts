import 'dotenv/config';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import fs from 'node:fs/promises';
import type { Server } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ViteDevServer } from 'vite';
import { fetchOllamaModels, OllamaProxyError, runOllamaScanBatch } from './server/ollamaProxy.ts';
import {
  collectSystemSnapshot,
  forceKillProcess,
  launchWindowsTool,
  openProcessPath,
} from './server/systemService.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const SERVER_REQUEST_TIMEOUT_MS = 540_000;

let cachedNotice: string | null = null;

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(express.json({ limit: '1mb' }));
app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
  if (err && typeof err === 'object' && 'type' in err && err.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'Invalid JSON request body.' });
    return;
  }
  if (err && typeof err === 'object' && 'type' in err && err.type === 'entity.too.large') {
    res.status(413).json({ error: 'Request payload is too large. Lower the batch size in Settings.' });
    return;
  }
  next(err);
});

function normalizeHostHeader(rawHost: string | undefined, protocol: string): string {
  if (!rawHost) return '';
  const cleaned = rawHost.split(',')[0]?.trim().toLowerCase() ?? '';
  if (!cleaned) return '';
  if (protocol === 'http:' && cleaned.endsWith(':80')) {
    return cleaned.slice(0, -3);
  }
  if (protocol === 'https:' && cleaned.endsWith(':443')) {
    return cleaned.slice(0, -4);
  }
  return cleaned;
}

function requireSameOriginClient(req: Request, res: Response, next: NextFunction): void {
  const clientHeader = req.get('x-zenderbyte-client');
  if (clientHeader !== '1') {
    res.status(403).json({ error: 'Missing required client request header.' });
    return;
  }

  const origin = req.get('origin');
  if (origin) {
    try {
      const originUrl = new URL(origin);
      const originHost = normalizeHostHeader(originUrl.host, originUrl.protocol);
      const forwardedHost = normalizeHostHeader(req.get('x-forwarded-host'), originUrl.protocol);
      const host = normalizeHostHeader(req.get('host'), originUrl.protocol);
      const matches =
        (forwardedHost.length > 0 && originHost === forwardedHost) ||
        (host.length > 0 && originHost === host);
      if (!matches) {
        res.status(403).json({ error: 'Cross-origin request rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Invalid Origin header.' });
      return;
    }
  }

  next();
}

function bindResponseAbort(res: Response): { controller: AbortController; detach: () => void } {
  const controller = new AbortController();
  const onClose = () => {
    if (!res.writableEnded) {
      controller.abort();
    }
  };
  res.on('close', onClose);
  return {
    controller,
    detach: () => {
      res.off('close', onClose);
    },
  };
}

app.get('/api/system/snapshot', async (_req: Request, res: Response) => {
  try {
    const snapshot = await collectSystemSnapshot();
    if (!res.writableEnded) {
      res.json(snapshot);
    }
  } catch {
    if (!res.writableEnded) {
      res.status(500).json({ error: 'Failed to inspect the host tasklist and services.' });
    }
  }
});

app.post('/api/system/kill', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { pid?: unknown };
  const result = await forceKillProcess(body.pid);
  if (res.writableEnded) return;
  if (!result.ok) {
    const status = /permission|access denied/i.test(result.message) ? 403 : 400;
    res.status(status).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/system/open-path', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { path?: unknown };
  const result = await openProcessPath(body.path);
  if (res.writableEnded) return;
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/system/launch-tool', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { toolId?: unknown };
  const result = await launchWindowsTool(body.toolId);
  if (res.writableEnded) return;
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/ollama/models', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { baseUrl?: unknown };
  const { controller, detach } = bindResponseAbort(res);
  try {
    const result = await fetchOllamaModels(body.baseUrl, controller.signal);
    if (!controller.signal.aborted && !res.headersSent) {
      res.json(result);
    }
  } catch (err) {
    if (controller.signal.aborted || res.headersSent) return;
    if (err instanceof OllamaProxyError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Unexpected error while loading Ollama models.' });
  } finally {
    detach();
  }
});

app.post('/api/ollama/scan', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as {
    baseUrl?: unknown;
    model?: unknown;
    messages?: unknown;
  };
  const { controller, detach } = bindResponseAbort(res);
  try {
    const result = await runOllamaScanBatch({
      baseUrl: body.baseUrl,
      model: body.model,
      messages: body.messages,
      signal: controller.signal,
    });
    if (!controller.signal.aborted && !res.headersSent) {
      res.json(result);
    }
  } catch (err) {
    if (controller.signal.aborted || res.headersSent) return;
    if (err instanceof OllamaProxyError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Unexpected error while scanning with Ollama.' });
  } finally {
    detach();
  }
});

app.get('/api/legal', async (_req: Request, res: Response) => {
  try {
    if (cachedNotice === null) {
      cachedNotice = await fs.readFile(path.join(__dirname, 'NOTICE'), 'utf8');
    }
    res.json({ notice: cachedNotice, licenseName: 'Apache License 2.0' });
  } catch {
    res.status(404).json({ error: 'Notice file not found.' });
  }
});

async function startServer(): Promise<void> {
  let vite: ViteDevServer | null = null;
  if (!IS_PRODUCTION) {
    const { createServer: createViteServer } = await import('vite');
    vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.use((_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server: Server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`ZENDERBYTE Virus Detection listening on http://localhost:${PORT}`);
  });
  server.requestTimeout = SERVER_REQUEST_TIMEOUT_MS;

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}, shutting down...`);
    const forceExit = setTimeout(() => process.exit(1), 5_000);
    forceExit.unref();
    server.close(async () => {
      if (vite) {
        await vite.close().catch(() => {});
      }
      clearTimeout(forceExit);
      process.exit(0);
    });
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
