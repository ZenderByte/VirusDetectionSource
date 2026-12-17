import 'dotenv/config';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(express.json({ limit: '5mb' }));
app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
  if (err && typeof err === 'object' && 'type' in err && err.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'Invalid JSON request body.' });
    return;
  }
  next(err);
});

function requireSameOriginClient(req: Request, res: Response, next: NextFunction): void {
  const clientHeader = req.get('x-zenderbyte-client');
  if (clientHeader !== '1') {
    res.status(403).json({ error: 'Missing required client request header.' });
    return;
  }

  const origin = req.get('origin');
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const forwardedHost = req.get('x-forwarded-host')?.split(',')[0]?.trim().toLowerCase();
      const host = req.get('host')?.trim().toLowerCase();
      const matches =
        (forwardedHost && originHost === forwardedHost) ||
        (host && originHost === host);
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

app.get('/api/system/snapshot', async (_req: Request, res: Response) => {
  try {
    const snapshot = await collectSystemSnapshot();
    res.json(snapshot);
  } catch {
    res.status(500).json({ error: 'Failed to inspect the host tasklist and services.' });
  }
});

app.post('/api/system/kill', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { pid?: unknown };
  const result = await forceKillProcess(body.pid);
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
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/system/launch-tool', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { toolId?: unknown };
  const result = await launchWindowsTool(body.toolId);
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/ollama/models', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as { baseUrl?: unknown };
  try {
    const result = await fetchOllamaModels(body.baseUrl);
    res.json(result);
  } catch (err) {
    if (err instanceof OllamaProxyError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Unexpected error while loading Ollama models.' });
  }
});

app.post('/api/ollama/scan', requireSameOriginClient, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as {
    baseUrl?: unknown;
    model?: unknown;
    messages?: unknown;
  };
  try {
    const result = await runOllamaScanBatch({
      baseUrl: body.baseUrl,
      model: body.model,
      messages: body.messages,
    });
    res.json(result);
  } catch (err) {
    if (err instanceof OllamaProxyError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Unexpected error while scanning with Ollama.' });
  }
});

app.get('/api/legal', async (_req: Request, res: Response) => {
  try {
    const notice = await fs.readFile(path.join(__dirname, 'NOTICE'), 'utf8');
    res.json({ notice, licenseName: 'Apache License 2.0' });
  } catch {
    res.status(404).json({ error: 'Notice file not found.' });
  }
});

async function startServer(): Promise<void> {
  if (!IS_PRODUCTION) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ZENDERBYTE Virus Detection listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
