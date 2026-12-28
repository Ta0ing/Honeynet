import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { preview } from 'vite';

const cwd = new URL('../../', import.meta.url);
const output = process.env.CONSOLE_SCREENSHOTS || 'output/operations';
const env = { ...process.env, PLAYWRIGHT_MODULE: import.meta.resolve('playwright-core'), CONSOLE_SCREENSHOTS: output };
async function run(bin, args, extra = {}) {
  const proc = spawn(bin, args, { cwd, stdio: 'inherit', env: { ...env, ...extra } });
  const [status, signal] = await once(proc, 'exit');
  if (status !== 0) throw new Error(`${bin} ${args.join(' ')} failed (${signal || status})`);
}

await run('go', ['test', '-count=1', '-tags', 'operations_integration', './internal/httpapi', '-run', '^Test(Operations|Interaction)Browser$'], { GIN_MODE: 'release' });

await run(process.execPath, ['web/scripts/smoke-intel.mjs'], { CONSOLE_SCREENSHOTS: join(output, 'fixtures', 'intel') });

// Run isolated browser fixtures against the very same production bundle.
// Do not inherit the development API proxy.
const server = await preview({ configFile: false, preview: { host: '127.0.0.1', port: 0, strictPort: true } });
try {
  const base = 'http://127.0.0.1:' + server.httpServer.address().port;
  for (const name of ['console-iteration', 'interaction', 'alert-evidence', 'alert-context', 'event-insights', 'source-activity', 'screen', 'node-focus', 'node-assets', 'pi-briefing', 'followups', 'incidents', 'coverage-scopes', 'asset-markers', 'soar', 'steering', 'v030-evolution', 'wave14', 'web-studio']) {
    console.log('Testing ' + name);
    await run(process.execPath, ['scripts/smoke-' + name + '.mjs'], {
      CONSOLE_URL: base,
      CONSOLE_SCREENSHOTS: join(output, 'fixtures', name),
    });
  }
} finally {
  await server.close();
}
