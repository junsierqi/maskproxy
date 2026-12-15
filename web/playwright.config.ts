import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

// Test readiness checks must reach the local server, even on proxy-configured hosts.
process.env.NO_PROXY = [process.env.NO_PROXY, '127.0.0.1', 'localhost', '::1']
  .filter(Boolean)
  .join(',');
process.env.no_proxy = process.env.NO_PROXY;

const executable =
  process.env.MASKPROXY_TEST_EXECUTABLE ??
  resolve(
    process.platform === 'win32'
      ? '../build/windows/backend/Debug/maskproxy.exe'
      : '../build/linux/backend/maskproxy',
  );
const runId = process.env.MASKPROXY_TEST_RUN_ID ?? String(Date.now());
process.env.MASKPROXY_TEST_RUN_ID = runId;
const database = resolve(`../build/e2e-${runId}.db`);
const dataDirectory = resolve(`../build/e2e-${runId}-data`);
const pkiDirectory = resolve(dataDirectory, 'openvpn-pki');
process.env.MASKPROXY_TEST_PKI_DIR = pkiDirectory;
const backend = process.env.MASKPROXY_TEST_BACKEND ?? 'python';
process.env.MASKPROXY_TEST_BACKEND = backend;
process.env.MASKPROXY_TEST_NODE_TOKEN = 'isolated-browser-node-token-never-use-in-production';
if (!['cpp', 'python'].includes(backend)) throw new Error('Unknown MASKPROXY_TEST_BACKEND');
const python =
  process.env.MASKPROXY_TEST_PYTHON ??
  resolve(
    process.platform === 'win32'
      ? '../build/manager-venv/Scripts/python.exe'
      : '../build/manager-venv/bin/python',
  );
if (backend === 'python' && !existsSync(resolve(pkiDirectory, 'server.crt'))) {
  const initialized = spawnSync(python, [resolve('../manager/manage.py'), 'init_openvpn_pki'], {
    env: {
      ...process.env,
      MASKPROXY_DATA_DIR: dataDirectory,
      MASKPROXY_DATABASE: database,
      MASKPROXY_OPENVPN_PKI_DIR: pkiDirectory,
      MASKPROXY_SECRET_KEY: 'isolated-browser-test-key-never-use-for-production',
    },
    encoding: 'utf8',
    windowsHide: true,
  });
  if (initialized.status !== 0) throw new Error('Browser PKI setup failed: ' + initialized.stderr);
}
const command =
  backend === 'python'
    ? `"${python}" "${resolve('../manager/manage.py')}" serve --port 18080 --db "${database}"`
    : `"${executable}" --port 18080 --db "${database}"`;

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  retries: 0,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:18080',
    channel:
      process.env.PLAYWRIGHT_CHANNEL ?? (process.platform === 'win32' ? 'msedge' : undefined),
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    viewport: { width: 1440, height: 1000 },
  },
  webServer: {
    stdout: 'pipe',
    stderr: 'pipe',
    command,
    url: 'http://127.0.0.1:18080/api/v1/health',
    reuseExistingServer: false,
    timeout: 30_000,
    env: {
      MASKPROXY_ADMIN_EMAIL: 'e2e-admin@example.com',
      MASKPROXY_ADMIN_PASSWORD: 'isolated e2e admin password',
      MASKPROXY_COOKIE_SECURE: '0',
      MASKPROXY_REGISTRATION: '1',
      MASKPROXY_SECRET_KEY: 'isolated-browser-test-key-never-use-for-production',
      MASKPROXY_NODE_TOKEN: process.env.MASKPROXY_TEST_NODE_TOKEN,
      MASKPROXY_DATA_DIR: dataDirectory,
      MASKPROXY_OPENVPN_PKI_DIR: pkiDirectory,
    },
  },
});
