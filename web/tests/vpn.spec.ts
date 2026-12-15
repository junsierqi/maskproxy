import { expect, test } from '@playwright/test';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

test.skip(
  process.env.MASKPROXY_TEST_BACKEND !== 'python',
  'Requires actual Python certificate service',
);

test('local P256 CSR exports a verified OpenVPN profile without uploading or retaining private key', async ({
  page,
  playwright,
}, testInfo) => {
  // All browser cases share the real server's loopback authentication limit.
  // Let earlier cases' 20/minute bucket expire before this certificate flow;
  // keep production limits and every authentication assertion unchanged.
  test.setTimeout(100_000);
  await new Promise((resolve) => setTimeout(resolve, 61_000));
  const intent = { 'X-Maskproxy-Request': '1' };
  const baseURL = 'http://127.0.0.1:18080';
  const admin = await playwright.request.newContext({ baseURL, extraHTTPHeaders: intent });
  const node = await playwright.request.newContext({
    baseURL,
    extraHTTPHeaders: {
      ...intent,
      Authorization: 'Bearer ' + process.env.MASKPROXY_TEST_NODE_TOKEN,
    },
  });
  const bodies: string[] = [];
  page.on('request', (request) => {
    if (request.postData()) bodies.push(request.postData() ?? '');
  });
  try {
    expect(
      (
        await admin.post('/api/v1/auth/login', {
          data: {
            email: 'e2e-admin@example.com',
            password: 'isolated e2e admin password',
          },
        })
      ).ok(),
    ).toBeTruthy();
    const plan = await (
      await admin.post('/api/v1/admin/plans', {
        data: {
          name: 'Certificate acceptance',
          price_minor: 0,
          quota_bytes: 1024 ** 3,
          duration_days: 30,
          max_devices: 2,
          max_credentials: 3,
          max_proxy_ips: 2,
          rate_limit_kbps: 1024,
        },
      })
    ).json();
    await page.goto('/register');
    await page.getByLabel('邮箱地址').fill('vpn-' + Date.now() + '@example.com');
    await page.getByLabel('密码', { exact: true }).fill('vpn browser test password');
    await page.getByRole('button', { name: '创建账号并登录' }).click();
    await expect(page.getByRole('heading', { name: '账户总览', exact: true })).toBeVisible();
    const order = await (
      await page.request.post('/api/v1/orders', {
        headers: intent,
        data: { plan_id: plan.plan.id, request_id: crypto.randomUUID() },
      })
    ).json();
    expect(
      (await admin.post('/api/v1/admin/orders/' + order.order.id + '/activate')).ok(),
    ).toBeTruthy();
    // A private node-registration fixture exercises the actual control API. Packet proof is the separate native suite.
    const certificate = new X509Certificate(
      await readFile(resolve(process.env.MASKPROXY_TEST_PKI_DIR ?? '', 'server.crt')),
    );
    const firstRequest = crypto.randomUUID().replaceAll('-', '');
    const metadata = {
      instance_id: 'b'.repeat(32),
      fingerprint: certificate.fingerprint256.replaceAll(':', '').toLowerCase(),
      endpoint: 'vpn.example.com:1194',
      protocol: 'udp',
      server_address: '10.78.0.1/24',
      dns: '1.1.1.1',
      sessions: [],
      settlements: [],
    };
    expect(
      (
        await node.post('/api/v1/internal/openvpn/sync', {
          data: { ...metadata, request_id: firstRequest },
        })
      ).ok(),
    ).toBeTruthy();
    expect(
      (
        await node.post('/api/v1/internal/openvpn/sync', {
          data: {
            ...metadata,
            request_id: crypto.randomUUID().replaceAll('-', ''),
            applied_request_id: firstRequest,
          },
        })
      ).ok(),
    ).toBeTruthy();
    await page.goto('/console/devices');
    await page.getByLabel('设备名称', { exact: true }).fill('My laptop');
    await page.getByRole('button', { name: '添加设备', exact: true }).click();
    await expect(page.getByText('My laptop', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: '配置 My laptop', exact: true }).click();
    await page.getByRole('button', { name: '生成 OpenVPN 配置', exact: true }).click();
    await expect(page.getByRole('button', { name: '下载 .ovpn 配置', exact: true })).toBeVisible();
    const downloadEvent = page.waitForEvent('download');
    await page.getByRole('button', { name: '下载 .ovpn 配置', exact: true }).click();
    const download = await downloadEvent;
    const output = testInfo.outputPath(download.suggestedFilename());
    await download.saveAs(output);
    const configuration = await readFile(output, 'utf8');
    expect(configuration).toContain('remote vpn.example.com 1194');
    expect(configuration).toContain('proto udp');
    expect(configuration).toContain('remote-cert-tls server');
    expect(configuration).not.toMatch(/REPLACE|PLACEHOLDER|WireGuard/);
    function section(name: string): string {
      const value = configuration.split('<' + name + '>\n')[1]?.split('</' + name + '>')[0];
      if (!value) throw new Error('Missing OpenVPN profile section: ' + name);
      return value;
    }
    const privatePem = section('key');
    const privateKey = createPrivateKey(privatePem);
    const publicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    const clientCertificate = new X509Certificate(section('cert'));
    const ca = new X509Certificate(section('ca'));
    expect(clientCertificate.verify(ca.publicKey)).toBe(true);
    expect(clientCertificate.publicKey.export({ type: 'spki', format: 'der' })).toEqual(publicKey);
    expect(privateKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1');
    expect(bodies.some((body) => body.includes('BEGIN CERTIFICATE REQUEST'))).toBe(true);
    expect(
      bodies.every((body) => !body.includes('PRIVATE KEY') && !body.includes(privatePem)),
    ).toBe(true);
    const resource = (await (await page.request.get('/api/v1/devices')).json()).items.find(
      (item: { name: string }) => item.name === 'My laptop',
    );
    expect(clientCertificate.subject).toContain(resource.id);
    expect(
      (await (await page.request.get('/api/v1/devices/' + resource.id + '/openvpn')).json()).serial,
    ).toBe(resource.vpn.serial);
    await page.screenshot({ path: testInfo.outputPath('devices-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({ path: testInfo.outputPath('devices-mobile.png'), fullPage: true });
    await page.getByRole('button', { name: '关闭并清除本地密钥', exact: true }).click();
    await expect(page.getByRole('button', { name: '下载 .ovpn 配置', exact: true })).toHaveCount(0);
    await expect(page.getByRole('textbox', { name: 'OpenVPN 配置内容' })).toHaveCount(0);
    expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain('PRIVATE KEY');
    await page.reload();
    await expect(page.getByText('My laptop', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: '下载 .ovpn 配置', exact: true })).toHaveCount(0);
  } finally {
    await admin.dispose();
    await node.dispose();
  }
});
