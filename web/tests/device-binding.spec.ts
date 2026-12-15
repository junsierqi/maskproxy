import { expect, test, type APIRequestContext } from '@playwright/test';
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  sign,
  X509Certificate,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

test.skip(process.env.MASKPROXY_TEST_BACKEND !== 'python', 'Requires real Django device service');

test('owner binding controls use real signatures and APIs; node withdrawal is an explicit fixture', async ({
  page,
  playwright,
}, testInfo) => {
  // May wait one real auth bucket when earlier serial browser cases used it.
  test.setTimeout(160_000);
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
  const foreign = await playwright.request.newContext({ baseURL, extraHTTPHeaders: intent });
  const owner = page.request;
  const mutations: { path: string; data: Record<string, unknown> }[] = [];
  let bindingReads = 0;
  page.on('request', (request) => {
    if (request.method() === 'GET' && /\/devices\/[a-f0-9]{32}\/binding$/.test(request.url()))
      bindingReads++;
    if (request.method() === 'POST' && /\/binding\/|\/openvpn\/revoke$/.test(request.url())) {
      mutations.push({
        path: request.url(),
        data: request.postDataJSON() as Record<string, unknown>,
      });
    }
  });
  async function json(context: APIRequestContext, path: string, data?: unknown) {
    let response =
      data === undefined
        ? await context.get('/api/v1' + path)
        : await context.post('/api/v1' + path, { headers: intent, data });
    if (response.status() === 429 && ['/auth/login', '/auth/register'].includes(path)) {
      // The actual shared loopback20/minute cap rejects before any auth write.
      // Wait a full bucket, then repeat that explicit fixture operation once;
      // keep all production limits and assertions unchanged.
      await new Promise((resolve) => setTimeout(resolve, 30_000));
      await new Promise((resolve) => setTimeout(resolve, 31_000));
      response = await context.post('/api/v1' + path, { headers: intent, data });
    }
    expect(response.ok(), path + ': ' + (await response.text())).toBeTruthy();
    return response.json();
  }
  try {
    await json(admin, '/auth/login', {
      email: 'e2e-admin@example.com',
      password: 'isolated e2e admin password',
    });
    const ownerAccount = {
      email: 'binding-' + Date.now() + '@example.com',
      password: 'isolated binding browser password',
    };
    const foreignAccount = {
      email: 'foreign-binding-' + Date.now() + '@example.com',
      password: 'isolated other browser password',
    };
    await json(owner, '/auth/register', ownerAccount);
    await json(owner, '/auth/login', ownerAccount);
    await json(foreign, '/auth/register', foreignAccount);
    await json(foreign, '/auth/login', foreignAccount);
    const { plan } = await json(admin, '/admin/plans', {
      name: 'Owner binding acceptance',
      price_minor: 0,
      quota_bytes: 1024 ** 2,
      duration_days: 30,
      max_devices: 3,
      max_credentials: 3,
      max_proxy_ips: 2,
      rate_limit_kbps: 1024,
    });
    const { order } = await json(owner, '/orders', {
      plan_id: plan.id,
      request_id: crypto.randomUUID(),
    });
    await json(admin, '/admin/orders/' + order.id + '/activate', {});
    const entitlementBefore = (await json(owner, '/me')).user.entitlement;
    const certificate = new X509Certificate(
      await readFile(resolve(process.env.MASKPROXY_TEST_PKI_DIR ?? '', 'server.crt')),
    );
    const metadata = {
      instance_id: crypto.randomUUID().replaceAll('-', ''),
      fingerprint: certificate.fingerprint256.replaceAll(':', '').toLowerCase(),
      endpoint: 'vpn.example.com:1194',
      protocol: 'udp',
      server_address: '10.78.0.1/24',
      dns: '1.1.1.1',
      sessions: [],
      settlements: [],
      mode: 'policy',
    };
    let applied = '';
    async function nodePolicyFixture() {
      // Synthetic trusted node receipt, never a daemon/physical-disconnect claim.
      const requestId = crypto.randomUUID().replaceAll('-', '');
      const result = await json(node, '/internal/openvpn/sync', {
        ...metadata,
        request_id: requestId,
        applied_request_id: applied,
      });
      expect(result.device_auth_version).toBe(1);
      applied = requestId;
    }
    await nodePolicyFixture();
    await nodePolicyFixture();
    const device = await json(owner, '/devices', { name: 'Shared laptop profile' });
    const otherDevice = await json(owner, '/devices', { name: 'Other selected profile' });
    const path = '/devices/' + device.id;
    await page.goto('/console/devices');
    await page.getByRole('button', { name: '配置 Shared laptop profile', exact: true }).click();
    await page.getByRole('button', { name: '生成 OpenVPN 配置', exact: true }).click();
    await expect(page.getByRole('button', { name: '下载 .ovpn 配置', exact: true })).toBeVisible();
    const downloadEvent = page.waitForEvent('download');
    await page.getByRole('button', { name: '下载 .ovpn 配置', exact: true }).click();
    const download = await downloadEvent;
    const output = testInfo.outputPath(download.suggestedFilename());
    await download.saveAs(output);
    const config = await readFile(output, 'utf8');
    const privatePem = config.split('<key>\n')[1]?.split('</key>')[0];
    expect(privatePem).toContain('PRIVATE KEY');
    const profileKey = createPrivateKey(privatePem!);
    const serial = (await json(owner, path + '/openvpn')).serial;
    const a = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const b = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    type Pair = typeof a;
    function fingerprint(pair: Pair) {
      return createHash('sha256')
        .update(pair.publicKey.export({ type: 'spki', format: 'der' }))
        .digest('hex');
    }
    function challengeData(pair: Pair, label = 'Device B') {
      return {
        device_id: device.id,
        serial,
        purpose: 'enroll',
        public_key: pair.publicKey.export({ type: 'spki', format: 'pem' }),
        label,
        platform: 'linux',
        key_protection: 'software',
      };
    }
    async function enroll(pair: Pair, label: string) {
      await nodePolicyFixture();
      const challenge = await json(owner, '/device-auth/challenge', challengeData(pair, label));
      const message = Buffer.from('maskproxy-device-proof-v1\n' + challenge.challenge, 'ascii');
      return json(owner, '/device-auth/enroll', {
        challenge: challenge.challenge,
        profile_signature: sign('sha256', message, profileKey).toString('base64'),
        device_signature: sign('sha256', message, pair.privateKey).toString('base64'),
      });
    }
    const aLabel = 'A <img src=x onerror=window.bindingXss=1>';
    const first = await enroll(a, aLabel);
    const panel = page.getByRole('region', { name: '设备绑定与换机' });
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await expect(panel.getByText('已绑定，离线也保留名额')).toBeVisible();
    await expect(
      panel.getByText('注册设备：' + aLabel + ' · linux', { exact: true }),
    ).toBeVisible();
    await expect(panel.locator('img')).toHaveCount(0);
    await expect(panel.getByText(fingerprint(a), { exact: true })).toBeVisible();
    expect(
      (await json(owner, '/devices')).items.find((item: { id: string }) => item.id === device.id)
        .vpn.online,
    ).toBe(false);
    expect((await foreign.get('/api/v1' + path + '/binding')).status()).toBe(404);
    expect(
      (
        await foreign.post('/api/v1' + path + '/binding/unbind', {
          data: { binding_id: first.binding.id },
        })
      ).status(),
    ).toBe(404);
    expect(
      (
        await owner.post('/api/v1' + path + '/binding/unbind', {
          headers: { 'X-Maskproxy-Request': '' },
          data: { binding_id: first.binding.id },
        })
      ).status(),
    ).toBe(403);

    page.once('dialog', (dialog) => dialog.dismiss());
    await panel.getByRole('button', { name: '解绑设备', exact: true }).click();
    expect(mutations).toHaveLength(0);
    expect((await json(owner, path + '/binding')).binding.id).toBe(first.binding.id);
    page.once('dialog', (dialog) => dialog.accept());
    await panel.getByRole('button', { name: '解绑设备', exact: true }).click();
    await expect(panel.getByText('正在确认旧连接撤权', { exact: true })).toBeVisible();
    await expect(panel.getByRole('button', { name: '确认目标设备' })).toHaveCount(0);
    expect((await json(owner, path + '/openvpn')).serial).toBe(serial);
    // Observe the real30second poll bound, including actual HTTP calls. The
    // injected clock's timer drain stalled in this Edge environment.
    await expect(panel.getByText(/自动刷新已结束/)).toBeVisible({ timeout: 35_000 });
    const requestsBefore = mutations.length;
    const readsBefore = bindingReads;
    await page.waitForTimeout(1100);
    expect(mutations).toHaveLength(requestsBefore);
    expect(bindingReads).toBe(readsBefore);
    // Two real policy HTTP calls explicitly simulate the old-address applied fence.
    await nodePolicyFixture();
    await nodePolicyFixture();
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await expect(panel.getByText('当前没有设备绑定', { exact: true })).toBeVisible();
    for (const key of [a, b]) {
      const denied = await owner.post('/api/v1/device-auth/challenge', {
        headers: intent,
        data: challengeData(key),
      });
      expect(denied.status()).toBe(403);
      expect((await denied.json()).error.code).toBe('device_owner_approval_required');
    }
    const targetInput = panel.getByLabel('目标设备密钥指纹', { exact: true });
    await targetInput.fill('z'.repeat(64));
    await expect(panel.getByRole('button', { name: '确认目标设备' })).toBeDisabled();
    await targetInput.fill(fingerprint(b));
    // A concurrent owner tab changes CAS after the visible page snapshot.
    const state = await json(owner, path + '/binding');
    await json(owner, path + '/binding/approve', {
      serial,
      generation: state.generation,
      approval_revision: state.approval_revision,
      public_key_hash: fingerprint(a),
    });
    page.once('dialog', async (dialog) => {
      expect(dialog.message()).toContain(fingerprint(b));
      await dialog.accept();
    });
    await panel.getByRole('button', { name: '确认目标设备' }).click();
    await expect(panel.getByRole('alert')).toContainText('目标批准已变更');
    await expect(panel.getByRole('button', { name: '确认目标设备' })).toHaveCount(0);
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await targetInput.fill(fingerprint(b));
    await nodePolicyFixture();
    // The real server commits approval but its HTTP reply is lost. The UI
    // must not replay the owner mutation or infer that it did not happen.
    const approvePattern = '**/api/v1' + path + '/binding/approve';
    await page.route(approvePattern, async (route) => {
      const committed = await route.fetch();
      expect(committed.ok()).toBeTruthy();
      await route.abort('failed');
    });
    const beforeLostReply = mutations.length;
    page.once('dialog', (dialog) => dialog.accept());
    await panel.getByRole('button', { name: '确认目标设备' }).click();
    await expect(panel.getByRole('alert')).toContainText('操作不会自动重试');
    expect(mutations).toHaveLength(beforeLostReply + 1);
    await page.unroute(approvePattern);
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await expect(panel.getByText(fingerprint(b), { exact: true })).toBeVisible();
    const second = await enroll(b, 'Device B');
    expect(second.binding.public_key_hash).toBe(fingerprint(b));
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await expect(panel.getByText(fingerprint(b), { exact: true })).toBeVisible();
    page.once('dialog', (dialog) => dialog.accept());
    await panel.getByRole('button', { name: '解绑设备', exact: true }).click();
    await expect(panel.getByText('正在确认旧连接撤权', { exact: true })).toBeVisible();
    await nodePolicyFixture();
    await nodePolicyFixture();
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await targetInput.fill(fingerprint(a));
    page.once('dialog', (dialog) => dialog.accept());
    await panel.getByRole('button', { name: '确认目标设备' }).click();
    await expect(panel.getByText(/目标密钥已批准/)).toBeVisible();
    const returned = await enroll(a, aLabel);
    expect(returned.binding.id).not.toBe(first.binding.id);
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await expect(panel.getByText(fingerprint(a), { exact: true })).toBeVisible();
    expect((await json(owner, path + '/openvpn')).serial).toBe(serial);
    expect((await json(owner, '/me')).user.entitlement).toEqual(entitlementBefore);
    expect(
      mutations.filter((item) => item.path.endsWith('/unbind')).map((item) => item.data),
    ).toEqual([{ binding_id: first.binding.id }, { binding_id: second.binding.id }]);

    // Hold an actual upstream GET; switching profiles must abort/ignore its response.
    let releaseRead!: () => void;
    let readSeen!: () => void;
    let routeDone!: () => void;
    const held = new Promise<void>((resolve) => {
      releaseRead = resolve;
    });
    const seen = new Promise<void>((resolve) => {
      readSeen = resolve;
    });
    const completed = new Promise<void>((resolve) => {
      routeDone = resolve;
    });
    let aborted = false;
    page.on('requestfailed', (request) => {
      if (request.url().endsWith(path + '/binding')) aborted = true;
    });
    const pattern = '**/api/v1' + path + '/binding';
    await page.route(pattern, async (route) => {
      const response = await route.fetch();
      readSeen();
      await held;
      try {
        await route.fulfill({ response });
      } catch (cause) {
        if (!aborted) throw cause;
      } finally {
        routeDone();
      }
    });
    await panel.getByRole('button', { name: '刷新绑定状态' }).click();
    await seen;
    await page.getByRole('button', { name: '配置 Other selected profile', exact: true }).click();
    await expect(panel.getByText('当前没有设备绑定', { exact: true })).toBeVisible();
    releaseRead();
    await completed;
    await page.unroute(pattern);
    await expect.poll(() => aborted).toBe(true);
    await expect(panel.getByText(fingerprint(a), { exact: true })).toHaveCount(0);
    expect(
      (await json(owner, '/devices')).items.some(
        (item: { id: string }) => item.id === otherDevice.id,
      ),
    ).toBe(true);
    await page.getByRole('button', { name: '配置 Shared laptop profile', exact: true }).click();
    await expect(panel.getByText(fingerprint(a), { exact: true })).toBeVisible();
    await expect(panel.getByRole('heading', { name: '设备绑定与换机' })).toBeFocused();
    await page.evaluate(() => {
      (document.activeElement as HTMLElement | null)?.blur();
      window.scrollTo(0, 0);
    });
    await page.screenshot({
      path: testInfo.outputPath('owner-binding-desktop.png'),
      fullPage: true,
    });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => window.scrollTo(0, 0));
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({
      path: testInfo.outputPath('owner-binding-mobile.png'),
      fullPage: true,
    });
    page.once('dialog', (dialog) => dialog.dismiss());
    await panel.getByRole('button', { name: '注销配置证书', exact: true }).click();
    expect((await json(owner, path + '/openvpn')).serial).toBe(serial);
    page.once('dialog', (dialog) => dialog.accept());
    await panel.getByRole('button', { name: '注销配置证书', exact: true }).click();
    await expect(page.getByText(/指定配置证书已注销/)).toBeVisible();
    await expect(panel).toHaveCount(0);
    expect(
      (await json(owner, '/devices')).items.find((item: { id: string }) => item.id === device.id)
        .vpn,
    ).toBeNull();
    expect((await json(owner, '/me')).user.entitlement).toEqual(entitlementBefore);
    const rejected = await owner.post('/api/v1/device-auth/challenge', {
      headers: intent,
      data: challengeData(a),
    });
    expect(rejected.status()).toBe(403);
    expect((await rejected.json()).error.code).toBe('certificate_revoked');
    const persisted = await page.evaluate(() =>
      JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }),
    );
    expect(persisted).not.toContain('PRIVATE KEY');
    expect(persisted).not.toContain(privatePem!);
    expect(mutations.every((item) => !JSON.stringify(item.data).includes('PRIVATE KEY'))).toBe(
      true,
    );
  } finally {
    await admin.dispose();
    await node.dispose();
    await foreign.dispose();
  }
});
