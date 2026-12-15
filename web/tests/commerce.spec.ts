import { expect, test, type Page } from '@playwright/test';

test.skip(
  process.env.MASKPROXY_TEST_BACKEND !== 'python',
  'Commerce belongs to the Python control plane',
);
const password = 'commerce browser test password';

async function register(page: Page): Promise<string> {
  const email = `commerce-${Date.now()}-${Math.random().toString(16).slice(2, 6)}@example.com`;
  await page.goto('/register');
  await page.getByLabel('邮箱地址').fill(email);
  await page.getByLabel('密码', { exact: true }).fill(password);
  await page.getByRole('button', { name: '创建账号并登录' }).click();
  await expect(page.getByRole('heading', { name: '账户总览' })).toBeVisible();
  return email;
}

async function adminLogin(page: Page) {
  await page.goto('http://127.0.0.1:18080/login');
  await page.getByLabel('邮箱地址').fill('e2e-admin@example.com');
  await page.getByLabel('密码', { exact: true }).fill('isolated e2e admin password');
  await page.getByRole('button', { name: '登录', exact: true }).click();
  await expect(page.getByRole('heading', { name: '运营总览' })).toBeVisible();
}

test('real customer/admin package activation, renewal, snapshot and cancellation', async ({
  page,
  browser,
}, testInfo) => {
  test.setTimeout(60_000);
  const adminContext = await browser.newContext();
  const admin = await adminContext.newPage();
  const planName = `浏览器流量包-${Date.now()}`;
  page.on('dialog', (dialog) => dialog.accept());
  admin.on('dialog', (dialog) => dialog.accept());
  try {
    await adminLogin(admin);
    await admin.getByRole('link', { name: '套餐管理', exact: true }).click();
    await admin.getByLabel('套餐名称', { exact: true }).fill(planName);
    await admin.getByLabel('参考金额（元）').fill('9.90');
    await admin.getByLabel('流量额度（GiB）').fill('1');
    await admin.getByLabel('有效期（天）').fill('30');
    await admin.getByLabel('速率上限（Kbps）').fill('1024');
    await admin.getByLabel('VPN 设备上限').fill('2');
    await admin.getByLabel('代理凭证上限').fill('3');
    await admin.getByLabel('Proxy 在线来源 IP 上限').fill('2');
    await admin.getByRole('button', { name: '创建套餐', exact: true }).click();
    await expect(admin.getByRole('status').filter({ hasText: '套餐已创建' })).toBeVisible();

    const email = await register(page);
    await page.getByRole('link', { name: '套餐与配额', exact: true }).click();
    await expect(page.getByRole('region', { name: '当前账户配额' })).toContainText('尚未开通');
    await page.getByRole('button', { name: `申请 ${planName}`, exact: true }).click();
    await expect(page.getByRole('heading', { name: '我的订单', exact: true })).toBeVisible();
    await expect(page.getByRole('cell', { name: '待管理员开通', exact: true })).toBeVisible();
    await admin.getByRole('link', { name: '订单管理', exact: true }).click();
    const pending = admin.getByRole('row').filter({ hasText: email });
    await pending.getByRole('button', { name: /^开通订单 / }).click();
    await expect(admin.getByRole('status').filter({ hasText: '权益已开通' })).toBeVisible();
    await page.goto('/console/plans');
    await expect(page.getByRole('region', { name: '当前账户配额' })).toContainText('1 GiB');
    const first = (await (await page.request.get('/api/v1/quota')).json()).entitlement;
    expect(first.quota_bytes).toBe(1024 ** 3);
    expect(first.max_proxy_ips).toBe(2);

    await page.getByRole('button', { name: `申请 ${planName}`, exact: true }).click();
    await expect(page).toHaveURL(/\/console\/orders$/);
    await admin.getByLabel('订单状态').selectOption('pending_activation');
    await admin
      .getByRole('row')
      .filter({ hasText: email })
      .getByRole('button', { name: /^开通订单 / })
      .click();
    await expect(admin.getByRole('status').filter({ hasText: '权益已开通' })).toBeVisible();
    const renewed = (await (await page.request.get('/api/v1/quota')).json()).entitlement;
    expect(renewed.quota_bytes).toBe(2 * 1024 ** 3);
    expect(renewed.valid_until).toBe(first.valid_until + 30 * 86400);
    const orders = (await (await page.request.get('/api/v1/orders')).json()).items;
    expect(
      orders.every(
        (order: { payment_status: string }) => order.payment_status === 'not_integrated',
      ),
    ).toBe(true);
    await admin.request.post(`/api/v1/admin/orders/${orders[0].id}/activate`, {
      headers: { 'X-Maskproxy-Request': '1' },
    });
    expect((await (await page.request.get('/api/v1/quota')).json()).entitlement.quota_bytes).toBe(
      2 * 1024 ** 3,
    );

    await admin.getByRole('link', { name: '套餐管理', exact: true }).click();
    await admin.getByRole('button', { name: `编辑 ${planName}`, exact: true }).click();
    await admin.getByLabel('流量额度（GiB）').fill('3');
    await admin.getByLabel('参考金额（元）').fill('19.90');
    await admin.getByRole('button', { name: '保存修改', exact: true }).click();
    await expect(admin.getByRole('status').filter({ hasText: '套餐已更新' })).toBeVisible();
    const snapshots = (await (await page.request.get('/api/v1/orders')).json()).items;
    expect(
      snapshots.every(
        (order: { plan: { quota_bytes: number; price_minor: number } }) =>
          order.plan.quota_bytes === 1024 ** 3 && order.plan.price_minor === 990,
      ),
    ).toBe(true);

    await page.goto('/console/plans');
    await page.getByRole('button', { name: `申请 ${planName}`, exact: true }).click();
    await expect(page).toHaveURL(/\/console\/orders$/);
    await page.getByRole('button', { name: /^取消订单 / }).click();
    await expect(page.getByRole('status').filter({ hasText: '申请已取消' })).toBeVisible();
    expect((await (await page.request.get('/api/v1/quota')).json()).entitlement.quota_bytes).toBe(
      2 * 1024 ** 3,
    );
    await page.goto('/console/plans');
    await page.screenshot({ path: testInfo.outputPath('packages-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({ path: testInfo.outputPath('packages-mobile.png'), fullPage: true });
  } finally {
    await adminContext.close();
  }
});

test('regular users cannot activate or administer plans through the real API', async ({ page }) => {
  await register(page);
  expect((await page.request.get('/api/v1/admin/plans')).status()).toBe(403);
  expect(
    (
      await page.request.post('/api/v1/admin/orders/unknown/activate', {
        headers: { 'X-Maskproxy-Request': '1' },
      })
    ).status(),
  ).toBe(403);
  await page.goto('/admin/plans');
  await expect(page).toHaveURL(/\/console$/);
  await expect(page.getByRole('link', { name: '套餐管理', exact: true })).toHaveCount(0);
});
