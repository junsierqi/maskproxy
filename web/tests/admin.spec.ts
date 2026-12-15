import { expect, test } from '@playwright/test';

test('real operator overview, account search and node details remain usable on mobile', async ({
  page,
  playwright,
}, testInfo) => {
  const email = 'search-' + Date.now() + '@example.com';
  const account = await playwright.request.newContext({
    baseURL: 'http://127.0.0.1:18080',
    extraHTTPHeaders: { 'X-Maskproxy-Request': '1' },
  });
  try {
    expect(
      (
        await account.post('/api/v1/auth/register', {
          data: { email, password: 'isolated search password' },
        })
      ).ok(),
    ).toBeTruthy();
    await page.goto('/login');
    await page.getByLabel('邮箱地址').fill('e2e-admin@example.com');
    await page.getByLabel('密码', { exact: true }).fill('isolated e2e admin password');
    await page.getByRole('button', { name: '登录', exact: true }).click();
    await expect(page.getByRole('heading', { name: '运营总览', exact: true })).toBeVisible();
    const summary = await (await page.request.get('/api/v1/admin/overview')).json();
    await expect(
      page
        .getByRole('article')
        .filter({ hasText: '账户总数' })
        .getByText(String(summary.users), { exact: true }),
    ).toBeVisible();
    await expect(page.getByRole('button', { name: '启动节点' })).toHaveCount(0);
    await page.screenshot({ path: testInfo.outputPath('operator-desktop.png'), fullPage: true });
    await page.getByRole('link', { name: '用户管理', exact: true }).click();
    await page.getByLabel('搜索用户', { exact: true }).fill(email);
    await page.getByRole('button', { name: '搜索', exact: true }).click();
    await expect(page.getByRole('row').filter({ hasText: email })).toHaveCount(1);
    await expect(page.getByText('共 1 人', { exact: true })).toBeVisible();
    await page.getByLabel('搜索用户', { exact: true }).fill('does-not-exist@example.com');
    await page.getByRole('button', { name: '搜索', exact: true }).click();
    await expect(page.getByText('未找到匹配的用户。')).toBeVisible();
    await page.goto('/admin');
    await expect(page.getByRole('heading', { name: '运营总览', exact: true })).toBeVisible();
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({ path: testInfo.outputPath('operator-mobile.png'), fullPage: true });
    const menu = page.getByRole('button', { name: '展开导航' });
    await menu.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('button', { name: '收起导航' })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    await page.getByRole('link', { name: '节点状态', exact: true }).click();
    await expect(page.getByRole('heading', { name: '节点状态', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: '展开导航' })).toHaveAttribute(
      'aria-expanded',
      'false',
    );
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({ path: testInfo.outputPath('nodes-mobile.png'), fullPage: true });
  } finally {
    await account.dispose();
  }
});

test('regular users cannot read operator aggregates or gain admin navigation', async ({ page }) => {
  await page.goto('/register');
  await page.getByLabel('邮箱地址').fill('permission-' + Date.now() + '@example.com');
  await page.getByLabel('密码', { exact: true }).fill('isolated permissions password');
  await page.getByRole('button', { name: '创建账号并登录' }).click();
  await expect(page.getByRole('heading', { name: '账户总览', exact: true })).toBeVisible();
  expect((await page.request.get('/api/v1/admin/overview')).status()).toBe(403);
  await expect(page.getByRole('link', { name: '进入管理后台', exact: true })).toHaveCount(0);
  await page.goto('/admin/nodes');
  await expect(page).toHaveURL(/\/console$/);
});
