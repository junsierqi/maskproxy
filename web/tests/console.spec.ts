import { expect, test, type Page } from '@playwright/test';

const password = 'a browser testing password';
async function register(page: Page) {
  const email = `browser-${Date.now()}-${Math.random().toString(16).slice(2, 8)}@example.com`;
  await page.goto('/register');
  await page.getByLabel('邮箱地址').fill(email);
  await page.getByLabel('密码', { exact: true }).fill(password);
  await page.getByRole('button', { name: '创建账号并登录' }).click();
  await expect(page.getByRole('heading', { name: '账户总览' })).toBeVisible();
  return email;
}

test('public website is responsive and private routes require login', async ({
  page,
}, testInfo) => {
  await page.goto('/');
  await expect(
    page.getByRole('heading', { name: /连接你的世界，\s*管理每一份流量。/ }),
  ).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('home-desktop.png'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole('navigation', { name: '官网导航' }).getByRole('link', { name: '登录控制台' }),
  ).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath('home-mobile.png'), fullPage: true });
  await page.goto('/console/devices');
  await expect(page).toHaveURL(/\/login(?:\?|$)/);
});

test('account, devices and one-time credentials use the real backend', async ({
  page,
}, testInfo) => {
  const email = await register(page);
  await expect(page.getByText('选择套餐，开始你的第一次连接')).toBeVisible();
  await expect(page.getByText('暂不可用', { exact: true })).toHaveCount(2);
  await expect(page.getByRole('link', { name: '用户管理' })).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath('console-desktop.png'), fullPage: true });
  await page.getByRole('link', { name: 'VPN 设备', exact: true }).click();
  await page.getByLabel('设备名称').fill('工作笔记本');
  await page.getByRole('button', { name: '添加设备', exact: true }).click();
  await expect(page.getByRole('cell', { name: /^工作笔记本 / })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('cell', { name: /^工作笔记本 / })).toBeVisible();
  await page.getByRole('link', { name: 'Proxy 凭证', exact: true }).click();
  await page.getByLabel('凭证名称').fill('浏览器专用');
  await page.getByRole('button', { name: '创建凭证', exact: true }).click();
  await expect(page.getByLabel('代理密钥', { exact: true })).toHaveValue(/^[a-f0-9]{64}$/);
  await page.getByRole('button', { name: '我已保存，关闭提示' }).click();
  await expect(page.getByLabel('代理密钥', { exact: true })).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole('cell', { name: /^浏览器专用 / })).toBeVisible();
  await expect(page.getByLabel('代理密钥', { exact: true })).toHaveCount(0);
  page.on('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: '撤销 浏览器专用', exact: true }).click();
  await expect(page.getByText('还没有代理凭证')).toBeVisible();
  await page.goto('/admin');
  await expect(page).toHaveURL(/\/console$/);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath('console-mobile.png'), fullPage: true });
  await page.getByRole('button', { name: '展开导航' }).click();
  await page.getByRole('button', { name: '退出登录' }).click();
  await expect(page).toHaveURL(/\/login(?:\?|$)/);
  await page.getByLabel('邮箱地址').fill(email);
  await page.getByLabel('密码', { exact: true }).fill('an incorrect password');
  await page.getByRole('button', { name: '登录', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('邮箱或密码不正确');
});

test('administrator disables and re-enables a user without elevating their role', async ({
  page,
  browser,
}, testInfo) => {
  const email = await register(page);
  const adminContext = await browser.newContext();
  const admin = await adminContext.newPage();
  try {
    await admin.goto('http://127.0.0.1:18080/login');
    await admin.getByLabel('邮箱地址').fill('e2e-admin@example.com');
    await admin.getByLabel('密码', { exact: true }).fill('isolated e2e admin password');
    await admin.getByRole('button', { name: '登录', exact: true }).click();
    await admin.getByRole('link', { name: '用户管理' }).click();
    await expect(admin.getByRole('heading', { name: '用户管理', exact: true })).toBeVisible();
    await admin.screenshot({ path: testInfo.outputPath('admin-desktop.png'), fullPage: true });
    admin.on('dialog', (dialog) => dialog.accept());
    await admin.getByRole('button', { name: `停用 ${email}`, exact: true }).click();
    await expect(admin.getByRole('button', { name: `启用 ${email}`, exact: true })).toBeVisible();
    await page.reload();
    await expect(page).toHaveURL(/\/login(?:\?|$)/);
    await admin.getByRole('button', { name: `启用 ${email}`, exact: true }).click();
    await expect(admin.getByRole('button', { name: `停用 ${email}`, exact: true })).toBeVisible();
    await page.getByLabel('邮箱地址').fill(email);
    await page.getByLabel('密码', { exact: true }).fill(password);
    await page.getByRole('button', { name: '登录', exact: true }).click();
    await expect(page).toHaveURL(/\/console$/);
  } finally {
    await adminContext.close();
  }
});

test('backend outage is visible and never replaced by demo data', async ({ page }) => {
  await register(page);
  await page.route('**/api/v1/devices', (route) => route.abort('failed'));
  await page.getByRole('link', { name: 'VPN 设备', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('无法连接服务');
  await page.unroute('**/api/v1/devices');
  await page.getByRole('button', { name: '重新加载' }).click();
  await expect(page.getByText('添加你的第一台设备')).toBeVisible();
});
