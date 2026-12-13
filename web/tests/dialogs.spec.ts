import { test, expect, accessible } from './panel';

const forms = [
  ['nodes', '添加节点', '添加节点'],
  ['lb-groups', '新建分组', '新建负载均衡分组'],
  ['users', '添加用户', '添加用户'],
  ['templates', '新建模板', '新建订阅模板'],
  ['settings?tab=dns-rules', '新建规则组', '新建 DNS 规则组'],
  ['settings?tab=webhooks', '新增通道', '新增通知通道'],
];

for (const [path, action, title] of forms) {
  test(action + ' · 键盘、标签和窄屏', async ({admin: page}) => {
    await page.setViewportSize({width:320,height:640});
    await page.goto('/admin/' + path);
    const trigger = page.getByRole('button', {name:action, exact:true}).first();
    await trigger.click();
    const dialog = page.getByRole('dialog', {name:title, exact:true});
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('input:focus,textarea:focus,select:focus,button:focus')).toHaveCount(1);
    expect(await dialog.evaluate(el => el.parentElement === document.body && document.body.style.overflow === 'hidden')).toBe(true);
    await accessible(page);
    const close = dialog.getByRole('button', {name:'关闭弹窗'});
    const last = dialog.locator('footer button:enabled').last();
    await close.focus();
    await page.keyboard.press('Shift+Tab');
    await expect(last).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(close).toBeFocused();
    await page.setViewportSize({width:320,height:340});
    await last.scrollIntoViewIfNeeded();
    await expect(last).toBeInViewport();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(trigger).toBeFocused();
    await expect(page.locator('body')).not.toHaveCSS('overflow-y','hidden');
  });
}

test('未保存的退出确认和嵌套焦点', async ({admin: page}) => {
  await page.goto('/admin/users');
  const trigger = page.getByRole('button', {name:'添加用户',exact:true}).first();
  await trigger.click();
  const user = page.getByLabel('用户名 *');
  await user.fill('test-draft');
  await page.keyboard.press('Escape');
  const warning = page.getByRole('dialog',{name:'放弃未保存的更改？'});
  await expect(warning).toBeVisible();
  await expect(warning.getByRole('button',{name:'继续编辑'})).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(warning).toHaveCount(0);
  await expect(user).toHaveValue('test-draft');
  await expect(user).toBeFocused();
  await page.getByRole('button', {name:'取消',exact:true}).click();
  await warning.getByRole('button', {name:'放弃更改'}).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(trigger).toBeFocused();
});

test('节点筛选、维护设置与公开页更新', async ({admin: page}) => {
  await page.goto('/admin/nodes');
  await expect(page.locator('.node-summary')).toHaveCount(14);
  expect(await page.locator('.node-toolbar').evaluate(el => el.clientHeight)).toBeLessThanOrEqual(140);
  const filter = page.getByRole('button', {name:'筛选节点'});
  await filter.click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button',{name:/待同步/}).click();
  await dialog.getByRole('button',{name:'JP 7'}).click();
  await dialog.getByRole('button',{name:'查看 7 个节点'}).click();
  await expect(page.locator('.node-summary')).toHaveCount(7);
  await page.locator('.node-summary').filter({hasText:'测试节点-02'}).click();
  const maintenance = page.getByRole('button',{name:'维护',exact:true});
  await maintenance.click();
  await dialog.getByLabel(/公开原因/).fill('例行维护');
  await dialog.getByLabel(/维护期间/).check();
  await dialog.getByLabel(/公开原因/).press('Enter');
  await expect(dialog).toHaveCount(0);
  const status = await page.context().newPage();
  await status.goto('/');
  await expect(status.locator('.so-node').filter({hasText:'测试节点-02'})).toContainText('例行维护');
  await maintenance.click();
  await dialog.getByRole('button',{name:'结束维护'}).click();
  await expect(status.locator('.so-node').filter({hasText:'测试节点-02'})).toContainText('离线');
  await status.close();
});

test('深色后台可读，DNS 规则可聚焦，窄屏用户操作保持一行', async ({admin: page}) => {
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.setViewportSize({width:320,height:640});
  const root = page.locator('html');
  if (!await root.evaluate(el => el.classList.contains('dark'))) {
    await page.getByRole('button',{name:'切换明暗主题'}).click();
  }
  await expect(root).toHaveClass(/dark/);
  await page.goto('/admin/settings?tab=dns-rules');
  const list = page.getByRole('region',{name:/的规则列表/}).first();
  await list.focus();
  await expect(list).toBeFocused();
  await accessible(page);
  await page.goto('/admin/users');
  const buttons = page.locator('.user-actions').first().getByRole('button');
  await expect(buttons).toHaveCount(5);
  const bounds = await buttons.evaluateAll(items => items.map(button => {
    const {x,y,width,height,right} = button.getBoundingClientRect();
    return {x,y,width,height,right};
  }));
  for (const rect of bounds) {
    expect(rect.y).toBe(bounds[0].y);
    expect(rect.x).toBeGreaterThanOrEqual(0);
    expect(rect.right).toBeLessThanOrEqual(320);
    expect(Math.min(rect.width,rect.height)).toBeGreaterThanOrEqual(44);
  }
  await accessible(page);
  await page.goto('/admin/lb-groups');
  await expect(page.getByText('测试分组',{exact:true}).first()).toBeVisible();
  await accessible(page);
});
