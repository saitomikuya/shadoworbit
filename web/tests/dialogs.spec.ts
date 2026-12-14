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

test('高低频分级导航与节点二级操作菜单无障碍交互', async ({admin: page}) => {
  await page.setViewportSize({width:1280,height:860});
  await page.goto('/admin/nodes');
  await expect(page.getByText('日常运维').first()).toBeVisible();
  await expect(page.getByText('系统与进阶').first()).toBeVisible();
  await expect(page.getByRole('link', {name:'负载均衡'})).toBeVisible();
  const refreshBox = await page.getByRole('button', {name:'刷新', exact:true}).boundingBox();
  const addNodeBox = await page.getByRole('button', {name:'添加节点', exact:true}).boundingBox();
  const filterBox = await page.getByRole('button', {name:'筛选节点', exact:true}).boundingBox();
  expect(refreshBox?.height).toBe(32);
  expect(addNodeBox?.height).toBe(refreshBox?.height);
  expect(filterBox?.height).toBe(refreshBox?.height);
  await accessible(page);

  await page.locator('.node-summary').filter({hasText:'测试节点-02'}).click();
  const moreBtn = page.getByRole('button', {name:/更多操作 · 测试节点-02/});
  await expect(moreBtn).toBeVisible();
  const editBox = await page.getByRole('button', {name:'编辑', exact:true}).boundingBox();
  const moreBox = await moreBtn.boundingBox();
  expect(editBox?.height).toBe(refreshBox?.height);
  expect(moreBox?.height).toBe(refreshBox?.height);
  await moreBtn.click();
  const menu = page.getByRole('menu');
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitem', {name:/安装命令/})).toBeVisible();
  await expect(menu.getByRole('menuitem', {name:/克隆节点配置/})).toBeVisible();
  await expect(menu.getByRole('menuitem', {name:/流量校准/})).toBeVisible();
  await expect(menu.getByRole('menuitem', {name:/重置周期流量/})).toBeVisible();
  await expect(menu.getByRole('menuitem', {name:/删除节点/})).toBeVisible();
  await accessible(page);
  await page.keyboard.press('Escape');
  await expect(menu).toHaveCount(0);
  await expect(moreBtn).toBeFocused();

  // Also verify desktop Users table secondary menu & redesigned Traffic trend chart accessibility
  await page.goto('/admin/users');
  const userMore = page.getByRole('button', {name:/更多操作 · shadoworbit-test/});
  await expect(userMore).toBeVisible();
  await userMore.click();
  await expect(page.getByRole('menu').getByRole('menuitem', {name:/密钥与订阅令牌/})).toBeVisible();
  await accessible(page);
  await page.keyboard.press('Escape');

  await page.route('**/api/v1/admin/traffic/logs**', route => route.fulfill({json:{
    items:[{id:1,node_id:1,user_id:1,username:'shadoworbit-test',node_name:'测试节点-01',
      start_time:'2026-12-13T04:00:00Z',end_time:'2026-12-13T04:20:00Z',
      rx_bytes:536870912,tx_bytes:134217728,log_minute:'2026-12-13T04:20:00Z'}],
    summary:{
      total_rx_bytes:805306368,total_tx_bytes:134217728,admin_bytes:268435456,total_bytes:939524096,
      granularity:'day',
      buckets:[
        {bucket:'2026-12-12',rx_bytes:268435456,tx_bytes:67108864,admin_bytes:134217728,total_bytes:335544320},
        {bucket:'2026-12-13',rx_bytes:536870912,tx_bytes:67108864,admin_bytes:134217728,total_bytes:603979776},
      ],
      top_nodes:[{id:1,name:'测试节点-01',rx_bytes:805306368,tx_bytes:134217728,total_bytes:939524096}],
      top_users:[{id:1,name:'shadoworbit-test',rx_bytes:536870912,tx_bytes:134217728,total_bytes:671088640}],
    },
    total_stored:2,matched:1,max_entries:1000,has_more:false,billing_zone:'Asia/Shanghai',today:'2026-12-13',
  }}));
  await page.goto('/admin/traffic');
  await expect(page.getByText('每日流量趋势')).toBeVisible();
  await expect(page.getByText('日均流量')).toBeVisible();
  await expect(page.getByText('最近活跃')).toBeVisible();
  await accessible(page);
});
