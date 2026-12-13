import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect } from './panel';

test('编辑用户、只授权一个节点并预览订阅', async ({admin: page}) => {
  await page.goto('/admin/users');
  const user = 'fixture-' + randomBytes(5).toString('hex');
  const dialog = page.getByRole('dialog');
  await page.getByRole('button', {name:'添加用户',exact:true}).first().click();
  await dialog.getByLabel('用户名 *').fill(user);
  await dialog.getByRole('button',{name:'全选'}).click();
  await dialog.getByRole('button',{name:'保存用户'}).click();
  await expect(dialog).toHaveCount(0);
  const card = page.locator('.card:visible').filter({hasText:user});
  await card.getByTitle('编辑用户').click();
  await dialog.getByLabel('用户名 *').fill(user + '-edited');
  await dialog.getByRole('button',{name:'保存用户'}).click();
  await expect(dialog).toHaveCount(0);
  await expect(card).toContainText(user + '-edited');
  await card.getByTitle(/^已(选|授权)/).click();
  await dialog.getByRole('button',{name:'清空'}).click();
  await dialog.getByRole('checkbox',{name:/测试节点-02/}).check();
  await dialog.getByRole('button',{name:'保存权限'}).click();
  await expect(dialog).toHaveCount(0);
  await page.reload();
  await card.getByTitle(/^已(选|授权)/).click();
  await expect(dialog.getByRole('checkbox',{checked:true})).toHaveCount(1);
  await expect(dialog.getByRole('checkbox',{name:/测试节点-02/})).toBeChecked();
  await page.keyboard.press('Escape');
  await card.getByRole('button',{name:'订阅'}).click();
  await dialog.getByLabel('客户端类型').selectOption('mihomo');
  await dialog.getByLabel('输出模式').selectOption('proxy');
  await dialog.getByRole('button',{name:'预览输出'}).click();
  const preview = dialog.locator('pre');
  await expect(preview).toBeVisible();
  // Assert booleans to keep generated credentials out of failure reports.
  const text = await preview.innerText();
  expect(text.includes('192.0.2.2')).toBe(true);
  expect(text.includes('192.0.2.1') || text.includes('192.0.2.3') || /snell/i.test(text)).toBe(false);
  await page.keyboard.press('Escape');
  await expect(preview).toHaveCount(0);
});

test('告警测试只投递到临时回环接收器', async ({admin: page}) => {
  const received: string[] = [];
  const sink = createServer((req,res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', value => {body += value});
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/fixture') received.push(body);
      res.writeHead(200, {'Content-Type':'application/json'});
      res.end('{"code":0}');
    });
  });
  sink.listen(0,'127.0.0.1');
  await once(sink,'listening');
  try {
    const url = 'http://127.0.0.1:' + (sink.address() as AddressInfo).port + '/fixture';
    const name = '本地通知-' + randomBytes(4).toString('hex');
    await page.goto('/admin/settings?tab=webhooks');
    await page.getByRole('button',{name:'新增通道'}).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('通道名称 *').fill(name);
    await dialog.getByLabel('Webhook 地址 *').fill(url);
    await dialog.getByRole('button',{name:'保存配置'}).click();
    await expect(dialog).toHaveCount(0);
    await page.locator('.card').filter({hasText:name}).getByRole('button',{name:'发送测试'}).click();
    await expect(page.getByText(/发送测试消息/)).toBeVisible();
    expect(received).toHaveLength(1);
    expect(JSON.parse(received[0])).toHaveProperty('msg_type');
  } finally {
    sink.close();
    sink.closeAllConnections();
  }
});

test('切换节点时忽略旧的历史页，过期游标自动恢复', async ({admin: page}) => {
  let release!: () => void;
  const delayed = new Promise<void>(resolve => {release = resolve});
  let pending = false, loads = 0, returned = false;
  await page.route('**/api/v1/admin/traffic/logs**', async route => {
    const search = new URL(route.request().url()).searchParams;
    const selected = search.has('node_id');
    const more = search.has('before');
    if (selected && more) {
      await route.fulfill({status:409,json:{error:'expired'}});
      return;
    }
    if (more) {
      pending = true;
      await delayed;
    }
    if (selected) loads++;
    const row = {id:1,node_id:selected ? 2 : 1,user_id:1,username:'tester',
      node_name:more ? '过期分页' : selected ? '当前节点' : '初始节点', log_minute:'2026-12-13T04:00:00Z',
      rx_bytes:123,tx_bytes:456,updated_at:'2026-12-13T04:00:10Z'};
    await route.fulfill({json:{items:[row],total_stored:2,matched:2,max_entries:1000,
      has_more:!more && loads<2,next_before:'v1.fixture.1',billing_zone:'Asia/Shanghai',today:'2026-12-13'}}).catch(error=>{
        if (!more) throw error;
      });
    if (more) returned = true;
  });
  await page.goto('/admin/traffic');
  await expect(page.getByText('初始节点').first()).toBeVisible();
  const more = page.getByRole('button',{name:'加载更多历史时段'});
  await more.click();
  await expect.poll(() => pending).toBe(true);
  await page.getByLabel('筛选节点').selectOption('2');
  await expect(page.getByText('当前节点').first()).toBeVisible();
  release();
  await expect.poll(() => returned).toBe(true);
  await more.click();
  await expect.poll(() => loads).toBe(2);
  await expect(more).toHaveCount(0);
  await expect(page.getByText(/过期分页|初始节点/)).toHaveCount(0);
  await expect(page.getByText('当前节点').first()).toBeVisible();
});

test('会话验证断网保留登录，修改密码后双标签退出', async ({admin: page,panel}) => {
  const cookies = await page.context().cookies();
  expect(cookies.some(cookie => cookie.httpOnly && cookie.sameSite === 'Strict')).toBe(true);
  expect(await page.evaluate(() => Object.values(localStorage).some(value => /^eyJ/.test(value)))).toBe(false);
  await page.route('**/api/v1/auth/me',route => route.abort('failed'));
  await page.reload();
  await page.getByRole('button',{name:'重新验证'}).waitFor();
  await expect(page.getByLabel('管理员密码', {exact:true})).toHaveCount(0);
  await page.unroute('**/api/v1/auth/me');
  await page.getByRole('button',{name:'重新验证'}).click();
  const second = await page.context().newPage();
  await second.goto('/admin/users');
  await expect(second.getByRole('button',{name:'修改密码'})).toBeVisible();
  const password = randomBytes(24).toString('hex');
  await page.getByRole('button',{name:'修改密码'}).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('当前密码',{exact:true}).fill(panel.password);
  await dialog.getByLabel('新密码',{exact:true}).fill(password);
  await dialog.getByLabel('确认新密码',{exact:true}).fill(password);
  await dialog.getByRole('button',{name:'确认修改'}).click();
  panel.password = password;
  for (const tab of [page,second]) await expect(tab.getByLabel('管理员密码',{exact:true})).toBeVisible();
  await page.getByLabel('管理员密码',{exact:true}).fill(password);
  await page.getByLabel('管理员密码',{exact:true}).press('Enter');
  await expect(second.getByRole('button',{name:'修改密码'})).toBeVisible();
  await second.close();
});

test.describe('跨时区查账', () => {
  test.use({timezoneId:'America/Los_Angeles'});
  test('账期按 Panel 时区计算，保留浏览器的原始筛选时刻', async ({admin:page}) => {
    let zone = 'Asia/Shanghai';
    await page.route('**/api/v1/admin/traffic/logs**', route => route.fulfill({json:{
      items:[{id:1,node_id:1,user_id:1,username:'fixture',node_name:'合计验证',
        start_time:'2026-03-08T06:59:00Z',end_time:'2026-03-08T07:01:00Z',
        rx_bytes:1024,tx_bytes:1023,log_minute:'2026-03-08T07:01:00Z'}],
      total_stored:1,matched:1,max_entries:1000,has_more:false,billing_zone:zone,today:'2026-03-08',
    }}));
    await page.goto('/admin/traffic');
    await expect(page.getByText('2026-03-08 14:59',{exact:true}).first()).toBeVisible();
    await expect(page.getByText('2026-03-08 15:01',{exact:true}).first()).toBeVisible();
    await expect(page.getByText('1.00 KiB',{exact:true}).first()).toBeVisible();
    await expect(page.getByText('1023 B',{exact:true}).first()).toBeVisible();
    zone = 'America/New_York';
    await page.reload();
    await expect(page.getByText('2026-03-08 01:59',{exact:true}).first()).toBeVisible();
    await expect(page.getByText('2026-03-08 03:01',{exact:true}).first()).toBeVisible();
    const pending = page.waitForRequest(req=>req.url().includes('traffic/logs') &&
       new URL(req.url()).searchParams.get('from') === '2026-03-08T01:55');
    await page.getByLabel('开始时间',{exact:true}).fill('2026-03-08T01:55');
    await pending;
  });
});
