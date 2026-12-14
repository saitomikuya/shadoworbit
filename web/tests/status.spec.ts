import type { PublicNodeView, PublicStatusSnapshot } from '../src/types/api';
import { test, expect, accessible } from './panel';

function frame(revision: number, count: number, epoch = 'a'): PublicStatusSnapshot {
  return { epoch, revision, site_title:'ShadowOrbit', announcement:'今晚进行例行维护。', percentage_only:false,
    nodes:Array.from({length:count}, (_, i): PublicNodeView => ({
      metrics_ready:i!==7, id:i+1, name:'节点 ' + (i+1), region_tag: i%2 ? '东京' : '香港', sort_order:i,
      status:i===4 ? 'offline' : i===5 ? 'traffic_paused' : 'online', paused_reason:'',
      maintenance_until:i===6 ? new Date(Date.now() + 60_000).toISOString() : '', maintenance_reason:'例行检查',
      limit_type:i===0 ? 'threshold' : i===1 ? 'unlimited' : 'limit', percentage_only:false,
      billing_reset_day:31, traffic_used_bytes:i<2 ? 0 : 1024 ** 3, traffic_limit_bytes:i<2 ? 0 : 2 * 1024 ** 3,
      traffic_percent:i<2 ? 0 : 50, uptime_seconds:60, cpu_percent:20, mem_used_bytes:1024**2, mem_total_bytes:1024**3,
      rx_bps:1024, tx_bps:2048, total_rx_bytes:1024 ** 4, total_tx_bytes:0,
      core_a_enabled:i!==3,core_b_enabled:true,core_a_healthy:i!==2 && i!==3,core_b_healthy:true,
    })),
  };
}

test('公开首屏、表格、筛选与隐私', async ({page}) => {
  await page.goto('/');
  await expect(page.locator('.so-node')).toHaveCount(14);
  await expect(page.getByRole('link', {name: '管理后台'})).toHaveAttribute('href', '/admin');
  expect(await page.locator('.so-node-title strong').first().evaluate(e=>e.getBoundingClientRect().top)).toBeLessThanOrEqual(330);
  await expect(page.locator('.so-node').nth(1)).toBeInViewport();
  await accessible(page);
  await page.setViewportSize({width:320,height:640});
  await expect(page.locator('.so-node').nth(1)).toBeInViewport();
  await page.getByRole('button',{name:'筛选节点'}).click();
  await page.getByRole('button',{name:'JP 7'}).click();
  await page.getByRole('button',{name:'查看 7 个节点'}).click();
  await expect(page.locator('.so-node')).toHaveCount(7);
  await page.getByRole('button',{name:'清空筛选'}).click();
  await page.getByRole('searchbox').fill('不存在');
  await expect(page.getByText('没有符合条件的节点')).toBeVisible();
  await page.getByRole('button',{name:'显示全部节点'}).click();
  await accessible(page);
  await page.setViewportSize({width:1280,height:900});
  await page.getByRole('button',{name:'切换表格视图'}).click();
  await page.getByRole('button',{name:'切换至深色模式'}).click();
  await page.getByRole('table').getByRole('button').first().click();
  await expect(page.getByText('Snell + ShadowTLS').first()).toBeVisible();
  await expect(page.getByText('SS2022 (sing-box)').first()).toBeVisible();
  await expect(page.getByText('累计下行').last()).toBeVisible();
  await expect(page.locator('html')).toHaveClass(/dark/);
  await accessible(page);
});

test('慢 GET、乱序、重启、服务健康和隐私切换', async ({page}) => {
  let push: (value: PublicStatusSnapshot) => void;
  let release!: () => void;
  const gate = new Promise<void>(done => {release = done;});
  let pending = false;
  let current = frame(1,0);
  await page.route('**/api/v1/public/status', async route => {
    const json = current;
    pending = true;
    await gate;
    await route.fulfill({json}).catch(()=>{});
  });
  await page.routeWebSocket('**/api/v1/public/ws', socket => {
    push = next => socket.send(JSON.stringify(next));
  });
  await page.goto('/');
  await expect(page.getByText(/正在获取节点状态/)).toBeVisible();
  await expect.poll(() => pending && !!push).toBe(true);
  current = frame(4,14);
  push!(current);
  const rows = page.locator('.so-node');
  await expect(rows).toHaveCount(14);
  release();
  push!(frame(2,0));
  await expect(rows.first()).toContainText('保护阈值已用 0%');
  await expect(rows.nth(1)).toContainText('不限额');
  await expect(rows.nth(2)).toContainText('部分异常');
  await expect(rows.nth(3)).toContainText('在线');
  await expect(rows.nth(4)).toContainText('离线');
  await expect(rows.nth(5)).toContainText('流量保护');
  await expect(rows.nth(6)).toContainText('维护中');
  await expect(rows.nth(7)).toContainText('待上报');
  await page.getByRole('button',{name:/仅看异常/}).click();
  await expect(rows).toHaveCount(3);
  await page.getByRole('button',{name:/仅看异常/}).click();
  await expect(rows.nth(2)).toContainText('1.00 GiB');
  current = {...frame(5,14), percentage_only:true};
  push!(current);
  await expect(page.getByRole('button',{name:'流量汇总'})).toHaveCount(0);
  await expect(rows.nth(2)).not.toContainText('GiB');
  push!(frame(4,14));
  await expect(rows.nth(2)).not.toContainText('GiB');
  current = frame(1,1,'b');
  push!(current);
  await expect(rows).toHaveCount(1);
  push!(frame(20,8,'a'));
  await page.getByRole('button',{name:'刷新状态'}).click();
  await expect(rows).toHaveCount(1);
  current = frame(2,0,'b');
  push!(current);
  await expect(page.getByText('暂无公开节点')).toBeVisible();
  await expect(page.getByRole('link', {name: '管理后台'})).toHaveAttribute('href', '/admin');
});

test('断线保留更新时间，恢复后重连', async ({page}) => {
  let opened = 0, disconnected = false, drop!: () => void;
  await page.route('**/api/v1/public/status', route => disconnected ? route.abort() : route.fulfill({json:frame(1, 2)}));
  await page.routeWebSocket('**/api/v1/public/ws', socket => {
    if (disconnected) return socket.close();
    opened++;
    drop = () => {disconnected = true; socket.close();};
    socket.send(JSON.stringify(frame(1,2)));
  });
  await page.goto('/');
  await expect(page.getByText('实时',{exact:true})).toBeVisible();
  drop();
  await expect(page.getByText(/上次更新/)).toBeVisible();
  await expect(page.locator('.so-node')).toHaveCount(2);
  disconnected = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(page.getByText('实时',{exact:true})).toBeVisible();
  expect(opened).toBeGreaterThan(1);
});

test('14、50、100 个节点推送下的筛选响应与桌面状态一致', async ({page}) => {
  let revision = 0;
  let current = frame(++revision, 14);
  let push!: (snapshot: PublicStatusSnapshot) => void;
  await page.route('**/api/v1/public/status', route => route.fulfill({json:current}));
  await page.routeWebSocket('**/api/v1/public/ws', socket => {
    push = payload => socket.send(JSON.stringify(payload));
  });
  await page.goto('/');
  const rows = page.locator('.so-node');
  await expect(rows).toHaveCount(14);
  await expect.poll(() => Boolean(push)).toBe(true);
  const box = page.getByRole('searchbox');
  for (const n of [14,50,100]) {
    current = frame(++revision,n);
    push(current);
    await expect(rows).toHaveCount(n);
    const samples: number[] = [];
    for (let i=0; i<6; i++) {
      current = frame(++revision,n);
      current.nodes[i].cpu_percent = i+42;
      push(current);
      const started = Date.now();
      await box.fill('节点 ' + n);
      await expect(rows).toHaveCount(1);
      await expect(rows.first()).toContainText('节点 ' + n);
      samples.push(Date.now() - started);
      await box.clear();
      await expect(rows).toHaveCount(n);
    }
    console.log('filter end-to-end ms',n,samples.join(','));
  }
  const states = ['在线','在线','部分异常','在线','离线','流量保护','维护中','待上报'];
  for (let i=0; i<states.length; i++) await expect(rows.nth(i)).toContainText(states[i]);
  await page.setViewportSize({width:320,height:640});
  await page.addStyleTag({content:'html { font-size: 125% !important }'});
  await expect(box).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.setViewportSize({width:1440,height:900});
  await page.getByRole('button',{name:'切换表格视图'}).click();
  const table = page.getByRole('table');
  for (let i=0; i<states.length; i++) {
    await expect(table.getByRole('row').filter({has:page.getByRole('button',{name:'节点 ' + (i+1),exact:true})})).toContainText(states[i]);
  }
});
