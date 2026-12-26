import { test as base, expect, type Page } from '@playwright/test';
import { AxeBuilder } from '@axe-core/playwright';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

interface Panel { url: string; password: string }

async function reservePort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const {port} = server.address() as AddressInfo;
  await new Promise<void>(done => server.close(() => done()));
  return port;
}

async function seed({url, password}: Panel) {
  // Only fixture data. No external DNS endpoints, real agent or webhook.
  let token = '';
  async function send(route: string, body: unknown, method = 'POST') {
    const res = await fetch(url + '/api/v1/' + route, {
      method, body: JSON.stringify(body),
      headers: {'Content-Type': 'application/json', ...(token ? {Authorization: 'Bearer ' + token} : {})},
    });
    if (!res.ok) throw new Error('Seed ' + route + ' returned ' + res.status);
    return res.json();
  }
  token = (await send('auth/login', {password})).token;
  await send('admin/settings', {site_title:'ShadowOrbit', announcement:'测试环境，以下均为模拟数据。'}, 'PUT');
  const keys = {
    snell_config: {enabled:true, version:'v5', public_port:21001, inner_port:21002,
      obfs:'off', dns_ip_preference:'prefer-ipv4', psk:randomBytes(12).toString('hex'),
      stls_password:randomBytes(12).toString('hex'), stls_sni:'example.invalid'},
    ss_config: {enabled:true, tcp_port:21003, udp_port:21003, cipher:'2022-blake3-aes-128-gcm',
      ipsk:randomBytes(16).toString('base64'), stls_sni:'example.invalid'},
  };
  const ids: number[] = [];
  for (let i = 1; i <= 14; i++) {
    ids.push((await send('admin/nodes', {
      name: '测试节点-' + String(i).padStart(2, '0'), region_tag: i % 2 ? 'SG' : 'JP',
      public_ip:'192.0.2.' + i, enabled:true, traffic_limit_bytes: i === 1 ? 0 : 1024 ** 4,
      traffic_threshold_bytes: i === 2 ? 0 : 300 * 1024 ** 3, billing_reset_day:31, sort_order:i, ...keys,
    })).id);
  }
  await send('admin/users', {username:'shadoworbit-test', traffic_quota_bytes:1024 ** 3, node_ids:ids, enabled:true});
  await send('admin/lb-groups', {
    name:'测试分组',region_tag:'SG',dns_domain:'edge.example.invalid',dns_zone_id:'example',
    dns_zone_name:'example.invalid',enabled:false,member_node_ids:[ids[0],ids[2]],...keys,
  });
}

export const test = base.extend<{admin: Page}, {panel: Panel}>({
  panel: [async ({}, use) => {
    if (!process.env.PANEL_BINARY) throw new Error('Set PANEL_BINARY to the local build of ./cmd/panel with web/dist embedded');
    const folder = await mkdtemp(join(tmpdir(), 'shadoworbit-ui-'));
    const bind = '127.0.0.1:' + await reservePort();
    const panel = {url:'http://' + bind, password:randomBytes(20).toString('hex')};
    const proc = spawn(resolve(process.env.PANEL_BINARY), ['-listen', bind, '-db', join(folder, 'panel.db')], {
      cwd:folder, stdio:'ignore', env:{HOME:folder, PATH:process.env.PATH, TZ:'Asia/Shanghai',
        ADMIN_INITIAL_PASS:panel.password, GITHUB_API_URL:'http://127.0.0.1:1', WEBHOOK_BLOCK_PRIVATE_IPS:'false'},
    });
    const stopped = once(proc, 'exit');
    try {
      await expect.poll(async () => {
        if (proc.exitCode !== null) throw new Error('Test panel exited');
        return fetch(panel.url + '/healthz').then(r => r.ok, () => false);
      }).toBe(true);
      await seed(panel);
      await use(panel);
    } finally {
      if (proc.exitCode === null) {
        proc.kill('SIGTERM');
        await Promise.race([stopped, delay(5000, undefined, {ref:false})]);
        if (proc.exitCode === null && !proc.signalCode) proc.kill('SIGKILL');
      }
      await rm(folder, {recursive:true, force:true});
    }
  }, {scope:'worker'}],
  baseURL: async ({panel}, use) => use(panel.url),
  admin: async ({page, panel}, use) => {
    await page.goto('/admin');
    await page.getByLabel('管理员密码', {exact:true}).fill(panel.password);
    await page.getByLabel('管理员密码', {exact:true}).press('Enter');
    await expect(page.locator('header').first()).toBeVisible();
    await use(page);
  },
});

export async function accessible(page: Page) {
  const {violations} = await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(violations.map(v => [v.id, v.nodes.slice(0, 5).map(n => [n.target,n.failureSummary])])).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
}

export { expect };
