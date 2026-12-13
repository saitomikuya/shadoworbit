import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  timeout: 60_000,
  expect: {timeout: 7500},
  workers: 2,
  reporter: 'list',
  use: {viewport: {width: 390, height: 844}, locale: 'zh-CN', timezoneId: 'Asia/Shanghai'},
  projects: ['chromium', 'firefox', 'webkit'].map(name => ({name, use: {browserName: name as 'chromium' | 'firefox' | 'webkit'}})),
});
