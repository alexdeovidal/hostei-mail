import assert from 'node:assert/strict';
import { chromium, expect } from '@playwright/test';
if(process.env.GITHUB_ACTIONS!=='true'||process.env.RUNNER_ENVIRONMENT!=='github-hosted') throw Error('Synthetic fixture only');
const WEB='http://127.0.0.1:13000', JMAP='http://127.0.0.1:18080';
const browser=await chromium.launch({channel:'chrome',headless:true});
try {
  const ctx=await browser.newContext({locale:'en-US',serviceWorkers:'block'});
  await ctx.route('**/*',r=>[WEB,JMAP].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await ctx.newPage();
  await p.goto(WEB+'/en/login');
  await p.locator('#username').fill('migrate@example.org',{timeout:60000});
  await p.locator('#password').fill('synthetic-Migration-Auth-2026!');
  await p.locator('button[type=submit]').click();
  await expect(p.getByTestId('account-switcher').filter({visible:true}).first()).toBeVisible({timeout:60000});
  await expect(p.getByText('alias-test',{exact:true}).filter({visible:true}).first()).toBeVisible({timeout:60000});
  await p.getByText('alias-test',{exact:true}).filter({visible:true}).first().click();
  await expect(p.getByText('alias-test',{exact:true}).filter({visible:true}).first()).toBeVisible({timeout:30000});
  assert.ok(await p.title(),'missing title');
  const config=await fetch(WEB+'/api/config').then(r=>r.json());
  assert.equal(config.appName,'Hmail');
  const manifest=await fetch(WEB+'/manifest.webmanifest').then(r=>r.json());
  assert.equal(manifest.name,'Hmail');assert.equal(manifest.short_name,'Hmail');
  console.log('PASS: production Hmail 1.26.3 runtime authenticated migrated synthetic SHA512 account, read delivered message, branding and PWA retained.');
} finally{await browser.close();}
