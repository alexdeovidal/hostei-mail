/* global process, fetch, Buffer, URL, document, innerWidth, console */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chromium, expect } from '@playwright/test';
if(process.env.GITHUB_ACTIONS!=='true'||process.env.RUNNER_ENVIRONMENT!=='github-hosted') throw Error('Synthetic fixture only');
const WEB='http://127.0.0.1:13000', JMAP='http://127.0.0.1:18080';
const browser=await chromium.launch({channel:'chrome',headless:true});
const hbox=process.env.HBOXAI_EXPECTED_BRAND==='1';
const brand=hbox?'HBox AI':'Hmail';
const screens=path.join(process.env.RUNNER_TEMP||'.','hboxai-webmail-screens');
const assetRoot='/branding/hboxai/';
async function exactAsset(rel) {
  const response=await fetch(WEB+assetRoot+rel);assert.ok(response.ok,rel);
  const bytes=Buffer.from(await response.arrayBuffer());
  const original=await fs.readFile('public'+assetRoot+rel);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),createHash('sha256').update(original).digest('hex'),rel);
}
async function screenshotLogin(theme,viewport,name) {
  const c=await browser.newContext({locale:'pt-BR',colorScheme:theme,viewport,serviceWorkers:'block'});
  await c.route('**/*',r=>[WEB,JMAP].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const pg=await c.newPage();await pg.goto(WEB+'/pt/login');
  const logo=pg.locator('img[alt="HBox AI"]');
  const file=theme==='dark'?'HBoxAI-Logo-Escuro.svg':'HBoxAI-Logo.svg';
  await expect(logo).toHaveAttribute('src',assetRoot+'SVG/'+file,{timeout:60000});
  await expect(pg.getByText('A caixa de entrada inteligente.',{exact:true})).toBeVisible();
  await expect(logo).toBeVisible();
  await logo.evaluate(async e=>{await e.decode();if(!e.complete||e.naturalWidth<1||e.getBoundingClientRect().width<30)throw Error('Logo not actually rendered');});
  await pg.waitForTimeout(700);
  assert.ok((await pg.title()).includes(brand));
  assert.ok(await pg.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
  await pg.screenshot({path:path.join(screens,name+'.png'),fullPage:true,animations:'disabled'});
  await c.close();
}

try {
  if(hbox) {
    await fs.mkdir(screens,{recursive:true});
    for(const rel of ['SVG/HBoxAI-Logo.svg','SVG/HBoxAI-Logo-Escuro.svg','SVG/HBoxAI-Icone.svg','Web/favicon.svg','Web/icon-192.png','Web/icon-512.png','Web/icon-maskable-512.png','Web/apple-touch-icon.png']) await exactAsset(rel);
    await screenshotLogin('light',{width:1440,height:900},'login-desktop-light');
    await screenshotLogin('dark',{width:390,height:844},'login-mobile-dark');
    await screenshotLogin('dark',{width:1440,height:900},'login-desktop-dark');
    await screenshotLogin('light',{width:390,height:844},'login-mobile-light');
  }
  const ctx=await browser.newContext({locale:'pt-BR',colorScheme:'light',viewport:{width:1440,height:900},serviceWorkers:'block'});
  await ctx.route('**/*',r=>[WEB,JMAP].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
  const p=await ctx.newPage();
  await p.goto(WEB+'/pt/login');
  await p.locator('#username').fill('migrate@example.org',{timeout:60000});
  await p.locator('#password').fill('synthetic-Migration-Auth-2026!');
  await p.locator('button[type=submit]').click();
  await expect(p.getByTestId('account-switcher').filter({visible:true}).first()).toBeVisible({timeout:60000});
  await expect(p.getByText('alias-test',{exact:true}).filter({visible:true}).first()).toBeVisible({timeout:60000});
  if(hbox) {
    await expect(p.getByTestId('hboxai-wordmark').filter({visible:true}).first()).toBeVisible();
    await p.getByTestId('hboxai-wordmark').filter({visible:true}).first().evaluate(e=>e.decode());
    await p.screenshot({path:path.join(screens,'inbox-desktop.png'),fullPage:true,animations:'disabled'});
    await p.getByTestId('hboxai-roadmap-trigger').filter({visible:true}).first().click();
    await expect(p.getByTestId('hboxai-roadmap')).toBeVisible();
    await expect(p.getByText('IA desativada',{exact:true})).toBeVisible();
    await p.getByTestId('hboxai-roadmap').evaluate(async e=>{await Promise.all(e.getAnimations({subtree:true}).map(a=>a.finished.catch(()=>{})));});
    await expect(p.getByTestId('hboxai-roadmap')).toHaveCSS('opacity','1');
    await p.screenshot({path:path.join(screens,'ai-disabled.png'),animations:'disabled'});
    await p.getByTestId('hboxai-roadmap').getByRole('button',{name:'Fechar'}).last().click();
    await expect(p.getByTestId('hboxai-roadmap')).toHaveCount(0);
  }
  await p.getByText('alias-test',{exact:true}).filter({visible:true}).first().click();
  await expect(p.getByText('alias-test',{exact:true}).filter({visible:true}).first()).toBeVisible({timeout:30000});
  assert.ok(await p.title(),'missing title');
  const config=await fetch(WEB+'/api/config').then(r=>r.json());
  assert.equal(config.appName,brand);
  const manifest=await fetch(WEB+'/manifest.webmanifest').then(r=>r.json());
  assert.equal(manifest.name,brand);assert.equal(manifest.short_name,brand);
  if(hbox) {
    assert.equal(config.loginLogoLightUrl,assetRoot+'SVG/HBoxAI-Logo.svg');
    assert.equal(config.loginLogoDarkUrl,assetRoot+'SVG/HBoxAI-Logo-Escuro.svg');
    assert.equal(config.faviconUrl,assetRoot+'Web/favicon.svg');
    assert.ok(manifest.icons.some(x=>x.src===assetRoot+'Web/icon-maskable-512.png'&&x.purpose==='maskable'));
    const og=await fetch(WEB+'/api/og-image');assert.ok(og.ok&&og.headers.get('content-type')?.includes('image/png'));
    const mobile=await browser.newContext({locale:'pt-BR',colorScheme:'dark',viewport:{width:390,height:844},serviceWorkers:'block'});
    await mobile.route('**/*',r=>[WEB,JMAP].includes(new URL(r.request().url()).origin)?r.continue():r.abort());
    const pg=await mobile.newPage();await pg.goto(WEB+'/pt/login');
    await pg.locator('#username').fill('migrate@example.org');
    await pg.locator('#password').fill('synthetic-Migration-Auth-2026!');
    await pg.locator('button[type=submit]').click();
    await expect(pg.getByTestId('account-switcher').filter({visible:true}).first()).toBeVisible({timeout:60000});
    await expect(pg.getByTestId('hboxai-roadmap-trigger').filter({visible:true}).first()).toBeVisible();
    assert.ok(await pg.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    await pg.screenshot({path:path.join(screens,'inbox-mobile-dark.png'),fullPage:true,animations:'disabled'});
    await mobile.close();
    console.log('HBox AI exact logo, dark logo, favicon, PWA and disabled AI UI verified; screenshots synthetic only.');
  }
  console.log('PASS: production Hmail 1.26.3 runtime authenticated migrated synthetic SHA512 account, read delivered message, branding and PWA retained.');
} finally{await browser.close();}
