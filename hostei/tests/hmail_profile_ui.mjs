import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { chromium, expect } from '@playwright/test';

if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') throw Error('Synthetic fixture only');
const WEB='http://127.0.0.1:13000', JMAP='http://127.0.0.1:18080';
const A='alice@example.org', B='bob@example.org', PASS='test-pass-123';
const CORE='urn:ietf:params:jmap:core', MAIL='urn:ietf:params:jmap:mail', META='urn:ietf:params:jmap:metadata';
const NS='org.bulwarkmail.hmail-profile-photo';
const stateFile=process.argv[3], mode=process.argv[2];
assert.ok(['source','post','restored'].includes(mode) && stateFile);

async function jmap(email) {
  const headers={ Authorization:'Basic '+Buffer.from(email+':'+PASS).toString('base64'), 'Content-Type':'application/json' };
  const session=await fetch(JMAP+'/jmap/session',{headers}).then(r=>{assert.ok(r.ok);return r.json()});
  const id=session.primaryAccounts[MAIL];
  assert.ok(id);
  const cap=session.accounts[id].accountCapabilities[META].dataTypes.Mailbox;
  assert.ok(cap.supportsPrivate && cap.supportsVendorNamespaces, 'private metadata capability missing');
  const request=async (methodCalls)=>{
    const r=await fetch(JMAP+'/jmap/',{method:'POST',headers,body:JSON.stringify({using:[CORE,MAIL,META],methodCalls})});
    assert.ok(r.ok,'JMAP HTTP '+r.status);
    return (await r.json()).methodResponses;
  };
  const inbox=(await request([['Mailbox/query',{accountId:id,filter:{role:'inbox'}},'q']]))[0][1].ids[0];
  assert.ok(inbox,'no Inbox');
  const get=async (account=id,box=inbox)=>{
    const r=(await request([['Mailbox/get',{accountId:account,ids:[box],properties:['id','metadata','privateMetadata']},'g']]))[0];
    return {method:r[0],body:r[1],record:r[1].list?.[0]};
  };
  const photo=async ()=>{
    const result=await get();
    assert.equal(result.method,'Mailbox/get');
    assert.ok(result.record && 'privateMetadata' in result.record);
    assert.ok(!result.record.metadata?.[NS], 'profile leaked to shared metadata');
    return result.record.privateMetadata?.[NS]?.jpeg ?? null;
  };
  const patch=async (ns,value)=>{
    const r=(await request([['Mailbox/set',{accountId:id,update:{[inbox]:{['privateMetadata/'+ns]:value}}},'u']]))[0];
    return {ok:r[0]==='Mailbox/set' && Object.hasOwn(r[1].updated??{},inbox),body:r[1]};
  };
  return {id,inbox,photo,get,patch};
}

const browser=await chromium.launch({channel:'chrome',headless:true});
const blocked=new Set();
async function context() {
  const ctx=await browser.newContext({locale:'en-US',serviceWorkers:'block'});
  await ctx.route('**/*',route=>{
    const u=new URL(route.request().url());
    if ([WEB,JMAP].includes(u.origin)) return route.continue();
    blocked.add(u.origin);
    return route.abort();
  });
  if (typeof ctx.routeWebSocket==='function') {
    await ctx.routeWebSocket('**/*',ws=>{
      const u=new URL(ws.url());
      if (u.hostname==='127.0.0.1' && ['13000','18080'].includes(u.port)) ws.connectToServer();
      else {blocked.add(u.origin);ws.close();}
    });
  }
  return ctx;
}
const switcher=p=>p.getByTestId('account-switcher').filter({visible:true}).first();
async function login(p,email,initial=true) {
  if(initial) await p.goto(WEB+'/en/login');
  await p.locator('#username').fill(email,{timeout:60000});
  await p.locator('#password').fill(PASS);
  await p.locator('button[type=submit]').click();
  await expect(switcher(p)).toBeVisible({timeout:60000});
}
async function profile(p) {
  await p.goto(WEB+'/en/settings/account');
  const row=p.getByTestId('hmail-profile-photo');
  await expect(row.getByTestId('hmail-profile-upload')).toBeEnabled({timeout:60000});
  return row;
}
async function png(p,color) {
  return Buffer.from(await p.evaluate(c=>{
    const canvas=document.createElement('canvas');canvas.width=128;canvas.height=128;
    const ctx=canvas.getContext('2d');ctx.fillStyle=c;ctx.fillRect(0,0,128,128);
    return canvas.toDataURL('image/png').split(',')[1];
  },color),'base64');
}
const upload=async(row,buffer,name='avatar.png')=>row.getByTestId('hmail-profile-input').setInputFiles({name,mimeType:'image/png',buffer});
const ownImg=row=>row.locator('img[src^="data:image/jpeg;base64,"]');
const remove=async row=>{await row.getByTestId('hmail-profile-remove').click();await expect(row.getByTestId('hmail-profile-remove')).toHaveCount(0,{timeout:30000});};
async function switchTo(p,email) {
  await switcher(p).click();
  const option=p.locator('[data-testid="account-option"][data-account-email="'+email+'"]').first();
  const id=await option.getAttribute('data-account-id');
  assert.ok(id); await option.click({force:true});
  await expect(switcher(p)).toHaveAttribute('data-active-account-id',id,{timeout:60000});
}
try {
  const a=await jmap(A), b=await jmap(B);
  assert.notEqual(a.id,b.id);
  if (mode==='source') {
    assert.equal(await a.photo(),null);assert.equal(await b.photo(),null);
    const ctx=await context(), p=await ctx.newPage();
    await login(p,A);
    let row=await profile(p);
    await upload(row,await png(p,'#e84141'));
    try { await expect(ownImg(row)).toBeVisible({timeout:30000}); }
    catch(err) { console.log('Synthetic upload diagnostic:',await row.innerText(),'JMAP photo length:',(await a.photo())?.length??0); throw err; }
    const savedA=await ownImg(row).getAttribute('src');
    assert.ok(savedA && savedA.length <=6400);assert.equal(await a.photo(),savedA);
    assert.equal(await b.photo(),null);
    await p.reload();row=await profile(p);
    await expect(ownImg(row)).toHaveAttribute('src',savedA);
    // Invalid signature, then >5 MiB; server value remains byte-identical.
    await upload(row,Buffer.from('<svg/>'));
    await expect(row.getByRole('alert')).toBeVisible();
    assert.equal(await a.photo(),savedA);
    await upload(row,Buffer.alloc(5*1024*1024+1));
    await expect(row.getByRole('alert')).toBeVisible();
    assert.equal(await a.photo(),savedA);
    assert.equal((await a.patch('org.hmailtest.too-large',{padding:'x'.repeat(8193)})).ok,false);
    let quotaRefused=false; const inserted=[];
    try {
      for (let i=0;i<4;i++) {
        const ns='org.hmailtest.quota'+i;
        const result=await a.patch(ns,{padding:'x'.repeat(7000)});
        if (!result.ok) {quotaRefused=true;break;}
        inserted.push(ns);
      }
      assert.ok(quotaRefused,'private metadata aggregate quota not enforced');
      assert.equal(await a.photo(),savedA);
    } finally {
      for (const ns of inserted) assert.ok((await a.patch(ns,null)).ok);
    }
    // Add a real second synthetic login in the same webmail, not merely fetching a different account ID.
    const previousId=await switcher(p).getAttribute('data-active-account-id');
    await switcher(p).click();
    await p.getByTestId('add-account').filter({visible:true}).first().click();
    await login(p,B,false);
    await expect(switcher(p)).not.toHaveAttribute('data-active-account-id',previousId,{timeout:60000});
    row=await profile(p);
    await expect(row.getByTestId('hmail-profile-remove')).toHaveCount(0);
    await expect(ownImg(row)).toHaveCount(0);
    await upload(row,await png(p,'#3d54b7'));
    await expect(ownImg(row)).toBeVisible();
    const savedB=await ownImg(row).getAttribute('src');
    assert.ok(savedB && savedB!==savedA); assert.equal(await b.photo(),savedB);
    assert.equal(await a.photo(),savedA);
    const attempted=await a.get(b.id,b.inbox);
    assert.ok(!JSON.stringify(attempted).includes(savedB),'cross-principal read disclosed private photo');
    await switchTo(p,A);row=await profile(p);
    await expect(ownImg(row)).toHaveAttribute('src',savedA);
    await switchTo(p,B);row=await profile(p);
    await expect(ownImg(row)).toHaveAttribute('src',savedB);
    await remove(row);assert.equal(await b.photo(),null);assert.equal(await a.photo(),savedA);
    await ctx.close();
    const fresh=await context(), page=await fresh.newPage();
    await login(page,A);row=await profile(page);
    await expect(ownImg(row)).toHaveAttribute('src',savedA);
    await fresh.close();
    await fs.writeFile(stateFile,JSON.stringify({savedA}),{mode:0o600});
    console.log('PASS: UI upload, reload, relogin, two login switch, isolation, removal, malformed and large files, metadata quotas.');
  } else {
    const {savedA}=JSON.parse(await fs.readFile(stateFile,'utf8'));
    assert.equal(await a.photo(),savedA,'restored photo differs from pre-checkpoint');
    assert.equal(await b.photo(),null,'removed photo unexpectedly restored');
    const ctx=await context(), p=await ctx.newPage();
    await login(p,A);let row=await profile(p);
    await expect(ownImg(row)).toHaveAttribute('src',savedA);
    await remove(row);assert.equal(await a.photo(),null);
    await p.reload();row=await profile(p);
    await expect(ownImg(row)).toHaveCount(0);
    await ctx.close();
    console.log(mode==='post' ? 'PASS: post-checkpoint photo removal on source.' : 'PASS: encrypted native backup restored pre-point private profile, removal verified after restore/reload.');
  }
  console.log('External browser origins rejected before network:',blocked.size);
} finally {await browser.close();}
