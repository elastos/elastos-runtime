import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {signinFixture, installSigninProviders, sampleMethod, evmAddress, bitcoinAddress, walletconnectAddress} from './lib/wallet-signin-fixture.mjs';
import {requireProductSmokePlaywright, productSmokeLaunchOptions} from './product-smoke-browser.mjs';
import {windowTestOptions} from './lib/walletconnect-window-resources.mjs';

const homeAddress = '0x42e8a1b23597c9d48605f162ab30cd84e9123a71';
const btc = 'bip122:000000000019d6689c085ae165831e93';
const signinOnlyAddress = '0x' + 'ab'.repeat(20);
const bothUsesLine = 'Payments in Wallet · Sign-in managed in System > Accounts';
const signinOnlyLine = 'Sign-in managed in System > Accounts';
const paymentOnlyLine = 'Payments in Wallet · Sign-in available in System > Accounts';
async function setup(engine, width, {empty = false, preload = false, pricesReady} = {}) {
  const fixture = await signinFixture({walletPreload:preload});
  const state = fixture.state;
  state.connected = empty ? [] : [
    {account_id:'home-address', address:homeAddress, chain_namespace:'eip155:20', proof_type:'managed_evm', label:'Home address'},
    {account_id:'app:metamask', address:evmAddress, chain_namespace:'eip155:8453', proof_type:'siwe', connector_id:'wallet-metamask', wallet_display_name:'MetaMask'},
    {account_id:'app:bitcoin', address:bitcoinAddress, chain_namespace:btc, proof_type:'bip322', connector_id:'wallet-unisat', wallet_display_name:'UniSat'},
    {account_id:'app:phone', address:walletconnectAddress, chain_namespace:'eip155:8453', proof_type:'siwe', connector_id:'wallet-walletconnect', wallet_display_name:'Rainbow', wallet_mark:'wallet'},
  ];
  state.methods = [sampleMethod('unisat'), {...sampleMethod('walletconnect'), chain_id:8453}];
  state.balanceValues = {[homeAddress]:{'esc-mainnet':String(125n * 10n**18n), 'base-mainnet':String(5n * 10n**17n)}};
  state.passkeyCount = 2;
  let browser, context;
  try {
    browser = await requireProductSmokePlaywright()[engine].launch({headless:true, ...(engine === 'chromium' ? productSmokeLaunchOptions() : {})});
    context = await browser.newContext({viewport:{width, height:1000}, reducedMotion:'reduce'});
    await context.addInitScript(installSigninProviders, {evmAddress, bitcoinAddress, theme:'light'});
    const page = await context.newPage(); page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(15000);
    const errors = [], requests = []; page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => requests.push(new URL(request.url())));
    if (pricesReady) await page.route('**/api/wallet/prices**', async route => {
      await pricesReady;
      await route.continue();
    });
    await page.goto(fixture.origin + '/home/');
    await page.waitForFunction(() => window.fixtureReady);
    await page.evaluate(() => {walletFixture.chain=8453; window.showFixtureApps();});
    const wallet=page.frameLocator('iframe[title=wallet]'), system=page.frameLocator('iframe[title=system]');
    await wallet.locator('#wallet-account-state').filter({hasText: empty ? '0 addresses' : '4 addresses'}).waitFor({state:'attached'});
    const show = target => page.evaluate(target => document.querySelector('#show-'+target).click(), target);
    const refresh = () => page.evaluate(() => {
      for (const title of ['wallet', 'system']) {
        document.querySelector(`iframe[title=${title}]`)?.contentWindow.postMessage({type:'home:wallet-signin-changed'}, '*');
      }
    });
    return {fixture, browser, context, page, wallet, system, errors, requests, show, refresh,
      close:async()=>{await context.close(); await browser.close(); await fixture.close();}};
  } catch(error) {await context?.close(); await browser?.close(); await fixture.close(); throw error;}
}

for (const engine of ['chromium','webkit']) for (const width of [1440,390]) {
  test(`Wallet keeps Remove under the pointer when prices arrive in ${engine} at ${width}`, windowTestOptions(engine,30000), async()=>{
    const prices=Promise.withResolvers();
    const f=await setup(engine,width,{pricesReady:prices.promise});
    try {
      await f.show('wallet');
      const remove=f.wallet.locator('[data-wallet-remove-account="app:phone"]');
      await remove.scrollIntoViewIfNeeded();
      const box=await remove.boundingBox();
      await f.page.mouse.move(box.x+box.width/2,box.y+box.height/2);
      await f.page.mouse.down();
      prices.resolve();
      await f.wallet.locator('#wallet-balance-state').filter({hasText:'Prices unavailable.'}).waitFor();
      const after=await remove.boundingBox();
      await f.page.mouse.up();
      assert.deepEqual(after,box,'The price notice keeps the signer control in place');
      await f.wallet.getByRole('button',{name:'Cancel',exact:true}).click();
      assert(f.fixture.state.connected.some(account=>account.account_id==='app:phone'));
      assert.deepEqual(f.errors,[]);
    } finally {prices.resolve(); await f.close();}
  });

  test(`rc.1 Wallet dashboard and System ownership in ${engine} at ${width}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,width,{empty:true});
    try {
      await f.show('wallet');
      await f.wallet.getByText('Total balance',{exact:true}).waitFor();
      await f.wallet.locator('#wallet-create-cta').waitFor();
      await f.wallet.getByRole('heading',{name:'Addresses',exact:true}).waitFor();
      await f.wallet.getByRole('heading',{name:'Wallets & signers',exact:true}).waitFor();
      assert.equal(await f.wallet.locator('#wallet-inventory').count(),0);
      assert.equal(await f.wallet.getByRole('button',{name:'Add wallet for apps',exact:true}).count(),0);
      await f.wallet.getByRole('link',{name:'System > Accounts',exact:true}).click();
      await f.system.getByRole('heading',{name:'Wallets for sign-in',exact:true}).waitFor();
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
}

for (const engine of ['chromium','webkit']) {
  test(`restored Wallet never shows partial USD total when only ELA is priced in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.connected=[
        {account_id:'home-address', address:homeAddress, chain_namespace:'eip155:20', proof_type:'managed_evm', label:'Home address'},
      ];
      f.fixture.state.methods=[];
      f.fixture.state.balanceValues={[homeAddress]:{
        'esc-mainnet':String(15n * 10n**17n),
        'base-mainnet':String(9997858n * 10n**12n),
      }};
      await f.page.route('**/api/wallet/prices**', route=>route.fulfill({
        status:200,
        contentType:'application/json',
        headers:{'access-control-allow-origin':'*'},
        body:JSON.stringify({prices:{ELA:{usd:2,change24h:1.5}},stale:false}),
      }));
      await f.show('wallet'); await f.refresh();
      const total=f.wallet.locator('#wallet-total-balance');
      await f.wallet.locator('#wallet-assets').getByText('9.997858 ETH',{exact:true}).waitFor();
      await f.wallet.locator('#wallet-assets').getByText('1.5 ELA',{exact:true}).waitFor();
      await f.wallet.locator('#wallet-balance-state').filter({hasText:'Prices unavailable.'}).waitFor();
      const heroText=await total.textContent();
      assert.equal(heroText,'—');
      assert.doesNotMatch(heroText,/\$3/);
      const cardBalance=await f.wallet.locator('[data-wallet-account-detail="home-address"] .wallet-card-balance').textContent();
      assert.equal(cardBalance,'—');
      assert.doesNotMatch(cardBalance,/\$3/);
      assert.equal(await f.wallet.locator('#wallet-balance-state').textContent(),'Prices unavailable.');
      assert.equal(await f.wallet.locator('#wallet-delta').evaluate(node=>node.hidden),true);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet never drops failed USDC balance or shows partial USD total in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.connected=[
        {account_id:'home-address', address:homeAddress, chain_namespace:'eip155:20', proof_type:'managed_evm', label:'Home address'},
      ];
      f.fixture.state.methods=[];
      f.fixture.state.balanceValues={[homeAddress]:{
        'esc-mainnet':String(12n * 10n**18n),
        'base-mainnet':String(15n * 10n**17n),
      }};
      let usdcAvailable=false;
      await f.page.route('**/api/wallet/prices**', route=>route.fulfill({
        status:200,
        contentType:'application/json',
        headers:{'access-control-allow-origin':'*'},
        body:JSON.stringify({prices:{ETH:{usd:3000,change24h:1},ELA:{usd:2,change24h:1},USDC:{usd:1,change24h:0}},stale:false}),
      }));
      await f.page.route('**/api/apps/wallet/wallet/token-balance**', route=>{
        if(!usdcAvailable){
          return route.fulfill({
            status:503,
            contentType:'application/json',
            headers:{'access-control-allow-origin':'*'},
            body:JSON.stringify({status:'error',message:'Balance unavailable'}),
          });
        }
        return route.fulfill({
          status:200,
          contentType:'application/json',
          headers:{'access-control-allow-origin':'*'},
          body:JSON.stringify({status:'ok',data:{balance_hex:'0x1dcd6500'}}),
        });
      });
      await f.show('wallet'); await f.refresh();
      const total=f.wallet.locator('#wallet-total-balance');
      await f.wallet.locator('[data-wallet-account-detail="home-address"] .wallet-chip').filter({hasText:'USDC unavailable'}).waitFor();
      assert.equal(await total.textContent(),'—');
      assert.equal(await f.wallet.locator('#wallet-balance-state').textContent(),'Couldn’t load USDC.');
      assert.equal(await f.wallet.locator('#wallet-delta').isVisible(),false);
      const cardBalance=await f.wallet.locator('[data-wallet-account-detail="home-address"] .wallet-card-balance').textContent();
      assert.equal(cardBalance,'—');
      assert.doesNotMatch(cardBalance,/\$4,524/);
      usdcAvailable=true;
      await f.wallet.locator('#wallet-balance-retry').click();
      await total.filter({hasText:'$5,024'}).waitFor();
      assert.equal(await f.wallet.locator('#wallet-balance-state').evaluate(node=>node.hidden),true);
      await f.wallet.locator('[data-wallet-account-detail="home-address"] .wallet-chip').filter({hasText:'500 USDC'}).waitFor();
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet distinguishes an unavailable ELA balance from zero in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      const unavailableNetworks=new Set(['esc-mainnet']);
      await f.page.route('**/api/provider/chain/balance', route=>{
        const {network,address}=route.request().postDataJSON();
        if(address!==homeAddress||!unavailableNetworks.has(network))return route.continue();
        return route.fulfill({headers:{'access-control-allow-origin':'*'},json:{status:'error',message:'private provider detail'}});
      });
      f.fixture.state.balanceValues[homeAddress]['esc-mainnet']='0';
      await f.show('wallet'); await f.refresh();
      const ela=f.wallet.locator('.wallet-asset-row').filter({hasText:'Elastos Smart Chain'});
      const total=f.wallet.locator('#wallet-total-balance');
      const status=f.wallet.locator('#wallet-balance-state');
      await ela.getByText('Unavailable',{exact:true}).waitFor();
      assert.equal(await total.textContent(),'—');
      assert.equal(await status.textContent(),'Couldn’t load ELA.');
      assert.doesNotMatch(await f.wallet.locator('.wallet-page').innerText(),/private provider detail/);
      await f.wallet.locator('#wallet-assets').getByText('0.5 ETH',{exact:true}).waitFor();
      await f.wallet.getByRole('button',{name:'Hide balances'}).click();
      assert.equal(await total.textContent(),'••••••');
      assert.equal(await f.wallet.locator('#wallet-balance-retry').isVisible(),false);
      assert.equal(await status.isVisible(),false);
      assert.doesNotMatch(await f.wallet.locator('.wallet-page').innerText(),/0\.5 ETH/);
      await f.wallet.getByRole('button',{name:'Show balances'}).click();
      unavailableNetworks.add('base-mainnet');
      await f.refresh();
      await status.filter({hasText:'Couldn’t load balances.'}).waitFor();
      assert.equal(await total.textContent(),'—');
      unavailableNetworks.clear();
      await f.wallet.locator('#wallet-balance-retry').click();
      await ela.getByText('0 ELA',{exact:true}).waitFor();
      assert.equal(await total.textContent(),'—');
      assert.equal(await status.textContent(),'Prices unavailable.');
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet keeps BTC selected when its price is missing in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.connected=[
        {account_id:'home-address', address:homeAddress, chain_namespace:'eip155:20', proof_type:'managed_evm', label:'Home address'},
      ];
      f.fixture.state.methods=[];
      f.fixture.state.balanceValues={[homeAddress]:{
        'esc-mainnet':String(12n * 10n**18n),
        'base-mainnet':String(15n * 10n**17n),
      }};
      await f.page.route('**/api/wallet/prices**', route=>route.fulfill({
        status:200,
        contentType:'application/json',
        headers:{'access-control-allow-origin':'*'},
        body:JSON.stringify({prices:{ETH:{usd:3000,change24h:0},ELA:{usd:2,change24h:0}},stale:false}),
      }));
      await f.show('wallet'); await f.refresh();
      const total=f.wallet.locator('#wallet-total-balance');
      await total.filter({hasText:'$4,524'}).waitFor();
      assert.notEqual((await total.textContent()).trim(),'—');
      await f.wallet.locator('#wallet-settings-open').click();
      await f.wallet.locator('#wallet-currency-settings [data-wallet-currency="btc"]').click();
      await f.wallet.getByRole('button',{name:'Close settings',exact:true}).click();
      await f.wallet.locator('#wallet-balance-state').filter({hasText:'BTC price unavailable.'}).waitFor();
      assert.equal(await total.textContent(),'—');
      assert.equal(await f.wallet.locator('#wallet-delta').isVisible(),false);
      await f.page.route('**/api/wallet/prices**', route=>route.fulfill({
        headers:{'access-control-allow-origin':'*'},
        json:{prices:{ETH:{usd:3000},ELA:{usd:2},BTC:{usd:30000}},stale:false},
      }));
      await f.wallet.locator('#wallet-balance-retry').click();
      await total.filter({hasText:'₿ 0.1508'}).waitFor();
      await f.wallet.locator('#wallet-settings-open').click();
      await f.wallet.locator('#wallet-currency-settings [data-wallet-currency="ela"]').click();
      await f.wallet.getByRole('button',{name:'Close settings',exact:true}).click();
      await total.filter({hasText:'2,262 ELA'}).waitFor();
      assert.equal(await f.wallet.locator('#wallet-assets').getByText('12 ELA',{exact:true}).count(),1);
      assert.equal(await f.wallet.locator('#wallet-balance-retry').isVisible(),false);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`restored Wallet keeps ESC and Base balances separate in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      await f.show('wallet');
      const card=f.wallet.locator('[data-wallet-account-detail="home-address"]');
      await card.locator('.wallet-chip').filter({hasText:/125 ELA$/}).waitFor();
      await card.locator('.wallet-chip').filter({hasText:/0\.5 ETH$/}).waitFor();
      assert.equal(await f.wallet.locator('#wallet-accounts .wallet-account').count(),4);
      assert.equal(await f.wallet.locator('[data-wallet-account-detail="home-address"]').count(),1);
      f.fixture.state.balanceValues[homeAddress]['base-mainnet']=String(75n*10n**16n);
      await f.refresh(); await card.locator('.wallet-chip').filter({hasText:/0\.75 ETH$/}).waitFor();
      assert.equal(await card.locator('.wallet-chip').filter({hasText:/125 ELA$/}).count(),1);
      f.fixture.state.connected.push({...f.fixture.state.connected[0], account_id:'home-base', chain_namespace:'eip155:8453'});
      await f.refresh(); await f.wallet.locator('#wallet-account-state').filter({hasText:'4 addresses'}).waitFor();
      assert.equal(await f.wallet.locator('[data-wallet-account-detail="home-address"]').count(),1);
      f.fixture.state.balanceValues[homeAddress]['base-mainnet']='0'; await f.refresh();
      await card.locator('.wallet-chip').filter({hasText:/0\.75 ETH$/}).waitFor({state:'detached'});
      assert.equal(await card.locator('.wallet-chip').filter({hasText:/125 ELA$/}).count(),1);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`restored Wallet requests market prices only when shown in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390,{empty:true});
    try {
      const reads=f.requests;
      await f.show('wallet'); await f.refresh();
      await f.wallet.locator('#wallet-create-cta').waitFor();
      await f.wallet.locator('#wallet-connect-cta').click();
      await f.wallet.locator('#wallet-methods [data-wallet-open-method="wallet-walletconnect"]').waitFor();
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/apps/wallet-walletconnect/internet' && call.body).length,0);
      assert(reads.some(url=>url.pathname==='/api/wallet/prices' && url.searchParams.get('request_access')==='true'),'visible Wallet requests market-price approval as in rc.1');
      f.fixture.state.internetStatus='required'; f.fixture.state.wcConnected=false;
      await f.wallet.locator('#wallet-methods [data-wallet-open-method="wallet-walletconnect"]').click();
      const connector=f.page.frameLocator('iframe[data-target=wallet-walletconnect]');
      await connector.getByRole('button',{name:'Connect wallet',exact:true}).waitFor();
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/apps/wallet-walletconnect/internet' && call.body).length,0);
      await connector.getByRole('button',{name:'Connect wallet',exact:true}).click();
      await connector.getByText(/Allow WalletConnect.*internet/).first().waitFor();
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/apps/wallet-walletconnect/internet' && call.body?.action==='request').length,1);
      assert.equal(f.fixture.state.calls.filter(call=>call.path.endsWith('/relay-admission')).length,0);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`preloaded Wallet waits for its visible rail before requesting prices in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390,{empty:true,preload:true});
    try {
      const hiddenRefresh=f.page.waitForResponse(response=>new URL(response.url()).pathname==='/api/wallet/prices' && !new URL(response.url()).searchParams.has('request_access'));
      await f.refresh();
      await hiddenRefresh;
      assert.equal(f.requests.filter(url=>url.searchParams.get('request_access')==='true').length,0,'preload and hidden refresh keep price approval quiet');
      const shownRead=f.page.waitForResponse(response=>new URL(response.url()).searchParams.get('request_access')==='true');
      // The real Home GUI is sandboxed. Its refresh arrives from a null origin.
      await f.wallet.locator('body').evaluate(()=>dispatchEvent(new MessageEvent('message',{source:parent,origin:'null',data:{type:'elastos:wallet-refresh'}})));
      await shownRead;
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`restored Wallet signer removal keeps sign-in owned by System in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,1440);
    try {
      await f.show('wallet');
      // The address count appears before the first balances and while Wallet is opening.
      await f.wallet.locator('[data-wallet-account-detail="home-address"] .wallet-chip').filter({hasText:/0\.5 ETH$/}).waitFor();
      const phone=f.wallet.locator(`#wallet-methods [data-wallet-inventory-id="eip155:8453:${walletconnectAddress}"]`);
      await phone.getByText(bothUsesLine,{exact:true}).waitFor();
      assert.equal(await f.wallet.getByRole('switch').count(),0);
      assert.equal(await f.wallet.locator('#wallet-signin-actions').count(),0);
      const methods=structuredClone(f.fixture.state.methods);
      const remove=f.wallet.locator('[data-wallet-remove-account="app:phone"]');
      await remove.scrollIntoViewIfNeeded();
      await remove.click(); await f.wallet.getByRole('button',{name:'Cancel',exact:true}).click();
      assert(f.fixture.state.connected.some(account=>account.account_id==='app:phone'));
      await remove.click(); await f.wallet.locator('#wallet-modal').getByRole('button',{name:'Remove',exact:true}).click();
      await remove.waitFor({state:'detached'});
      assert.deepEqual(f.fixture.state.methods,methods);
      assert(f.fixture.state.connected.some(account=>account.account_id==='app:metamask'));
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/auth/passkey-step-up/complete').length,1);
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/auth/wallet-methods/begin').length,0);
      await f.wallet.getByRole('link',{name:'System > Accounts',exact:true}).click();
      await f.system.getByRole('button',{name:'Remove from sign-in',exact:true}).nth(1).waitFor();
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`rc.2 System add, remove and Open Wallet survive the restore in ${engine}`, windowTestOptions(engine,45000), async()=>{
    const f=await setup(engine,1440);
    try {
      await f.system.getByRole('heading',{name:'Wallets for sign-in',exact:true}).waitFor();
      await f.system.getByRole('button',{name:'Add wallet',exact:true}).click();
      const dialog=f.page.locator('.signin-dialog');
      await dialog.locator('.connection-option').filter({hasText:'MetaMask'}).click();
      await dialog.getByRole('button',{name:'Sign message',exact:true}).click();
      await dialog.getByRole('button',{name:'Approve with passkey',exact:true}).click();
      await f.system.getByText('MetaMask added for sign-in.',{exact:true}).waitFor();
      assert.equal(f.fixture.state.methods.length,3);
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/auth/passkey-step-up/complete').length,1);
      await f.system.locator('[data-wallet-method]').filter({hasText:'MetaMask'}).getByRole('link',{name:'Open Wallet',exact:true}).click();
      await f.wallet.locator('#wallet-account-card-address').filter({hasText:'0x1212'}).waitFor();
      const metamaskRow=f.wallet.locator('#wallet-methods [data-wallet-inventory-id]').filter({hasText:'0x1212'});
      await metamaskRow.getByText(bothUsesLine,{exact:true}).waitFor();
      await f.wallet.getByRole('link',{name:'System > Accounts',exact:true}).click();
      await f.system.locator('[data-wallet-method]').filter({hasText:'MetaMask'}).getByRole('button',{name:'Remove from sign-in',exact:true}).click();
      await f.system.locator('[data-wallet-method]').filter({hasText:'MetaMask'}).waitFor({state:'detached'});
      assert(f.fixture.state.connected.some(account=>account.connector_id==='wallet-metamask'));
      await f.system.getByText('Sign-in can be added through Add wallet',{exact:true}).waitFor();
      await f.show('wallet');
      await metamaskRow.getByText(paymentOnlyLine,{exact:true}).waitFor();
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/auth/passkey-step-up/complete').length,2);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`restored signer controls survive a balance refresh during a press in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      await f.show('wallet');
      const control=f.wallet.locator('#wallet-methods [data-wallet-open-method="wallet-metamask"]');
      await control.scrollIntoViewIfNeeded(); const box=await control.boundingBox();
      await f.page.mouse.move(box.x+box.width/2,box.y+box.height/2); await f.page.mouse.down();
      f.fixture.state.balanceValues[homeAddress]['base-mainnet']=String(75n*10n**16n); await f.refresh();
      await f.wallet.locator('[data-wallet-account-detail="home-address"]').locator('.wallet-chip').filter({hasText:/0\.75 ETH$/}).waitFor({state:'attached'});
      await f.page.mouse.up();
      await f.page.locator('iframe[data-target=wallet-metamask]').waitFor();
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`unavailable WalletConnect stays hidden and saved connectors remain visible in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.walletconnectAvailable=false; await f.show('wallet'); await f.refresh();
      await f.wallet.locator('#wallet-methods [data-wallet-open-method="wallet-walletconnect"]').waitFor({state:'detached'});
      assert.equal(await f.wallet.locator('#wallet-methods').getByText('Rainbow',{exact:true}).count(),1);
      assert.equal(await f.wallet.locator('#wallet-methods [data-wallet-open-method="wallet-metamask"]').count(),1);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
}

for (const engine of ['chromium','webkit']) {
  test(`System opens the restored signer area for a sign-in-only wallet in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.connected=f.fixture.state.connected.filter(account=>account.connector_id!=='wallet-walletconnect');
      await f.system.locator('[data-wallet-method]').filter({hasText:'WalletConnect'}).getByRole('link',{name:'Open Wallet',exact:true}).click();
      await f.wallet.locator('#wallet-account-state').filter({hasText:'3 addresses'}).waitFor();
      const expectedId=`eip155:8453:${walletconnectAddress}`;
      await f.wallet.locator(`#wallet-methods [data-wallet-inventory-id="${expectedId}"].is-highlighted`).waitFor();
      const row=f.wallet.locator(`#wallet-methods [data-wallet-inventory-id="${expectedId}"]`);
      assert.equal(await row.getByText(signinOnlyLine,{exact:true}).count(),1);
      const readBounds=()=>row.evaluate(node=>({top:node.getBoundingClientRect().top,bottom:node.getBoundingClientRect().bottom,height:innerHeight,id:node.dataset.walletInventoryId}));
      let bounds=await readBounds();
      for (let i=0; i<40 && !(bounds.top<bounds.height && bounds.bottom>0); i++) {
        await new Promise(resolve=>setTimeout(resolve,50));
        bounds=await readBounds();
      }
      assert(bounds.top<bounds.height && bounds.bottom>0,'the sign-in-only row is in view');
      assert.equal(bounds.id,`eip155:8453:${walletconnectAddress}`);
      assert.equal(await f.wallet.getByRole('switch').count(),0);
      assert.equal(f.fixture.state.calls.filter(call=>call.path==='/api/auth/wallet-methods/begin').length,0);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet and System share one inventory identity in ${engine}`, windowTestOptions(engine,45000), async()=>{
    const f=await setup(engine,1440);
    try {
      f.fixture.state.methods=[
        ...f.fixture.state.methods,
        {...sampleMethod('metamask'),address:signinOnlyAddress,proof_binding_id:'wallet:metamask-signin-only'},
      ];
      await f.refresh();
      await f.show('wallet');
      const methods=f.wallet.locator('#wallet-methods');
      await methods.getByText(signinOnlyLine,{exact:true}).waitFor();
      await methods.getByText(paymentOnlyLine,{exact:true}).waitFor();
      await methods.getByText(bothUsesLine,{exact:true}).first().waitFor();
      const signinRow=methods.locator('[data-wallet-inventory-id]').filter({hasText:signinOnlyAddress.slice(0,6)});
      await signinRow.waitFor();
      assert.equal(await signinRow.getByRole('button',{name:'Remove',exact:true}).count(),0);
      assert.match(await signinRow.locator('.wallet-card-name').textContent(),/MetaMask|Your wallet/);
      await f.wallet.getByRole('link',{name:'System > Accounts',exact:true}).click();
      const systemSignin=f.system.locator('[data-wallet-inventory-id]').filter({hasText:signinOnlyAddress.slice(0,6)});
      await systemSignin.getByRole('button',{name:'Remove from sign-in',exact:true}).waitFor();
      await f.system.getByText('Sign-in can be added through Add wallet',{exact:true}).waitFor();
      await f.system.getByText('Payment address with passkey ownership',{exact:true}).waitFor();
      await f.system.getByRole('button',{name:'Remove from sign-in',exact:true}).first().waitFor();
      const paymentMeta=f.wallet.locator('#wallet-methods [data-wallet-remove-account="app:metamask"]');
      await f.show('wallet');
      await paymentMeta.waitFor();
      await paymentMeta.click();
      await f.wallet.locator('#wallet-modal').getByRole('button',{name:'Remove',exact:true}).click();
      await paymentMeta.waitFor({state:'detached'});
      await methods.getByText(paymentOnlyLine,{exact:true}).waitFor({state:'detached'});
      await f.wallet.getByRole('link',{name:'System > Accounts',exact:true}).click();
      await f.system.locator('[data-wallet-method]').filter({hasText:'MetaMask'}).getByRole('button',{name:'Remove from sign-in',exact:true}).waitFor();
      assert(f.fixture.state.methods.some(method=>method.proof_binding_id==='wallet:metamask-signin-only'));
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet loads payment rows when inventory is unavailable in ${engine}`, windowTestOptions(engine,30000), async()=>{
    const f=await setup(engine,390);
    try {
      f.fixture.state.inventoryFailed=true;
      await f.show('wallet');
      await f.refresh();
      await f.wallet.locator('#wallet-account-state').filter({hasText:'4 addresses'}).waitFor();
      await f.wallet.locator('#wallet-methods [data-wallet-remove-account="app:metamask"]').waitFor();
      assert.equal(await f.wallet.getByText(signinOnlyLine,{exact:true}).count(),0);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
  test(`Wallet Remove targets the inventory entry network in ${engine}`, windowTestOptions(engine,45000), async()=>{
    const f=await setup(engine,1440,{empty:true});
    try {
      f.fixture.state.connected=[
        {account_id:'esc', address:evmAddress, chain_namespace:'eip155:20', proof_type:'siwe', connector_id:'wallet-metamask', wallet_display_name:'MetaMask'},
      ];
      f.fixture.state.methods=[{...sampleMethod('metamask'),address:evmAddress,chain_id:8453,proof_binding_id:'wallet:metamask-base'}];
      await f.refresh();
      await f.show('wallet');
      const escId=`eip155:20:${evmAddress}`;
      const baseId=`eip155:8453:${evmAddress}`;
      const escRow=f.wallet.locator(`#wallet-methods [data-wallet-inventory-id="${escId}"]`);
      const baseRow=f.wallet.locator(`#wallet-methods [data-wallet-inventory-id="${baseId}"]`);
      await escRow.getByText(paymentOnlyLine,{exact:true}).waitFor();
      await baseRow.getByText(signinOnlyLine,{exact:true}).waitFor();
      assert.equal(await escRow.locator('[data-wallet-remove-account="esc"]').count(),1);
      assert.equal(await baseRow.getByRole('button',{name:'Remove',exact:true}).count(),0);
      f.fixture.state.connected=[
        {account_id:'esc', address:evmAddress, chain_namespace:'eip155:20', proof_type:'siwe', connector_id:'wallet-metamask', wallet_display_name:'MetaMask'},
        {account_id:'base', address:evmAddress, chain_namespace:'eip155:8453', proof_type:'siwe', connector_id:'wallet-metamask', wallet_display_name:'MetaMask'},
      ];
      f.fixture.state.methods=[];
      await f.refresh();
      const escPayment=f.wallet.locator('#wallet-methods [data-wallet-remove-account="esc"]');
      const basePayment=f.wallet.locator('#wallet-methods [data-wallet-remove-account="base"]');
      await escPayment.waitFor();
      await basePayment.waitFor();
      await basePayment.click();
      await f.wallet.locator('#wallet-modal').getByRole('button',{name:'Remove',exact:true}).click();
      await basePayment.waitFor({state:'detached'});
      assert(f.fixture.state.connected.some(account=>account.account_id==='esc'));
      assert.equal(f.fixture.state.connected.some(account=>account.account_id==='base'), false);
      await escPayment.click();
      await f.wallet.locator('#wallet-modal').getByRole('button',{name:'Remove',exact:true}).click();
      await escPayment.waitFor({state:'detached'});
      assert.equal(f.fixture.state.connected.some(account=>account.account_id==='esc'), false);
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
}

for (const width of [1440, 390]) {
  test(`inventory screenshots at ${width}`, windowTestOptions('chromium', 45000), async()=>{
    const dir = process.env.WALLET_INVENTORY_SCREENSHOT_DIR;
    if (!dir) return;
    const f=await setup('chromium', width);
    try {
      f.fixture.state.methods=[
        ...f.fixture.state.methods,
        {...sampleMethod('metamask'),address:signinOnlyAddress,proof_binding_id:'wallet:metamask-signin-only'},
      ];
      await f.refresh();
      await mkdir(dir, {recursive:true});
      await f.show('wallet');
      await f.wallet.getByText(signinOnlyLine,{exact:true}).waitFor();
      await f.wallet.getByText(paymentOnlyLine,{exact:true}).waitFor();
      await f.wallet.locator('#wallet-signers').evaluate(node => node.scrollIntoView({block:'start'}));
      await f.page.screenshot({path:join(dir, `wallet-${width}.png`), fullPage:true});
      await f.show('system');
      await f.system.getByText('Sign-in can be added through Add wallet',{exact:true}).waitFor();
      await f.system.getByText('Payment address with passkey ownership',{exact:true}).waitFor();
      await f.system.locator('.system-signin-wallets').scrollIntoViewIfNeeded();
      await f.page.screenshot({path:join(dir, `system-${width}.png`), fullPage:true});
      assert.deepEqual(f.errors,[]);
    } finally {await f.close();}
  });
}
