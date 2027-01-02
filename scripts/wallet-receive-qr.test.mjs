import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {signinFixture, installSigninProviders} from './lib/wallet-signin-fixture.mjs';
import {requireProductSmokePlaywright, productSmokeLaunchOptions} from './product-smoke-browser.mjs';
import {windowTestOptions} from './lib/walletconnect-window-resources.mjs';
import QRCode from '../capsules/wallet-walletconnect/browser/qrcode.mjs';

const addresses = {
  evm: '0x42e8a1b23597c9d48605f162ab30cd84e9123a71',
  bitcoin: 'bc1qw4tn3ck5fvg4xx22dm7a8n7n8j7k4qp99f8r2d',
};
// Match Runtime's SVG geometry and three-module border, using a real encoder.
function receiveSvg(address) {
  const {modules} = QRCode.create(address, {errorCorrectionLevel:'M'});
  const size = modules.size + 6;
  let path = '';
  for (let y=0; y<modules.size; y++) for (let x=0; x<modules.size; x++) {
    if (modules.get(y,x)) path += `M${x+3} ${y+3}h1v1h-1z`;
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges" role="img" aria-label="Receive address QR"><rect width="100%" height="100%" fill="white"/><path d="${path}" fill="black"/></svg>`;
}

for (const engine of ['chromium','webkit']) for (const width of [1440,390]) {
  test(`Receive QR size and quiet zone in ${engine} at ${width}`, windowTestOptions(engine,30000), async () => {
    const fixture = await signinFixture({port:8082});
    let browser, context;
    try {
      browser = await requireProductSmokePlaywright()[engine].launch({headless:true, ...(engine==='chromium'?productSmokeLaunchOptions():{})});
      context = await browser.newContext({viewport:{width,height:width===390?844:1000}, reducedMotion:'reduce'});
      await context.addInitScript(installSigninProviders, {evmAddress:addresses.evm,bitcoinAddress:addresses.bitcoin,theme:'dark'});
      await context.route('**/api/wallet/qr', route => route.fulfill({json:{svg:receiveSvg(route.request().postDataJSON().address)}}));
      if (process.env.WALLET_QR_BASE_CSS) {
        await context.route('**/apps/wallet/style.css*', async route=>route.fulfill({contentType:'text/css',body:await readFile(process.env.WALLET_QR_BASE_CSS)}));
      }
      const page = await context.newPage();
      const errors=[]; page.on('pageerror', error=>errors.push(error.message));
      page.setDefaultTimeout(5000);
      page.setDefaultNavigationTimeout(15000);
      const measurements=[];
      for (const [kind,address] of Object.entries(addresses)) {
        fixture.state.connected=[{account_id:'qr-address',address,label:kind==='evm'?'EVM address':'Bitcoin address',chain_namespace:kind==='evm'?'eip155:20':'bip122:000000000019d6689c085ae165831e93',proof_type:kind==='evm'?'managed_evm':'managed_btc'}];
        await page.goto(fixture.origin+'/home/');
        await page.waitForFunction(()=>window.fixtureReady);
        await page.evaluate(()=>window.showFixtureApps());
        await page.evaluate(()=>document.querySelector('#show-wallet').click());
        const wallet=page.frameLocator('iframe[title=wallet]');
        await wallet.locator('#wallet-receive').click();
        for (const entry of ['hero','account']) {
          if (entry==='account') {
            await wallet.getByRole('button',{name:'Done',exact:true}).click();
            await wallet.locator('[data-wallet-account-menu="qr-address"]').click();
            await wallet.getByRole('button',{name:/Receive.*Show QR code/}).click();
          }
          const qr=wallet.locator('.wallet-qr:visible');
          await qr.locator('svg').waitFor();
          await page.evaluate(()=>document.fonts.ready);
          await page.evaluate(()=>scrollTo(0,0));
          await wallet.locator('html').evaluate(()=>scrollTo(0,0));
          if (entry==='account') await qr.evaluate(tile=>tile.closest('[role=dialog]').scrollIntoView({block:'start'}));
          const facts=await qr.evaluate(tile=>{
            const svg=tile.querySelector('svg'), symbol=svg.querySelector('path');
            const t=tile.getBoundingClientRect(), s=svg.getBoundingClientRect(), b=symbol.getBBox();
            const module=s.width/svg.viewBox.baseVal.width;
            const quiet=[s.left-t.left+b.x*module,s.top-t.top+b.y*module,t.right-s.left-(b.x+b.width)*module,t.bottom-s.top-(b.y+b.height)*module];
            const host=tile.closest('[role=dialog]');
            const rows=[...tile.parentElement.children].filter(e=>e.getBoundingClientRect().height).map(e=>e.getBoundingClientRect());
            const gaps=rows.slice(1).map((r,i)=>r.top-rows[i].bottom);
            return {tile:{x:t.x,y:t.y,width:t.width,height:t.height},svg:{x:s.x,y:s.y,width:s.width,height:s.height},module,quiet,quietModules:quiet.map(v=>v/module),gaps,headingTop:host.querySelector('h2').getBoundingClientRect().top,doneBottom:host.querySelector('.wallet-modal-actions button').getBoundingClientRect().bottom,viewportHeight:innerHeight,background:getComputedStyle(tile).backgroundColor,crisp:getComputedStyle(svg).shapeRendering,viewport:innerWidth,hostText:host.innerText,controls:[...host.querySelectorAll('button')].map(b=>b.textContent),overflow:document.documentElement.scrollWidth>innerWidth};
          });
          measurements.push({kind,address,entry,...facts});
          if (process.env.WALLET_QR_PICTURES) {
            const dir=process.env.WALLET_QR_PICTURES;
            await mkdir(dir,{recursive:true});
            const stem=`${process.env.WALLET_QR_PHASE||'after'}-${kind}-${entry}-${engine}-${width}`;
            await page.screenshot({path:join(dir,stem+'.png'),animations:'disabled'});
            await writeFile(join(dir,stem+'.json'),JSON.stringify(measurements.at(-1),null,2)+'\n');
          }
          // Baseline capture still exercises both paths before the regression assertion.
        }
      }
      assert.deepEqual(errors,[]);
      for (const facts of measurements) {
        assert(facts.svg.width>=180, `${facts.kind}/${facts.entry}: QR is ${facts.svg.width}px, expected at least 180px`);
        assert(Math.min(...facts.quietModules)>=4, `${facts.kind}/${facts.entry}: quiet zone ${facts.quietModules}`);
        assert.equal(facts.background,'rgb(255, 255, 255)');
        assert.equal(facts.crisp,'crispedges');
        assert.equal(facts.overflow,false);
        assert(Math.abs(facts.tile.x+facts.tile.width/2-facts.viewport/2)<2, 'QR is centered');
        assert(facts.controls.includes('Done'));
        assert(facts.headingTop>=0 && facts.doneBottom<=facts.viewportHeight, 'Capture shows the heading and Done');
        assert(facts.gaps.every(gap=>Math.abs(gap-16)<1), `Receive rows have even spacing: ${facts.gaps}`);
      }
    } finally {
      await context?.close(); await browser?.close(); await fixture.close();
    }
  });
}
