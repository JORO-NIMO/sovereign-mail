/* Optional real browser test. Requires Playwright and a Chromium installation. */
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM || undefined});
  try {
    const context = await browser.newContext({ viewport: {width: 1280, height: 800} });
    const pages = [await context.newPage(), await context.newPage()];
    const a=pages[0], b=pages[1];
    await Promise.all(pages.map((page, i) => page.goto('http://127.0.0.1:' + (8081+i))));
    await a.getByText('alice@alpha.test', {exact:true}).waitFor();
    await b.getByText('bob@beta.test', {exact:true}).waitFor();
    const unique = 'Dashboard check ' + Date.now();
    async function seek(page, title) {
      const row = page.getByRole('button', {name:new RegExp(title)});
      for (let i=0; i<20; i++) {
        if (await row.isVisible()) { await row.click(); return; }
        await page.getByRole('button', {name:'Refresh'}).click();
        await new Promise(resolve=>setTimeout(resolve,700));
      }
      throw new Error('Inbox did not show ' + title);
    }
    await a.getByRole('button',{name:'Compose'}).click();
    await a.getByLabel('To',{exact:true}).fill('bob@beta.test');
    await a.getByLabel('Subject').fill(unique);
    await a.getByLabel('Message',{exact:true}).fill('Browser to Bob');
    await a.getByRole('button',{name:'Send message'}).click();
    await a.getByText(/Queued by Stalwart/).waitFor();
    await seek(b, unique);
    assert(await b.getByText('Browser to Bob',{exact:true}).last().isVisible());
    await b.getByRole('button',{name:'Reply'}).click();
    await b.getByLabel('Message',{exact:true}).fill('Back to Alice');
    await b.getByRole('button',{name:'Send message'}).click();
    await b.getByText(/Queued by Stalwart/).waitFor();
    await seek(a, 'Re: ' + unique);
    assert(await a.getByText('Back to Alice',{exact:true}).last().isVisible());
    if (process.env.MAIL_SCREENSHOT) await a.screenshot({path:process.env.MAIL_SCREENSHOT});
    console.log('PASS: Chromium compose, peer inbox, and reply across both Stalwart servers.');
  } finally { await browser.close(); }
})().catch(err=>{console.error(err); process.exitCode=1;});
