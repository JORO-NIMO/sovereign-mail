/* Optional real browser check of the actual Stalwart sign-in page and Rust UI. */
const {chromium}=require('playwright');
const fs=require('node:fs');
const {join}=require('node:path');
const assert=require('node:assert/strict');

(async()=>{
  const root=process.argv[2];
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM || undefined});
  // Curl and Rust separately verify the explicit test CA. The isolated browser
  // profile does not install a global trust root; these two targets are loopback.
  const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1280,height:800}});
  const tab=await context.newPage();
  const web='https://127.0.0.1:18443';
  const issuer='https://127.0.0.1:17443';
  try {
    await tab.goto(web);
    await tab.getByRole('button',{name:'Continue to secure sign-in'}).click();
    await tab.waitForURL(u=>u.origin===issuer && u.pathname==='/login',{timeout:15000});
    const user=tab.locator('input[autocomplete=username]:visible,input[type=email]:visible,input[type=text]:visible').first();
    const password=tab.locator('input[type=password]:visible').first();
    await user.fill('alice@alpha.test',{timeout:15000});
    await password.fill(fs.readFileSync(join(root,'alpha','app-password'),'utf8').trim());
    const submit=tab.getByRole('button',{name:/^(Sign in|Log in|Login|Continue)$/i}).last();
    if (await submit.count()) await submit.click(); else await password.press('Enter');
    const consent=tab.getByRole('button',{name:/^(Allow( access)?|Authorize|Accept|Grant access|Continue)$/i}).first();
    const account=tab.getByText('alice@alpha.test',{exact:true});
    await Promise.race([tab.waitForURL(u=>u.origin===web && u.pathname==='/',{timeout:15000}),consent.waitFor({state:'visible',timeout:15000})]);
    if (new URL(tab.url()).origin===issuer && await consent.isVisible()) await consent.click();
    await tab.waitForURL(u=>u.origin===web && u.pathname==='/',{timeout:15000});
    await account.waitFor({state:'visible',timeout:15000});
    assert(await tab.getByRole('heading',{name:'Inbox'}).isVisible());
    await tab.getByRole('button',{name:'Sign out'}).click();
    await tab.getByRole('button',{name:'Continue to secure sign-in'}).waitFor({state:'visible',timeout:12000});
    console.log('PASS: Chromium followed Stalwart sign-in and consent, displayed the Rust inbox, and signed out.');
  } catch(e) {
    const url=new URL(tab.url());
    console.error('Browser check stopped at',url.origin+url.pathname);
    if(url.origin===issuer && url.pathname==='/login') {
      console.error('Visible buttons:',(await tab.getByRole('button').allTextContents()).map(s=>s.trim()).join(' / '));
    }
    throw e;
  } finally { await browser.close(); }
})().catch(err=>{console.error(err.message);process.exitCode=1;});
