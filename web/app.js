'use strict';
const byId = id => document.getElementById(id);
const token = document.querySelector('meta[name=mail-csrf]').content;
const signinMode = document.querySelector('meta[name=mail-interactive]').content;
const interactive = signinMode !== 'no';
const signIn = byId('sign-in'), loginForm = byId('login');
const mailHeaders = {'content-type':'application/json','x-mail-csrf':token};
if (signinMode==='oauth') {
  byId('password-login').hidden=true;
  byId('oauth-login').hidden=false;
  for (const control of byId('password-login').querySelectorAll('input,button')) control.disabled=true;
}
const messages = byId('messages'), reader = byId('reader'), status = byId('status');
const modal = byId('draft'), form = byId('form'), field = name => form.elements.namedItem(name);
let data = {inbox:[], junk:[], sent:[]}, folder = 'inbox', selection = null, loadNumber = 0;
const defaultReader = [...reader.childNodes].map(n => n.cloneNode(true));
function element(tag, value, className) {
  const node=document.createElement(tag); node.textContent=value;
  if (className) node.className=className;
  return node;
}
function toast(text) { status.textContent=text; status.hidden=!text; }
const party = m => ((folder==='inbox'||folder==='junk')?m.from:m.to)?.[0]?.email || 'Unknown';
function show(item) {
  selection=item?.id || null;
  if (!item) { reader.className='empty'; reader.replaceChildren(...defaultReader.map(n=>n.cloneNode(true))); return; }
  reader.className='';
  const body=(item.textBody||[]).map(part=>item.bodyValues?.[part.partId]).filter(Boolean)
    .map(part=>part.value+(part.isTruncated?'\n[Preview truncated]':'')).join('\n\n');
  reader.replaceChildren(element('h2',item.subject||'(No subject)'),
    element('p',(folder==='sent'?'To ':'From ')+party(item)+' · '+new Date(item.receivedAt).toLocaleString(),'meta'),
    element('p',body||item.preview||'No plain-text message.','body'));
  if ((folder==='inbox'||folder==='junk') && item.from?.[0]?.email && item.messageId?.[0]) {
    const reply=element('button','Reply','quiet'); reply.onclick=()=>compose(item); reader.append(reply);
  }
  for(const row of messages.children) if(row.dataset.id) row.setAttribute('aria-current',String(row.dataset.id===selection));
}
function draw() {
  const rows=data[folder];
  byId('folder').textContent=folder==='inbox'?'Inbox':folder==='junk'?'Junk':'Sent';
  for(const key of ['inbox','junk','sent']) byId(key).setAttribute('aria-pressed',String(key===folder));
  messages.replaceChildren(...rows.map(item=>{
    const row=element('button','','row'); row.dataset.id=item.id;
    row.append(element('b',party(item)),element('small',item.subject||'(No subject)'),element('span',item.preview||''));
    row.onclick=()=>show(item); return row;
  }));
  if (!rows.length) messages.append(element('p','No messages here yet.','muted'));
  show(rows.find(item=>item.id===selection));
}
function requestSignIn() {
  data={inbox:[],junk:[],sent:[]}; selection=null; folder='inbox'; draw();
  byId('account').textContent='Not signed in'; byId('count').textContent='';
  byId('logout').hidden=true; toast('');
  if (modal.open) modal.close();
  if (interactive && !signIn.open) signIn.showModal();
}
async function load(clearStatus=true) {
  const n=++loadNumber;
  try {
    const res=await fetch('/api/mail');
    if (res.status===401 && interactive) { if (n===loadNumber) requestSignIn(); return; }
    const body=await res.json();
    if (!res.ok) throw new Error(body.error);
    if(n!==loadNumber)return;
    data=body; if (signIn.open) signIn.close(); byId('logout').hidden=!interactive; byId('account').textContent=data.email; byId('count').textContent=data.inbox.length;
    if(clearStatus)toast(''); draw();
  } catch(e) { if(n===loadNumber) toast(e.message||'Could not reach the mail server.'); }
}
function compose(item) {
  form.reset(); byId('draft-title').textContent=item?'Reply':'New message'; byId('draft-status').textContent='';
  if (item) {
    field('to').value=item.from[0].email; field('reply').value=item.messageId[0];
    const subj=item.subject||'(No subject)'; field('subject').value=/^re:/i.test(subj)?subj:'Re: '+subj;
  }
  modal.showModal(); field(item?'text':'to').focus();
}
byId('compose').onclick=()=>compose();
byId('close').onclick=()=>modal.close();
byId('refresh').onclick=()=>load();
for(const key of ['inbox','junk','sent']) byId(key).onclick=()=>{folder=key;selection=null;draw();load();};
form.addEventListener('submit',async e=>{
  e.preventDefault(); const send=byId('send'), output=byId('draft-status');
  send.disabled=true; byId('close').disabled=true; output.textContent='Submitting to Stalwart…';
  try {
    const formData=new FormData(form), files=byId('attachments').files;
    const response=await fetch(files.length?'/api/send/attachments':'/api/send',{method:'POST',
      headers:files.length?{'x-mail-csrf':token}:{'content-type':'application/json','x-mail-csrf':token},
      body:files.length?formData:JSON.stringify(Object.fromEntries(formData))});
    if (response.status===401 && interactive) { requestSignIn(); return; }
    const result=await response.json();
    if(!response.ok||!result.queued)throw new Error(result.error||'Stalwart did not confirm submission.');
    modal.close(); toast('Submitted to your mail server. Recipient-server delivery is being confirmed.'); load(false);
  } catch(err){output.textContent=err.message||'Could not submit the message.';}
  finally{send.disabled=false;byId('close').disabled=false;}
});
modal.addEventListener('cancel',e=>{if(byId('send').disabled)e.preventDefault();});
byId('oauth-button').onclick=async()=>{
  const b=byId('oauth-button'), s=byId('login-status');
  b.disabled=true; s.textContent='Opening organization sign-in…';
  try {
    const res=await fetch('/api/oauth/start',{method:'POST',headers:mailHeaders,body:'{}'});
    const result=await res.json();
    if (!res.ok) throw new Error(result.error||'Could not start sign-in.');
    const next=new URL(result.redirect);
    if(next.protocol!=='https:') throw new Error('Untrusted sign-in URL.');
    window.location.assign(next.href);
  } catch(e) { s.textContent=e.message||'Could not open sign-in.'; b.disabled=false; }
};
signIn.addEventListener('cancel',e=>e.preventDefault());
loginForm.addEventListener('submit',async e=>{
  e.preventDefault();
  const button=byId('login-button'), status=byId('login-status');
  const input=Object.fromEntries(new FormData(loginForm));
  button.disabled=true; status.textContent='Checking mailbox…';
  loginForm.elements.namedItem('password').value='';
  try {
    const res=await fetch('/api/login',{method:'POST',headers:mailHeaders,body:JSON.stringify(input)});
    const result=await res.json();
    if (!res.ok) throw new Error(result.error||'Sign-in failed.');
    loginForm.reset(); status.textContent=''; await load();
  } catch(e) { status.textContent=e.message||'Sign-in failed.'; }
  finally { button.disabled=false; }
});
byId('logout').onclick=async()=>{
  ++loadNumber;
  try {
    const res=await fetch('/api/logout',{method:'POST',headers:mailHeaders,body:'{}'});
    if (!res.ok) throw new Error('Could not sign out. Retry or close the dashboard.');
    requestSignIn();
  } catch(e) { toast(e.message); }
};
load();
