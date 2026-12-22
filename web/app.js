'use strict';

const byId = id => document.getElementById(id);
let csrfToken = document.querySelector('meta[name=mail-csrf]').content;
const signinMode = document.querySelector('meta[name=mail-interactive]').content;
const interactive = signinMode !== 'no';

function mailHeaders() {
  return { 'content-type': 'application/json', 'x-mail-csrf': csrfToken };
}

const signInDialog = byId('sign-in');
const loginForm = byId('login');
if (signinMode === 'oauth') {
  byId('password-login').hidden = true;
  byId('oauth-login').hidden = false;
  for (const control of byId('password-login').querySelectorAll('input,button')) {
    control.disabled = true;
  }
}

const messagesEl = byId('messages');
const readerEl = byId('reader');
const statusEl = byId('status');
const draftModal = byId('draft');
const composeForm = byId('form');
const folderDialog = byId('folder-dialog');
const folderForm = byId('folder-form');
const deliveryDialog = byId('delivery-dialog');
const adminDialog = byId('admin-dialog');

const defaultReaderNodes = [...readerEl.childNodes].map(n => n.cloneNode(true));

let data = {
  email: '',
  identities: [],
  mailboxes: [],
  mailboxId: '',
  messages: [],
  position: 0,
  limit: 25,
  total: 0,
  sessionExpiresInSecs: 1200
};
let activeFolder = 'inbox';
let selectedIds = new Set();
let currentMessage = null;
let retainedBlobs = [];
let loadSeq = 0;
let sessionDeadlineMs = 0;

function el(tag, textValue, className) {
  const node = document.createElement(tag);
  if (textValue !== undefined && textValue !== null) {
    node.textContent = String(textValue);
  }
  if (className) node.className = className;
  return node;
}

function toast(msg) {
  statusEl.textContent = msg || '';
  statusEl.hidden = !msg;
}

function updateSessionTracker(expiresInSecs, nextCsrf) {
  if (nextCsrf) csrfToken = nextCsrf;
  if (typeof expiresInSecs === 'number' && expiresInSecs > 0) {
    sessionDeadlineMs = Date.now() + expiresInSecs * 1000;
  }
  refreshSessionBanner();
}

function refreshSessionBanner() {
  const banner = byId('session-banner');
  if (!interactive || !data.email || !sessionDeadlineMs) {
    banner.hidden = true;
    return;
  }
  const remainSec = Math.max(0, Math.floor((sessionDeadlineMs - Date.now()) / 1000));
  if (remainSec === 0) {
    banner.hidden = false;
    byId('session-banner-text').textContent =
      'Your session has expired. Save any notes locally and sign in again.';
  } else if (remainSec <= 180) {
    banner.hidden = false;
    const mins = Math.ceil(remainSec / 60);
    byId('session-banner-text').textContent =
      `Your session expires in ~${mins} min (${remainSec}s). Click Extend session to stay signed in.`;
  } else {
    banner.hidden = true;
  }
}

setInterval(refreshSessionBanner, 15000);

byId('extend-session').onclick = async () => {
  try {
    const res = await fetch('/api/session');
    if (res.status === 401) {
      requestSignIn();
      return;
    }
    const body = await res.json();
    if (res.ok) {
      updateSessionTracker(body.expiresInSecs, body.csrf);
      toast('Session extended.');
    }
  } catch {
    toast('Could not extend session.');
  }
};

function currentBox() {
  return data.mailboxes.find(b => b.id === data.mailboxId) || null;
}

function formatAddresses(list) {
  if (!Array.isArray(list) || !list.length) return '';
  return list
    .map(item => (item.name ? `${item.name} <${item.email}>` : item.email))
    .filter(Boolean)
    .join(', ');
}

function rawEmails(list) {
  if (!Array.isArray(list)) return [];
  return list.map(item => item.email).filter(Boolean);
}

function partyLabel(m) {
  const role = currentBox()?.role;
  const source = role === 'sent' || role === 'drafts' ? m.to : m.from;
  const list = rawEmails(source);
  return list.length ? list.join(', ') : role === 'drafts' ? '(No recipient)' : 'Unknown';
}

function isUnread(m) {
  return !m.keywords || !m.keywords.$seen;
}

function isFlagged(m) {
  return Boolean(m.keywords && m.keywords.$flagged);
}

function isDraftMessage(m) {
  return Boolean((m.keywords && m.keywords.$draft) || currentBox()?.role === 'drafts');
}

function buildFolderTree(mailboxes) {
  const byParent = new Map();
  const ids = new Set(mailboxes.map(m => m.id));
  for (const box of mailboxes) {
    const pid = box.parentId && ids.has(box.parentId) ? box.parentId : '';
    if (!byParent.has(pid)) byParent.set(pid, []);
    byParent.get(pid).push(box);
  }
  const ordered = [];
  const visit = (pid, depth) => {
    for (const box of byParent.get(pid) || []) {
      ordered.push({ box, depth });
      visit(box.id, depth + 1);
    }
  };
  visit('', 0);
  return ordered;
}

function renderFolders() {
  const tree = buildFolderTree(data.mailboxes);
  const buttons = tree.map(({ box, depth }) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.setAttribute('aria-pressed', String(box.id === data.mailboxId));
    if (depth > 0) {
      btn.style.paddingLeft = `${10 + Math.min(depth, 5) * 12}px`;
    }
    const label = el('span', depth > 0 ? `↳ ${box.name}` : box.name);
    btn.append(label);
    const badgeVal = box.role === 'drafts' ? box.total : box.unread;
    if (badgeVal > 0) {
      btn.append(el('span', badgeVal, 'folder-count'));
    }
    btn.onclick = () => {
      activeFolder = box.id;
      data.position = 0;
      currentMessage = null;
      selectedIds.clear();
      load();
    };
    return btn;
  });
  byId('folders').replaceChildren(...buttons);

  const moveSelect = byId('move-target');
  const moveOptions = [el('option', 'Move to…')];
  moveOptions[0].value = '';
  for (const { box, depth } of tree) {
    if (box.id === data.mailboxId) continue;
    const opt = el('option', `${'  '.repeat(depth)}${box.name}`);
    opt.value = box.id;
    moveOptions.push(opt);
  }
  moveSelect.replaceChildren(...moveOptions);
}

function updateActionControls() {
  const box = currentBox();
  const role = box?.role || '';
  const hasSelection = selectedIds.size > 0;
  byId('actions').hidden = !hasSelection;
  byId('act-archive').hidden = role === 'archive';
  byId('act-trash').hidden = role === 'trash';
  byId('act-restore').hidden = !(role === 'trash' || role === 'archive');
  byId('act-junk').hidden = role === 'junk' || role === 'sent' || role === 'drafts';
  byId('act-notjunk').hidden = role !== 'junk';
  byId('act-destroy').hidden = !(role === 'trash' || role === 'drafts');

  const pageIds = data.messages.map(m => m.id);
  const allChecked = pageIds.length > 0 && pageIds.every(id => selectedIds.has(id));
  byId('select-all').checked = allChecked;
  byId('selection-count').textContent = hasSelection
    ? `${selectedIds.size} selected`
    : 'Select page';
}

function statusBadgeClass(state) {
  if (state === 'delivered' || state === 'accepted' || state === 'pass') return 'badge ok';
  if (state === 'failed' || state === 'fail' || state === 'permerror') return 'badge err';
  return 'badge warn';
}

async function appendInlineDeliveryStatus(container, message) {
  try {
    const res = await fetch(`/api/submissions?email_id=${encodeURIComponent(message.id)}&limit=5`);
    if (!res.ok) return;
    const body = await res.json();
    if (!body.supported) return;
    const box = el('div', null, 'delivery-banner');
    if (!body.submissions || !body.submissions.length) {
      box.append(
        el('strong', 'Submission status: '),
        el(
          'span',
          'Stored in Sent. Detailed per-recipient JMAP submission telemetry is no longer active or was submitted from another client.'
        )
      );
      const openBtn = el('button', 'Open delivery diagnostics', 'link-btn');
      openBtn.type = 'button';
      openBtn.onclick = () => openDeliveryDiagnostics();
      box.append(el('span', ' '), openBtn);
      container.append(box);
      return;
    }
    const latest = body.submissions[0];
    const head = el('div');
    head.append(
      el('strong', 'Server submission status: '),
      el('span', latest.overall.toUpperCase(), statusBadgeClass(latest.overall)),
      el('span', latest.sendAt ? ` · ${new Date(latest.sendAt).toLocaleString()}` : '')
    );
    box.append(head);
    if (Array.isArray(latest.recipients) && latest.recipients.length) {
      const ul = document.createElement('ul');
      for (const r of latest.recipients) {
        const li = document.createElement('li');
        li.textContent = `${r.email}: ${r.state}${r.smtpReply ? ` (${r.smtpReply})` : ''}`;
        ul.append(li);
      }
      box.append(ul);
    }
    container.append(box);
  } catch {
    // Non-fatal inline diagnostic enhancement
  }
}

async function loadHeadersAndThread(slot, messageId) {
  slot.replaceChildren(el('p', 'Loading security headers and conversation thread…', 'muted'));
  try {
    const res = await fetch(`/api/mail/details?id=${encodeURIComponent(messageId)}`);
    if (!res.ok) {
      const b = await res.json().catch(() => ({}));
      throw new Error(b.error || 'Could not load message details.');
    }
    const details = await res.json();
    slot.replaceChildren();

    const sec = details.security || {};
    const hBox = el('div', null, 'headers-panel');
    hBox.append(el('strong', 'Transport & Authentication Results (SPF / DKIM / DMARC)'));
    const vRow = el('div', null, 'verdict-row');
    for (const k of ['spf', 'dkim', 'dmarc']) {
      const v = sec.verdicts?.[k] || 'none';
      vRow.append(el('span', `${k.toUpperCase()}: ${v}`, statusBadgeClass(v)));
    }
    vRow.append(
      el('span', `DKIM signatures: ${sec.dkimSignaturesCount ?? 0}`, 'badge')
    );
    hBox.append(vRow);

    const lines = [];
    if (sec.returnPath) lines.push(`Return-Path: ${sec.returnPath}`);
    for (const ar of sec.authenticationResults || []) {
      lines.push(`Authentication-Results: ${ar}`);
    }
    for (const spf of sec.receivedSpf || []) {
      lines.push(`Received-SPF: ${spf}`);
    }
    for (const hop of sec.receivedHops || []) {
      lines.push(`Received: ${hop}`);
    }
    hBox.append(el('pre', lines.length ? lines.join('\n\n') : 'No transport headers recorded on this message.'));
    slot.append(hBox);

    if (Array.isArray(details.thread) && details.thread.length > 1) {
      const tBox = el('div', null, 'thread-panel');
      tBox.append(el('strong', `Conversation thread (${details.thread.length} messages)`));
      for (const tm of details.thread) {
        const item = el('div', null, 'thread-item');
        const head = el('div', null, 'row-top');
        head.append(
          el('strong', formatAddresses(tm.from) || 'Unknown'),
          el(
            'span',
            tm.receivedAt ? new Date(tm.receivedAt).toLocaleString() : '',
            'row-time'
          )
        );
        item.append(head);
        item.append(el('p', extractBodyText(tm) || tm.preview || '', 'body'));
        tBox.append(item);
      }
      slot.append(tBox);
    }
  } catch (err) {
    slot.replaceChildren(el('p', err.message, 'error-text'));
  }
}

function extractBodyText(item) {
  return (item.textBody || [])
    .map(part => item.bodyValues?.[part.partId])
    .filter(Boolean)
    .map(part => part.value + (part.isTruncated ? '\n[Preview truncated]' : ''))
    .join('\n\n');
}

async function markSeenAutomatically(item) {
  if (!isUnread(item) || isDraftMessage(item)) return;
  item.keywords = Object.assign({}, item.keywords || {}, { $seen: true });
  try {
    await fetch('/api/mail/action', {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify({ ids: [item.id], action: 'read', source: data.mailboxId })
    });
    const box = currentBox();
    if (box && box.unread > 0) box.unread -= 1;
    renderFolders();
    for (const row of messagesEl.children) {
      if (row.dataset.id === item.id) row.classList.remove('unread');
    }
  } catch {
    // Non-fatal background update
  }
}

function showMessage(item) {
  currentMessage = item || null;
  for (const row of messagesEl.children) {
    if (row.dataset.id) {
      row.setAttribute('aria-current', String(row.dataset.id === currentMessage?.id));
    }
  }
  if (!item) {
    readerEl.className = 'empty';
    readerEl.replaceChildren(...defaultReaderNodes.map(n => n.cloneNode(true)));
    return;
  }

  readerEl.className = '';
  readerEl.replaceChildren();

  const role = currentBox()?.role || '';
  const toolbar = el('div', null, 'reader-toolbar');
  const detailsSlot = el('div');

  if (isDraftMessage(item)) {
    const editBtn = el('button', 'Edit draft', 'primary');
    editBtn.type = 'button';
    editBtn.onclick = () => openCompose({ draft: item });
    const discardBtn = el('button', 'Discard draft', 'quiet danger-btn');
    discardBtn.type = 'button';
    discardBtn.onclick = () => discardDraftById(item.id);
    toolbar.append(editBtn, discardBtn);
  } else {
    if (item.from?.[0]?.email && item.messageId?.[0]) {
      const replyBtn = el('button', 'Reply', 'quiet');
      replyBtn.type = 'button';
      replyBtn.onclick = () => openCompose({ replyTo: item, all: false });
      const replyAllBtn = el('button', 'Reply all', 'quiet');
      replyAllBtn.type = 'button';
      replyAllBtn.onclick = () => openCompose({ replyTo: item, all: true });
      toolbar.append(replyBtn, replyAllBtn);
    }
    const fwdBtn = el('button', 'Forward', 'quiet');
    fwdBtn.type = 'button';
    fwdBtn.onclick = () => openCompose({ forward: item });
    toolbar.append(fwdBtn);

    if (role !== 'archive') {
      const archBtn = el('button', 'Archive', 'quiet');
      archBtn.type = 'button';
      archBtn.onclick = () => runAction('archive', [item.id]);
      toolbar.append(archBtn);
    }
    if (role !== 'trash') {
      const trashBtn = el('button', 'Trash', 'quiet');
      trashBtn.type = 'button';
      trashBtn.onclick = () => runAction('trash', [item.id]);
      toolbar.append(trashBtn);
    } else {
      const restoreBtn = el('button', 'Restore to Inbox', 'quiet');
      restoreBtn.type = 'button';
      restoreBtn.onclick = () => runAction('restore', [item.id]);
      const destroyBtn = el('button', 'Delete forever', 'quiet danger-btn');
      destroyBtn.type = 'button';
      destroyBtn.onclick = () => {
        if (confirm('Permanently delete this message from Stalwart? This cannot be undone.')) {
          runAction('destroy', [item.id]);
        }
      };
      toolbar.append(restoreBtn, destroyBtn);
    }
    if (role === 'junk') {
      const notJunkBtn = el('button', 'Not junk', 'quiet');
      notJunkBtn.type = 'button';
      notJunkBtn.onclick = () => runAction('notJunk', [item.id]);
      toolbar.append(notJunkBtn);
    } else if (role !== 'sent') {
      const junkBtn = el('button', 'Junk', 'quiet');
      junkBtn.type = 'button';
      junkBtn.onclick = () => runAction('junk', [item.id]);
      toolbar.append(junkBtn);
    }
    const flagToggle = el('button', isFlagged(item) ? 'Unflag' : 'Flag', 'quiet');
    flagToggle.type = 'button';
    flagToggle.onclick = () => runAction(isFlagged(item) ? 'unflag' : 'flag', [item.id]);
    toolbar.append(flagToggle);

    const inspectBtn = el('button', 'Headers & Thread', 'quiet');
    inspectBtn.type = 'button';
    inspectBtn.onclick = () => {
      if (detailsSlot.childNodes.length) {
        detailsSlot.replaceChildren();
      } else {
        loadHeadersAndThread(detailsSlot, item.id);
      }
    };
    toolbar.append(inspectBtn);
  }

  readerEl.append(toolbar);
  readerEl.append(el('h2', item.subject || '(No subject)'));

  const meta = el('div', null, 'meta');
  meta.append(el('div', `From: ${formatAddresses(item.from) || 'Unknown'}`));
  if (Array.isArray(item.to) && item.to.length) {
    meta.append(el('div', `To: ${formatAddresses(item.to)}`));
  }
  if (Array.isArray(item.cc) && item.cc.length) {
    meta.append(el('div', `Cc: ${formatAddresses(item.cc)}`));
  }
  if (Array.isArray(item.bcc) && item.bcc.length) {
    meta.append(el('div', `Bcc: ${formatAddresses(item.bcc)}`));
  }
  meta.append(
    el(
      'div',
      `Received: ${item.receivedAt ? new Date(item.receivedAt).toLocaleString() : 'Draft'}`
    )
  );
  if (item.htmlConverted) {
    meta.append(
      el(
        'div',
        'Plain-text safety conversion: HTML-only message stripped server-side (no HTML or remote images loaded).'
      )
    );
  }
  readerEl.append(meta);

  const deliverySlot = el('div');
  readerEl.append(deliverySlot);
  if (role === 'sent') {
    appendInlineDeliveryStatus(deliverySlot, item);
  }

  readerEl.append(detailsSlot);

  if (item.hasAttachment || (Array.isArray(item.attachments) && item.attachments.length)) {
    const attBox = el('div', null, 'attachments-box');
    const downloadable = (item.attachments || []).filter(a => a && a.blobId);
    const downloadsAllowed = data.allowAttachmentDownloads !== false;
    if (downloadable.length && downloadsAllowed) {
      attBox.append(el('span', 'Attachments (downloaded directly as safe non-rendered files):'));
      const linksWrap = el('div', null, 'attachment-links');
      for (const a of downloadable) {
        const link = document.createElement('a');
        link.className = 'attachment-link';
        link.href = `/api/attachments/${encodeURIComponent(item.id)}/${encodeURIComponent(a.blobId)}`;
        link.download = a.name || 'attachment';
        const sizeLabel = a.size ? ` (${Math.max(1, Math.ceil(a.size / 1024))} KB)` : '';
        link.textContent = `⬇ ${a.name || 'attachment'}${sizeLabel}`;
        linksWrap.append(link);
      }
      attBox.append(linksWrap);
    } else if (downloadable.length && !downloadsAllowed) {
      const names = downloadable.map(a => a.name || 'attachment').join(', ');
      attBox.textContent = `Attachments (${names}): webmail downloads are disabled by your organization’s policy. Open this message in an approved mail client.`;
    } else {
      attBox.textContent =
        'Attachments are present on this message and governed by your organization’s scanning policy.';
    }
    readerEl.append(attBox);
  }

  const bodyText = extractBodyText(item);
  readerEl.append(el('p', bodyText || item.preview || 'No plain-text message.', 'body'));

  markSeenAutomatically(item);
}

function countThreadPeers(message) {
  if (!message.threadId) return 1;
  return data.messages.filter(m => m.threadId === message.threadId).length;
}

function draw() {
  renderFolders();
  const box = currentBox();
  byId('folder').textContent = box?.name || 'Mailbox';
  byId('folder-meta').textContent = box ? `${box.total}` : '0';
  byId('edit-folder').hidden = !box || Boolean(box.system);

  const hasSearch =
    byId('query').value.trim().length > 0 || byId('filter-facet').value !== 'all';
  byId('clear-search').hidden = !hasSearch;

  const rows = data.messages.map(m => {
    const row = el('div', null, `row${isUnread(m) ? ' unread' : ''}`);
    row.dataset.id = m.id;
    row.setAttribute('role', 'listitem');
    row.setAttribute('aria-current', String(m.id === currentMessage?.id));

    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = selectedIds.has(m.id);
    check.setAttribute('aria-label', `Select ${m.subject || 'message'}`);
    check.onchange = () => {
      if (check.checked) selectedIds.add(m.id);
      else selectedIds.delete(m.id);
      updateActionControls();
    };

    const openBtn = el('button', null, 'row-open');
    openBtn.type = 'button';

    const topLine = el('div', null, 'row-top');
    topLine.append(
      el('span', partyLabel(m), 'row-party'),
      el(
        'span',
        m.receivedAt
          ? new Date(m.receivedAt).toLocaleDateString(undefined, {
              month: 'short',
              day: 'numeric'
            })
          : '',
        'row-time'
      )
    );
    openBtn.append(
      topLine,
      el('span', m.subject || '(No subject)', 'row-subj'),
      el('span', m.preview || '', 'row-prev')
    );

    const flags = el('div', null, 'row-flags');
    const peers = countThreadPeers(m);
    if (peers > 1) flags.append(el('span', `${peers} in thread`, 'pill'));
    if (isDraftMessage(m)) flags.append(el('span', 'Draft', 'pill draft'));
    if (isFlagged(m)) flags.append(el('span', '★ Flagged', 'pill flag'));
    if (m.hasAttachment) flags.append(el('span', 'Attachment', 'pill'));
    if (flags.childNodes.length) openBtn.append(flags);

    openBtn.onclick = () => showMessage(m);
    row.append(check, openBtn);
    return row;
  });

  messagesEl.replaceChildren(...rows);
  if (!rows.length) {
    messagesEl.append(
      el(
        'p',
        hasSearch ? 'No messages matched your search filter.' : 'No messages in this folder.',
        'muted'
      )
    );
  }

  updateActionControls();

  const limit = data.limit || 25;
  const start = data.total ? data.position + 1 : 0;
  const end = Math.min(data.position + data.messages.length, data.total);
  byId('page-status').textContent = `${start}–${end} of ${data.total}`;
  byId('previous').disabled = data.position <= 0;
  byId('next').disabled = data.position + limit >= data.total;

  const matchingCurrent = data.messages.find(m => m.id === currentMessage?.id) || null;
  showMessage(matchingCurrent);
}

function requestSignIn() {
  data = {
    email: '',
    identities: [],
    mailboxes: [],
    mailboxId: '',
    messages: [],
    position: 0,
    limit: Number(byId('page-size').value) || 25,
    total: 0,
    sessionExpiresInSecs: 0
  };
  sessionDeadlineMs = 0;
  refreshSessionBanner();
  currentMessage = null;
  selectedIds.clear();
  activeFolder = 'inbox';
  draw();
  byId('account').textContent = 'Not signed in';
  byId('logout').hidden = true;
  if (draftModal.open) draftModal.close();
  if (folderDialog.open) folderDialog.close();
  if (deliveryDialog.open) deliveryDialog.close();
  if (adminDialog.open) adminDialog.close();
  if (interactive && !signInDialog.open) signInDialog.showModal();
}

async function load(clearToast = false) {
  const seq = ++loadSeq;
  try {
    const limit = Number(byId('page-size').value) || 25;
    const params = new URLSearchParams({
      mailbox: activeFolder,
      position: String(Math.max(0, data.position)),
      limit: String(limit),
      search: byId('query').value.trim(),
      filter: byId('filter-facet').value
    });
    const res = await fetch(`/api/mail?${params}`);
    if (res.status === 401) {
      if (seq === loadSeq) requestSignIn();
      return;
    }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not load mailbox.');
    if (seq !== loadSeq) return;
    data = body;
    updateSessionTracker(body.sessionExpiresInSecs, body.csrf);
    activeFolder = body.mailboxId;
    selectedIds.clear();
    byId('account').textContent = body.email;
    byId('logout').hidden = !interactive;
    if (signInDialog.open) signInDialog.close();
    if (clearToast) toast('');
    draw();
  } catch (err) {
    if (seq === loadSeq) toast(err.message || 'Could not reach the mail server.');
  }
}

async function runAction(actionName, explicitIds, targetFolderId = '') {
  const ids = explicitIds || [...selectedIds];
  if (!ids.length) return;
  try {
    const res = await fetch('/api/mail/action', {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify({
        ids,
        action: actionName,
        source: data.mailboxId,
        target: targetFolderId
      })
    });
    if (res.status === 401 && interactive) {
      requestSignIn();
      return;
    }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Message action failed.');
    toast(
      body.destroyed
        ? `${body.updated} message(s) permanently deleted.`
        : `${body.updated} message(s) updated.`
    );
    if (explicitIds && currentMessage && explicitIds.includes(currentMessage.id)) {
      currentMessage = null;
    }
    await load(false);
  } catch (err) {
    toast(err.message || 'Could not update messages.');
  }
}

/* ---------------- Compose, Aliases, Forward, Draft Blobs & Autocomplete ---------------- */

function renderRetainedBlobs() {
  const wrap = byId('retained-attachments');
  if (!retainedBlobs.length) {
    wrap.hidden = true;
    wrap.replaceChildren();
    return;
  }
  wrap.hidden = false;
  wrap.replaceChildren(el('div', 'Retained server attachments:'));
  for (const b of retainedBlobs) {
    const chip = el('span', null, 'retained-chip');
    chip.append(el('span', b.name));
    const rm = el('button', '×');
    rm.type = 'button';
    rm.setAttribute('aria-label', `Remove ${b.name}`);
    rm.onclick = () => {
      retainedBlobs = retainedBlobs.filter(x => x.blob_id !== b.blob_id);
      renderRetainedBlobs();
    };
    chip.append(rm);
    wrap.append(chip);
  }
}

function populateIdentitySelect(selectedEmail = '') {
  const wrap = byId('identity-wrap');
  const select = byId('identity-select');
  const list = Array.isArray(data.identities) && data.identities.length
    ? data.identities
    : [{ email: data.email, name: '' }];
  select.replaceChildren(
    ...list.map(idObj => {
      const label = idObj.name ? `${idObj.name} <${idObj.email}>` : idObj.email;
      const opt = el('option', label);
      opt.value = idObj.email;
      if (selectedEmail && idObj.email.toLowerCase() === selectedEmail.toLowerCase()) {
        opt.selected = true;
      }
      return opt;
    })
  );
  wrap.hidden = list.length <= 1;
}

function openCompose(opts = {}) {
  composeForm.reset();
  hideSuggestions();
  byId('draft-status').textContent = '';
  const f = name => composeForm.elements.namedItem(name);
  f('reply').value = '';
  f('draft_id').value = '';
  f('forward_of').value = '';
  retainedBlobs = [];
  byId('discard-draft').hidden = true;
  populateIdentitySelect(data.email);

  if (opts.draft) {
    const d = opts.draft;
    byId('draft-title').textContent = 'Edit draft';
    f('draft_id').value = d.id;
    populateIdentitySelect(d.from?.[0]?.email || data.email);
    f('to').value = rawEmails(d.to).join(', ');
    f('cc').value = rawEmails(d.cc).join(', ');
    f('bcc').value = rawEmails(d.bcc).join(', ');
    f('subject').value = d.subject || '';
    f('text').value = extractBodyText(d);
    f('reply').value = d.inReplyTo?.[0] || '';
    retainedBlobs = (d.attachments || [])
      .filter(a => a && a.blobId)
      .map(a => ({
        blob_id: a.blobId,
        name: a.name || 'attachment',
        media_type: a.type || 'application/octet-stream'
      }));
    byId('discard-draft').hidden = false;
  } else if (opts.replyTo) {
    const m = opts.replyTo;
    byId('draft-title').textContent = opts.all ? 'Reply all' : 'Reply';
    const selfAddr = (data.email || '').toLowerCase();
    const replyToList = rawEmails(m.from);
    if (opts.all) {
      for (const addr of rawEmails(m.to)) {
        if (addr.toLowerCase() !== selfAddr && !replyToList.includes(addr)) {
          replyToList.push(addr);
        }
      }
      const ccAddrs = rawEmails(m.cc).filter(a => a.toLowerCase() !== selfAddr);
      f('cc').value = [...new Set(ccAddrs)].join(', ');
    }
    f('to').value = [...new Set(replyToList)].join(', ');
    f('reply').value = m.messageId?.[0] || '';
    const subj = m.subject || '(No subject)';
    f('subject').value = /^re:/i.test(subj) ? subj : `Re: ${subj}`;
  } else if (opts.forward) {
    const m = opts.forward;
    byId('draft-title').textContent = 'Forward message';
    f('forward_of').value = m.id;
    const subj = m.subject || '(No subject)';
    f('subject').value = /^fwd?:/i.test(subj) ? subj : `Fwd: ${subj}`;
    const headerBlock = [
      '---------- Forwarded message ----------',
      `From: ${formatAddresses(m.from) || 'Unknown'}`,
      `Date: ${m.receivedAt ? new Date(m.receivedAt).toLocaleString() : ''}`,
      `Subject: ${subj}`,
      `To: ${formatAddresses(m.to)}`,
      ''
    ].join('\n');
    f('text').value = `\n\n${headerBlock}\n${extractBodyText(m)}`;
    retainedBlobs = (m.attachments || [])
      .filter(a => a && a.blobId)
      .map(a => ({
        blob_id: a.blobId,
        name: a.name || 'attachment',
        media_type: a.type || 'application/octet-stream'
      }));
  } else {
    byId('draft-title').textContent = 'New message';
  }

  renderRetainedBlobs();
  draftModal.showModal();
  f(opts.replyTo ? 'text' : 'to').focus();
}

async function discardDraftById(draftId) {
  if (!draftId) return;
  try {
    const res = await fetch('/api/drafts/delete', {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify({ id: draftId })
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not discard draft.');
    if (draftModal.open) draftModal.close();
    if (currentMessage?.id === draftId) currentMessage = null;
    toast('Draft discarded.');
    await load(false);
  } catch (err) {
    if (draftModal.open) byId('draft-status').textContent = err.message;
    else toast(err.message);
  }
}

let acTimer = null;

function hideSuggestions() {
  byId('to-suggestions').hidden = true;
  byId('cc-suggestions').hidden = true;
  byId('bcc-suggestions').hidden = true;
}

function attachAutocomplete(inputEl, listEl) {
  const applyChoice = email => {
    const parts = inputEl.value.split(',');
    parts[parts.length - 1] = ` ${email}`;
    const cleaned = parts.map(s => s.trim()).filter(Boolean);
    inputEl.value = `${[...new Set(cleaned)].join(', ')}, `;
    listEl.hidden = true;
    inputEl.focus();
  };

  const queryDirectory = async () => {
    const segments = inputEl.value.split(',');
    const tokenPart = segments[segments.length - 1].trim();
    try {
      const res = await fetch(`/api/directory?q=${encodeURIComponent(tokenPart)}`);
      if (!res.ok) {
        listEl.hidden = true;
        return;
      }
      const body = await res.json();
      const existing = new Set(
        segments
          .slice(0, -1)
          .map(s => s.trim().toLowerCase())
          .filter(Boolean)
      );
      const entries = (body.entries || []).filter(
        e => !existing.has(String(e.email).toLowerCase())
      );
      if (!entries.length) {
        listEl.hidden = true;
        return;
      }
      listEl.replaceChildren(
        ...entries.map(entry => {
          const btn = el('button', null, 'suggestion-item');
          btn.type = 'button';
          btn.setAttribute('role', 'option');
          const label = entry.name ? `${entry.name} <${entry.email}>` : entry.email;
          btn.append(el('span', label), el('span', entry.source, 'suggestion-source'));
          btn.onmousedown = e => {
            e.preventDefault();
            applyChoice(entry.email);
          };
          return btn;
        })
      );
      listEl.hidden = false;
    } catch {
      listEl.hidden = true;
    }
  };

  inputEl.addEventListener('input', () => {
    clearTimeout(acTimer);
    acTimer = setTimeout(queryDirectory, 160);
  });
  inputEl.addEventListener('focus', () => {
    clearTimeout(acTimer);
    acTimer = setTimeout(queryDirectory, 100);
  });
  inputEl.addEventListener('blur', () => {
    setTimeout(() => {
      listEl.hidden = true;
    }, 150);
  });
  inputEl.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !listEl.hidden) {
      e.stopPropagation();
      listEl.hidden = true;
    }
  });
}

attachAutocomplete(byId('to-input'), byId('to-suggestions'));
attachAutocomplete(byId('cc-input'), byId('cc-suggestions'));
attachAutocomplete(byId('bcc-input'), byId('bcc-suggestions'));

function normalizeAddressFields() {
  for (const fieldName of ['to', 'cc', 'bcc']) {
    const input = composeForm.elements.namedItem(fieldName);
    input.value = input.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)
      .join(', ');
  }
}

byId('save-draft').onclick = async () => {
  const saveBtn = byId('save-draft');
  const out = byId('draft-status');
  const f = name => composeForm.elements.namedItem(name);
  normalizeAddressFields();
  saveBtn.disabled = true;
  out.textContent = 'Saving draft…';
  try {
    const files = byId('attachments').files;
    let res;
    if (files.length) {
      const fd = new FormData(composeForm);
      fd.set('keep_blobs', JSON.stringify(retainedBlobs));
      res = await fetch('/api/drafts/attachments', {
        method: 'POST',
        headers: { 'x-mail-csrf': csrfToken },
        body: fd
      });
    } else {
      res = await fetch('/api/drafts', {
        method: 'POST',
        headers: mailHeaders(),
        body: JSON.stringify({
          draft_id: f('draft_id').value,
          identity_email: f('identity_email').value,
          to: f('to').value,
          cc: f('cc').value,
          bcc: f('bcc').value,
          subject: f('subject').value,
          text: f('text').value,
          reply: f('reply').value,
          forward_of: f('forward_of').value,
          keep_blobs: retainedBlobs
        })
      });
    }
    if (res.status === 401 && interactive) {
      requestSignIn();
      return;
    }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not save draft.');
    draftModal.close();
    toast(body.previousDraftRetained
      ? 'Draft saved. The previous copy was retained because it changed or cleanup failed; review Drafts.'
      : 'Draft saved in Stalwart.');
    await load(false);
  } catch (err) {
    out.textContent = err.message || 'Could not save draft.';
  } finally {
    saveBtn.disabled = false;
  }
};

byId('discard-draft').onclick = () => {
  const id = composeForm.elements.namedItem('draft_id').value;
  if (id) discardDraftById(id);
};

composeForm.addEventListener('submit', async e => {
  e.preventDefault();
  const sendBtn = byId('send');
  const out = byId('draft-status');
  const f = name => composeForm.elements.namedItem(name);
  normalizeAddressFields();
  sendBtn.disabled = true;
  byId('close').disabled = true;
  out.textContent = 'Submitting to Stalwart…';
  try {
    const files = byId('attachments').files;
    let response;
    if (files.length) {
      const formData = new FormData(composeForm);
      formData.set('keep_blobs', JSON.stringify(retainedBlobs));
      response = await fetch('/api/send/attachments', {
        method: 'POST',
        headers: { 'x-mail-csrf': csrfToken },
        body: formData
      });
    } else {
      response = await fetch('/api/send', {
        method: 'POST',
        headers: mailHeaders(),
        body: JSON.stringify({
          draft_id: f('draft_id').value,
          identity_email: f('identity_email').value,
          to: f('to').value,
          cc: f('cc').value,
          bcc: f('bcc').value,
          subject: f('subject').value,
          text: f('text').value,
          reply: f('reply').value,
          forward_of: f('forward_of').value,
          keep_blobs: retainedBlobs
        })
      });
    }
    if (response.status === 401 && interactive) {
      requestSignIn();
      return;
    }
    const result = await response.json();
    if (!response.ok || !result.queued) {
      throw new Error(result.error || 'Stalwart did not confirm submission.');
    }
    draftModal.close();
    toast(
      'Submitted to your mail server. Open Delivery diagnostics for recipient status.' +
      (result.previousDraftRetained ? ' The previous draft was retained; review Drafts before sending it again.' : '')
    );
    await load(false);
  } catch (err) {
    out.textContent = err.message || 'Could not submit the message.';
  } finally {
    sendBtn.disabled = false;
    byId('close').disabled = false;
  }
});

draftModal.addEventListener('cancel', e => {
  if (byId('send').disabled) e.preventDefault();
});

/* ---------------- Full Folder Management ---------------- */

function openFolderManager(editBox = null) {
  byId('folder-status').textContent = '';
  const idInput = byId('folder-edit-id');
  const nameInput = byId('folder-name-input');
  const parentSelect = byId('folder-parent-select');
  const deleteZone = byId('folder-delete-zone');

  idInput.value = editBox ? editBox.id : '';
  nameInput.value = editBox ? editBox.name : '';
  byId('folder-dialog-title').textContent = editBox ? `Manage "${editBox.name}"` : 'New folder';
  deleteZone.hidden = !editBox;

  const opts = [el('option', '(Top level)')];
  opts[0].value = '';
  for (const { box, depth } of buildFolderTree(data.mailboxes)) {
    if (editBox && box.id === editBox.id) continue;
    const o = el('option', `${'  '.repeat(depth)}${box.name}`);
    o.value = box.id;
    if (editBox && editBox.parentId === box.id) o.selected = true;
    opts.push(o);
  }
  parentSelect.replaceChildren(...opts);
  folderDialog.showModal();
  nameInput.focus();
}

folderForm.addEventListener('submit', async e => {
  e.preventDefault();
  const id = byId('folder-edit-id').value;
  const name = byId('folder-name-input').value.trim();
  const parentId = byId('folder-parent-select').value || null;
  const statusNode = byId('folder-status');
  const saveBtn = byId('folder-save');
  saveBtn.disabled = true;
  statusNode.textContent = '';
  try {
    const endpoint = id ? '/api/folders/update' : '/api/folders';
    const payload = id ? { id, name, parent_id: parentId } : { name, parent_id: parentId };
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify(payload)
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not save folder.');
    folderDialog.close();
    activeFolder = body.id;
    data.position = 0;
    toast(id ? `Folder "${name}" updated.` : `Folder "${name}" created.`);
    await load(false);
  } catch (err) {
    statusNode.textContent = err.message || 'Folder update failed.';
  } finally {
    saveBtn.disabled = false;
  }
});

byId('delete-folder-btn').onclick = async () => {
  const id = byId('folder-edit-id').value;
  if (!id) return;
  const evacuate = byId('folder-evacuate').checked;
  const statusNode = byId('folder-status');
  try {
    const res = await fetch('/api/folders/delete', {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify({ id, evacuate_to_trash: evacuate })
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not delete folder.');
    folderDialog.close();
    activeFolder = 'inbox';
    data.position = 0;
    currentMessage = null;
    toast('Folder deleted.');
    await load(false);
  } catch (err) {
    statusNode.textContent = err.message || 'Could not delete folder.';
  }
};

/* ---------------- Delivery Diagnostics UI ---------------- */

async function openDeliveryDiagnostics() {
  if (!deliveryDialog.open) deliveryDialog.showModal();
  const container = byId('delivery-content');
  container.replaceChildren(el('p', 'Querying JMAP EmailSubmission records…', 'muted'));
  try {
    const res = await fetch('/api/submissions?limit=25');
    if (res.status === 401 && interactive) {
      requestSignIn();
      return;
    }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not load delivery diagnostics.');
    container.replaceChildren();
    if (!body.supported) {
      container.append(el('p', body.note || 'Submission diagnostics unavailable.', 'muted'));
      return;
    }
    if (!body.submissions || !body.submissions.length) {
      container.append(
        el(
          'p',
          'No JMAP submission records are currently retained by Stalwart for this mailbox.',
          'muted'
        )
      );
      return;
    }
    for (const sub of body.submissions) {
      const card = el('div', null, 'diag-card');
      const head = el('div', null, 'row-top');
      head.append(
        el('h3', sub.subject || '(No subject)'),
        el('span', sub.overall.toUpperCase(), statusBadgeClass(sub.overall))
      );
      card.append(head);
      card.append(
        el(
          'p',
          `Submitted: ${sub.sendAt ? new Date(sub.sendAt).toLocaleString() : 'Unknown'} · Envelope from: ${sub.mailFrom} · Queue state: ${sub.undoStatus || 'final'}`
        )
      );

      if (Array.isArray(sub.recipients) && sub.recipients.length) {
        const table = document.createElement('table');
        table.className = 'rcpt-table';
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const col of ['Recipient', 'Outcome', 'Delivered flag', 'Remote / Server SMTP Reply']) {
          hr.append(el('th', col));
        }
        thead.append(hr);
        table.append(thead);

        const tbody = document.createElement('tbody');
        for (const r of sub.recipients) {
          const tr = document.createElement('tr');
          tr.append(el('td', r.email));
          const stateTd = document.createElement('td');
          stateTd.append(el('span', r.state, statusBadgeClass(r.state)));
          tr.append(stateTd);
          tr.append(el('td', r.delivered));
          const replyTd = document.createElement('td');
          replyTd.append(el('code', r.smtpReply || '(Pending queue dispatch / no reply recorded)'));
          tr.append(replyTd);
          tbody.append(tr);
        }
        table.append(tbody);
        card.append(table);
      }
      container.append(card);
    }
  } catch (err) {
    container.replaceChildren(el('p', err.message || 'Could not load submissions.', 'error-text'));
  }
}

/* ---------------- Administrator Diagnostics UI ---------------- */

function kvItem(label, value) {
  const box = el('div', null, 'kv-item');
  box.append(el('small', label), el('strong', value ?? '—'));
  return box;
}

async function openAdminDiagnostics() {
  if (!adminDialog.open) adminDialog.showModal();
  const container = byId('admin-content');
  container.replaceChildren(el('p', 'Inspecting gateway posture and Stalwart capabilities…', 'muted'));
  try {
    const res = await fetch('/api/admin/diagnostics');
    if (res.status === 401 && interactive) {
      requestSignIn();
      return;
    }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || 'Could not load administrator diagnostics.');
    container.replaceChildren();

    const gw = body.gateway || {};
    const gwCard = el('div', null, 'diag-card');
    gwCard.append(el('h3', 'Gateway security & runtime posture'));
    const gwGrid = el('div', null, 'kv-grid');
    gwGrid.append(
      kvItem('Organization', gw.organizationName || 'Sovereign Mail'),
      kvItem('Auth mode', gw.mode === 'oauth' ? 'OAuth 2.1 + S256 PKCE' : `Lab (${gw.mode})`),
      kvItem('Organization domain', gw.organizationDomain || '(Fixed single-mailbox pilot)'),
      kvItem('Public origin', gw.publicOrigin),
      kvItem('JMAP server origin', gw.jmapOrigin),
      kvItem('OAuth scopes', gw.oauthScopes || 'Lab basic/session'),
      kvItem('Session idle timeout', `${gw.sessionTimeoutMinutes ?? 20} min`),
      kvItem(
        'Webmail downloads',
        gw.allowAttachmentDownloads === false ? 'Disabled by policy' : 'Allowed (nosniff)'
      ),
      kvItem(
        'Recipient policy',
        gw.sendingPolicy === 'all-external-permitted'
          ? 'All external (*)'
          : `Allowlist (${gw.allowedRecipientsCount})`
      ),
      kvItem('Active sessions', `${gw.activeSessions} / ${gw.maxSessions}`),
      kvItem(
        'Attachment limits',
        `${gw.attachmentLimits?.maxCount} files · ${Math.round((gw.attachmentLimits?.maxTotalBytes || 0) / 1048576)} MiB max`
      )
    );
    gwCard.append(gwGrid);
    if (Array.isArray(gw.sessionCapabilities) && gw.sessionCapabilities.length) {
      const caps = el(
        'p',
        `Advertised JMAP capabilities: ${gw.sessionCapabilities.join(', ')}`,
        'diag-note'
      );
      gwCard.append(caps);
    }
    container.append(gwCard);

    const adm = body.admin || {};
    const admCard = el('div', null, 'diag-card');
    const admHead = el('div', null, 'row-top');
    admHead.append(
      el('h3', 'Stalwart server management probe'),
      el(
        'span',
        adm.authorized ? 'ADMIN AUTHORIZED' : 'STANDARD USER SCOPE',
        adm.authorized ? 'badge ok' : 'badge warn'
      )
    );
    admCard.append(admHead);

    if (!adm.authorized) {
      admCard.append(
        el(
          'p',
          adm.reason ||
            'Current session operates with user-level mail scope only. Use Stalwart WebAdmin for privileged server administration.'
        )
      );
    } else {
      const admGrid = el('div', null, 'kv-grid');
      admGrid.append(
        kvItem('Managed domains', String((adm.domains || []).length)),
        kvItem('Total accounts', adm.accountsTotal ?? 'Restricted'),
        kvItem('Active MTA queue', String(adm.queue?.total ?? 0)),
        kvItem('DKIM signatures', String((adm.dkimSignatures || []).length)),
        kvItem('TLS certificates', adm.certificatesTotal ?? 'Restricted'),
        kvItem('OAuth clients', adm.oauthClientsTotal ?? 'Restricted')
      );
      admCard.append(admGrid);

      if (Array.isArray(adm.domains) && adm.domains.length) {
        admCard.append(
          el(
            'p',
            `Configured domains: ${adm.domains.map(d => d.name).join(', ')}`,
            'diag-note'
          )
        );
      }
      if (Array.isArray(adm.dkimSignatures) && adm.dkimSignatures.length) {
        admCard.append(
          el(
            'p',
            `DKIM selectors: ${adm.dkimSignatures.map(k => `${k.selector || '?'}._domainkey.${k.domain || '?'} (${k.algorithm || 'key'})`).join(', ')}`,
            'diag-note'
          )
        );
      }
      if (Array.isArray(adm.queue?.messages) && adm.queue.messages.length) {
        const table = document.createElement('table');
        table.className = 'rcpt-table';
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const col of ['Queue ID', 'Return-Path', 'Recipients', 'Created', 'Next retry', 'Action']) {
          hr.append(el('th', col));
        }
        thead.append(hr);
        table.append(thead);
        const tbody = document.createElement('tbody');
        for (const q of adm.queue.messages) {
          const tr = document.createElement('tr');
          const actTd = document.createElement('td');
          const cancelBtn = el('button', 'Cancel', 'quiet danger-btn');
          cancelBtn.type = 'button';
          cancelBtn.onclick = async () => {
            if (!confirm(`Cancel queued message ${q.id}?`)) return;
            const r = await fetch('/api/admin/queue/action', {
              method: 'POST',
              headers: mailHeaders(),
              body: JSON.stringify({ id: q.id, action: 'cancel' })
            });
            const b = await r.json();
            if (!r.ok) toast(b.error || 'Could not cancel message.');
            else {
              toast(`Queued message ${q.id} cancelled.`);
              openAdminDiagnostics();
            }
          };
          actTd.append(cancelBtn);
          tr.append(
            el('td', q.id),
            el('td', q.returnPath || '—'),
            el('td', String(q.recipientCount)),
            el('td', q.createdAt ? new Date(q.createdAt).toLocaleString() : '—'),
            el('td', q.nextRetry ? new Date(q.nextRetry).toLocaleString() : 'Immediate'),
            actTd
          );
          tbody.append(tr);
        }
        table.append(tbody);
        admCard.append(table);
      }

      // Interactive Account Management, Directory Policy & Audit Log
      const mgmtSlot = el('div');
      container.append(admCard, mgmtSlot);
      await renderAdminManagement(mgmtSlot);
      return;
    }
    container.append(admCard);
  } catch (err) {
    container.replaceChildren(
      el('p', err.message || 'Could not load administrator diagnostics.', 'error-text')
    );
  }
}

async function renderAdminManagement(slot) {
  slot.replaceChildren(el('p', 'Loading organization accounts & audit log…', 'muted'));
  try {
    const res = await fetch('/api/admin/accounts');
    if (!res.ok) {
      slot.replaceChildren();
      return;
    }
    const body = await res.json();
    slot.replaceChildren();

    // 1. Create Account Card
    const createCard = el('div', null, 'diag-card');
    createCard.append(el('h3', 'Add organization account'));
    const form = document.createElement('form');
    form.className = 'kv-grid';
    const userIn = document.createElement('input');
    userIn.placeholder = 'username (e.g. jane)';
    userIn.required = true;
    const nameIn = document.createElement('input');
    nameIn.placeholder = 'Display name';
    const pwIn = document.createElement('input');
    pwIn.type = 'password';
    pwIn.placeholder = 'Initial password (min 8 chars)';
    pwIn.required = true;
    pwIn.minLength = 8;
    const roleSel = document.createElement('select');
    roleSel.append(el('option', 'User'), el('option', 'Admin'));
    const createBtn = el('button', 'Create mailbox', 'primary');
    createBtn.type = 'submit';
    const createStatus = el('p', '', 'error-text');
    form.append(userIn, nameIn, pwIn, roleSel, createBtn);
    form.onsubmit = async e => {
      e.preventDefault();
      createBtn.disabled = true;
      createStatus.textContent = '';
      try {
        const r = await fetch('/api/admin/accounts', {
          method: 'POST',
          headers: mailHeaders(),
          body: JSON.stringify({
            username: userIn.value.trim(),
            display_name: nameIn.value.trim(),
            password: pwIn.value,
            role: roleSel.value
          })
        });
        const b = await r.json();
        if (!r.ok) throw new Error(b.error || 'Failed to create account.');
        toast(`Created ${b.email} (${b.role}).`);
        openAdminDiagnostics();
      } catch (err) {
        createStatus.textContent = err.message;
      } finally {
        createBtn.disabled = false;
      }
    };
    createCard.append(form, createStatus);
    slot.append(createCard);

    // 2. Existing Accounts Table (Suspend / Enable / Reset Password / Delete)
    const accCard = el('div', null, 'diag-card');
    accCard.append(el('h3', `Organization accounts (${(body.accounts || []).length})`));
    if (Array.isArray(body.accounts) && body.accounts.length) {
      const table = document.createElement('table');
      table.className = 'rcpt-table';
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      for (const col of ['Username', 'Display name', 'Role', 'Status', 'Moderate']) {
        hr.append(el('th', col));
      }
      thead.append(hr);
      table.append(thead);
      const tbody = document.createElement('tbody');
      for (const a of body.accounts) {
        const tr = document.createElement('tr');
        const statusTd = document.createElement('td');
        statusTd.append(
          el('span', a.enabled ? 'Active' : 'Suspended', a.enabled ? 'badge ok' : 'badge err')
        );
        const actionsTd = document.createElement('td');
        actionsTd.className = 'top-controls';

        const toggleBtn = el('button', a.enabled ? 'Suspend' : 'Enable', 'quiet');
        toggleBtn.type = 'button';
        toggleBtn.onclick = async () => {
          const r = await fetch('/api/admin/accounts/update', {
            method: 'POST',
            headers: mailHeaders(),
            body: JSON.stringify({ id: a.id, enabled: !a.enabled })
          });
          const b = await r.json();
          if (!r.ok) toast(b.error || 'Update failed.');
          else {
            toast(`Account ${a.name} ${a.enabled ? 'suspended' : 'enabled'}.`);
            openAdminDiagnostics();
          }
        };

        const pwBtn = el('button', 'Reset PW', 'quiet');
        pwBtn.type = 'button';
        pwBtn.onclick = async () => {
          const nextPw = prompt(`New password for ${a.name} (min 8 chars):`);
          if (!nextPw) return;
          const r = await fetch('/api/admin/accounts/update', {
            method: 'POST',
            headers: mailHeaders(),
            body: JSON.stringify({ id: a.id, new_password: nextPw })
          });
          const b = await r.json();
          if (!r.ok) toast(b.error || 'Password reset failed.');
          else toast(`Password updated for ${a.name}.`);
        };

        const delBtn = el('button', 'Delete', 'quiet danger-btn');
        delBtn.type = 'button';
        delBtn.onclick = async () => {
          if (!confirm(`Permanently delete account "${a.name}" and its mailbox?`)) return;
          const r = await fetch('/api/admin/accounts/delete', {
            method: 'POST',
            headers: mailHeaders(),
            body: JSON.stringify({ id: a.id })
          });
          const b = await r.json();
          if (!r.ok) toast(b.error || 'Deletion failed.');
          else {
            toast(`Account ${a.name} deleted.`);
            openAdminDiagnostics();
          }
        };

        actionsTd.append(toggleBtn, pwBtn, delBtn);
        tr.append(
          el('td', a.name || a.id),
          el('td', a.description || '—'),
          el('td', a.role || 'User'),
          statusTd,
          actionsTd
        );
        tbody.append(tr);
      }
      table.append(tbody);
      accCard.append(table);
    }
    slot.append(accCard);

    // 3. Directory Autocomplete Policy Toggle
    if (typeof body.directoryQueriesEnabled === 'boolean') {
      const polCard = el('div', null, 'diag-card');
      const row = el('div', null, 'row-top');
      row.append(
        el(
          'span',
          `Internal directory autocomplete (Principal/query): ${body.directoryQueriesEnabled ? 'Enabled' : 'Disabled'}`
        )
      );
      const toggleDir = el(
        'button',
        body.directoryQueriesEnabled ? 'Disable directory' : 'Enable directory',
        'quiet'
      );
      toggleDir.type = 'button';
      toggleDir.onclick = async () => {
        const r = await fetch('/api/admin/policy/directory', {
          method: 'POST',
          headers: mailHeaders(),
          body: JSON.stringify({ allow_directory_queries: !body.directoryQueriesEnabled })
        });
        const b = await r.json();
        if (!r.ok) toast(b.error || 'Could not update directory policy.');
        else {
          toast('Directory policy updated.');
          openAdminDiagnostics();
        }
      };
      row.append(toggleDir);
      polCard.append(row);
      slot.append(polCard);
    }

    // 4. Recent Gateway Operational Audit Log
    if (Array.isArray(body.auditEvents) && body.auditEvents.length) {
      const auditCard = el('div', null, 'diag-card');
      auditCard.append(el('h3', 'Recent gateway activity & audit log'));
      const table = document.createElement('table');
      table.className = 'rcpt-table';
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      for (const col of ['Time (UTC)', 'Event', 'Outcome', 'Detail']) {
        hr.append(el('th', col));
      }
      thead.append(hr);
      table.append(thead);
      const tbody = document.createElement('tbody');
      for (const ev of body.auditEvents.slice(0, 25)) {
        const tr = document.createElement('tr');
        tr.append(
          el('td', ev.ts ? new Date(ev.ts * 1000).toISOString().replace('T', ' ').slice(0, 19) : '—'),
          el('td', ev.event || ''),
          el('td', ev.outcome || ''),
          el('td', ev.detail || '')
        );
        tbody.append(tr);
      }
      table.append(tbody);
      auditCard.append(table);
      slot.append(auditCard);
    }
  } catch {
    slot.replaceChildren();
  }
}

/* ---------------- Event Listeners ---------------- */

byId('compose').onclick = () => openCompose();
byId('close').onclick = () => draftModal.close();
byId('refresh').onclick = () => load(true);
byId('new-folder').onclick = () => openFolderManager(null);
byId('edit-folder').onclick = () => {
  const box = currentBox();
  if (box && !box.system) openFolderManager(box);
};
byId('folder-close').onclick = () => folderDialog.close();
byId('folder-cancel').onclick = () => folderDialog.close();

byId('open-delivery').onclick = () => openDeliveryDiagnostics();
byId('refresh-delivery').onclick = () => openDeliveryDiagnostics();
byId('close-delivery').onclick = () => deliveryDialog.close();

byId('open-admin').onclick = () => openAdminDiagnostics();
byId('refresh-admin').onclick = () => openAdminDiagnostics();
byId('close-admin').onclick = () => adminDialog.close();

byId('search').onsubmit = e => {
  e.preventDefault();
  data.position = 0;
  load(false);
};
byId('filter-facet').onchange = () => {
  data.position = 0;
  load(false);
};
byId('clear-search').onclick = () => {
  byId('query').value = '';
  byId('filter-facet').value = 'all';
  data.position = 0;
  load(false);
};

byId('page-size').onchange = () => {
  data.position = 0;
  load(false);
};
byId('previous').onclick = () => {
  const step = Number(byId('page-size').value) || 25;
  data.position = Math.max(0, data.position - step);
  load(false);
};
byId('next').onclick = () => {
  const step = Number(byId('page-size').value) || 25;
  data.position += step;
  load(false);
};

byId('select-all').onchange = e => {
  if (e.target.checked) {
    for (const m of data.messages) selectedIds.add(m.id);
  } else {
    selectedIds.clear();
  }
  for (const row of messagesEl.querySelectorAll('input[type="checkbox"]')) {
    row.checked = e.target.checked;
  }
  updateActionControls();
};

byId('actions').onclick = e => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const act = btn.dataset.action;
  if (act === 'destroy') {
    if (!confirm(`Permanently delete ${selectedIds.size} selected message(s)?`)) return;
  }
  runAction(act);
};

byId('move-target').onchange = e => {
  const dest = e.target.value;
  e.target.value = '';
  if (dest) runAction('move', null, dest);
};

byId('oauth-button').onclick = async () => {
  const b = byId('oauth-button');
  const s = byId('login-status');
  b.disabled = true;
  s.textContent = 'Opening organization sign-in…';
  try {
    const res = await fetch('/api/oauth/start', {
      method: 'POST',
      headers: mailHeaders(),
      body: '{}'
    });
    const result = await res.json();
    if (!res.ok) throw new Error(result.error || 'Could not start sign-in.');
    const next = new URL(result.redirect);
    if (next.protocol !== 'https:') throw new Error('Untrusted sign-in URL.');
    window.location.assign(next.href);
  } catch (err) {
    s.textContent = err.message || 'Could not open sign-in.';
    b.disabled = false;
  }
};

signInDialog.addEventListener('cancel', e => e.preventDefault());

loginForm.addEventListener('submit', async e => {
  e.preventDefault();
  const button = byId('login-button');
  const out = byId('login-status');
  const input = Object.fromEntries(new FormData(loginForm));
  button.disabled = true;
  out.textContent = 'Checking mailbox…';
  loginForm.elements.namedItem('password').value = '';
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: mailHeaders(),
      body: JSON.stringify(input)
    });
    const result = await res.json();
    if (!res.ok) throw new Error(result.error || 'Sign-in failed.');
    loginForm.reset();
    out.textContent = '';
    await load(true);
  } catch (err) {
    out.textContent = err.message || 'Sign-in failed.';
  } finally {
    button.disabled = false;
  }
});

byId('logout').onclick = async () => {
  ++loadSeq;
  try {
    const res = await fetch('/api/logout', {
      method: 'POST',
      headers: mailHeaders(),
      body: '{}'
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error('Could not sign out. Retry or close the dashboard.');
    if (body.csrf) csrfToken = body.csrf;
    requestSignIn();
  } catch (err) {
    toast(err.message);
  }
};

load(true);
