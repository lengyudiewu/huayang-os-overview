'use strict';
const $ = id => document.getElementById(id);
if (new URLSearchParams(location.search).get('embedded') === '1') document.body.classList.add('embedded');
const types = {model_api:'模型 API', api:'其他 API', website:'网站账号', application:'应用账号'};
let records = [], editingRecord = null, detailId = null, toastTimer, secretTimer, revealed = '', detailGeneration = 0;
let authGeneration = 0, listGeneration = 0, editGeneration = 0, listLoaded = false, refreshAfterDetail = false;
let usageFilter = 'enabled', pendingListWrite = '';
const usageFilters = document.querySelectorAll('[data-usage-filter]');
const usageDate = new Intl.DateTimeFormat('zh-CN', {year:'numeric', month:'2-digit', day:'2-digit'});
const usageTime = new Intl.DateTimeFormat('zh-CN', {dateStyle:'medium', timeStyle:'medium'});
const node = (tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
};
function notify(message) {
  clearTimeout(toastTimer); $('toast').textContent = message; $('toast').hidden = false;
  toastTimer = setTimeout(() => {$('toast').hidden = true;}, 5000);
}
function authError(message) {
  ++authGeneration; ++listGeneration;
  $('auth-note').replaceChildren(node('span', message + ' '));
  const link = node('a', '登录'); link.href = '/workbench/login#credentials'; link.target = '_top'; $('auth-note').append(link);
  $('auth-note').hidden = false; $('add-credential').disabled = true;
  records = []; listLoaded = false; refreshAfterDetail = false; pendingListWrite = '';
  setListReadStatus(); render(); hideSecret();
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
}
async function api(path = '', method = 'GET', body) {
  const generation = authGeneration;
  const response = await fetch('/workbench/api/credentials' + path, {
    method, headers:{'Content-Type':'application/json'}, credentials:'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body), cache:'no-store'
  });
  const result = await response.json();
  if (generation !== authGeneration) throw new Error('登录已变化，请重新操作。');
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) authError(result.error || '登录已失效。');
    throw new Error(result.error || '操作未完成');
  }
  return result;
}
const action = (text, label, onClick, className='text-button') => {
  const button = node('button', text, className); button.type = 'button'; button.setAttribute('aria-label', label);
  button.addEventListener('click', async () => {
    try {
      const pending = onClick();
      if (pending) {button.disabled = true; await pending;}
    } catch (error) {notify(error.message);} finally {button.disabled = false;}
  });
  return button;
};
function setListReadStatus(state) {
  const status = $('list-read-status'), button = $('refresh-credentials');
  const messages = {
    loading: listLoaded ? '正在更新，当前显示上次读取的记录。' : '正在读取凭证…',
    failed: listLoaded ? '列表暂未更新，当前显示上次读取的记录。' : '暂时无法读取凭证列表。'
  };
  const message = messages[state] ? pendingListWrite + messages[state] : '';
  status.dataset.state = state || '';
  status.hidden = !message;
  status.textContent = message;
  button.textContent = state === 'failed' ? '重试列表' : '刷新列表';
  button.setAttribute('aria-disabled', String(state === 'loading'));
}

async function load(writeStatus = '') {
  if (writeStatus) pendingListWrite = writeStatus;
  const generation = ++listGeneration;
  setListReadStatus('loading');
  try {
    const result = await api();
    if (generation !== listGeneration) return;
    if (!Array.isArray(result.credentials)) throw new Error('凭证列表格式无法识别');
    records = result.credentials; listLoaded = true; pendingListWrite = '';
    $('auth-note').hidden = true; $('add-credential').disabled = false; render();
    setListReadStatus();
  } catch {
    if (generation === listGeneration) setListReadStatus('failed');
  }
}

function setUsageFilter(value) {
  usageFilter = value;
  for (const button of usageFilters) button.setAttribute('aria-pressed', String(button.dataset.usageFilter === value));
}

function matchesUsage(record) {
  if (usageFilter === 'enabled') return record.enabled;
  if (usageFilter === 'disabled') return !record.enabled;
  if (usageFilter === 'unrecorded') return record.usage_count === 0;
  if (usageFilter === 'temporary') return record.temporary === true;
  return true;
}

function compareCredentials(first, second, sort) {
  if (sort === 'count') {
    const byCount = (second.usage_count ?? -1) - (first.usage_count ?? -1);
    if (byCount) return byCount;
  }
  if (sort !== 'name') {
    const a = first.last_used_at, b = second.last_used_at;
    if (a !== b) {
      if (!a) return 1;
      if (!b) return -1;
      return (a < b ? -1 : 1) * (sort === 'oldest' ? 1 : -1);
    }
  }
  return first.name.localeCompare(second.name, 'zh-CN') || first.id.localeCompare(second.id);
}

function usageCount(record) {
  return Number.isSafeInteger(record.usage_count) && record.usage_count >= 0
    ? record.usage_count.toLocaleString('zh-CN') + ' 次' : '统计不可用';
}

function usageCell(record) {
  const cell = node('td', undefined, 'usage-cell');
  cell.append(node('div', usageCount(record), 'usage-count'));
  if (record.last_used_at) {
    const time = node('time', usageDate.format(new Date(record.last_used_at)), 'usage-date');
    time.dateTime = record.last_used_at;
    time.title = usageTime.format(new Date(record.last_used_at));
    cell.append(time);
  } else if (record.usage_count === 0) {
    cell.append(node('div', '暂无记录', 'usage-date'));
  }
  return cell;
}

function render() {
  const query = $('search').value.trim().toLocaleLowerCase(), kind = $('type-filter').value, sort = $('usage-sort').value;
  const found = records.filter(record => (kind === 'all' || record.kind === kind) && matchesUsage(record) &&
    [record.name, record.service, record.account].some(value => (value || '').toLocaleLowerCase().includes(query)))
    .sort((first, second) => compareCredentials(first, second, sort));
  const focused = document.activeElement, focusedId = focused?.closest('#credential-list tr')?.dataset.credentialId;
  let nextFocus;
  $('credential-list').replaceChildren(); $('empty').hidden = !listLoaded || found.length !== 0;
  if (listLoaded) $('result-count').textContent = `显示 ${found.length} / ${records.length} 条`;
  else if (!$('auth-note').hidden) $('result-count').textContent = '';
  for (const record of found) {
    const row = node('tr'); row.dataset.credentialId = record.id;
    const nameCell = node('td'), nameWrap = node('div', undefined, 'name-cell');
    const icon = node('span', record.name.slice(0, 1), 'provider-icon'), nameCopy = node('div');
    icon.setAttribute('aria-hidden', 'true'); nameCopy.append(node('div', record.name, 'credential-name' + (record.enabled ? '' : ' disabled-name')));
    const labels = [!record.enabled && '已停用', record.temporary && '临时凭证'].filter(Boolean);
    if (labels.length) nameCopy.append(node('div', labels.join(' · '), 'disabled-note'));
    nameWrap.append(icon, nameCopy); nameCell.append(nameWrap);
    const operations = node('td'), buttons = node('div', undefined, 'actions');
    buttons.append(action('查看', '查看' + record.name, () => openDetail(record)),
      action('编辑', '编辑' + record.name, () => openEditor(record)),
      action(record.enabled ? '停用' : '启用', (record.enabled ? '停用' : '启用') + record.name, async () => {
        const result = await api('/' + record.id, 'PUT', {version:record.version, enabled:!record.enabled});
        const message = result.credential.enabled ? '凭证已启用' : '凭证已停用';
        notify([message, result.warning].filter(Boolean).join('。'));
        await load(message + '。');
      }, 'toggle'));
    operations.append(buttons);
    row.append(nameCell, node('td', types[record.kind], 'type-cell type-column'),
      node('td', record.account || record.service || '—', 'service-cell service-column'), usageCell(record), operations);
    $('credential-list').append(row);
    if (record.id === focusedId) nextFocus = buttons.children[Array.from(focused.parentElement.children).indexOf(focused)];
  }
  if (focusedId) (nextFocus || Array.from(usageFilters).find(button => button.dataset.usageFilter === usageFilter))?.focus();
}
function reconcileForm() {
  const kind = $('credential-kind').value, isApi = ['model_api', 'api'].includes(kind);
  $('account-field').hidden = isApi; $('credential-account').disabled = isApi;
  $('address-field').hidden = isApi; $('credential-address').disabled = isApi;
  $('secret-field-label').textContent = isApi ? 'API Key' : '密码';
  $('address-label').textContent = kind === 'website' ? '网站地址' : '应用服务地址';
}
function openEditor(record=null) {
  ++editGeneration;
  editingRecord = record; $('credential-form').reset(); $('edit-title').textContent = record ? '编辑凭证' : '新增凭证';
  $('edit-status').textContent = '';
  for (const field of ['name', 'kind', 'address', 'account', 'service', 'notes'])
    $('credential-' + field).value = record?.[field] ?? (field === 'kind' ? 'model_api' : '');
  $('credential-secret').required = !record;
  $('credential-secret').placeholder = record ? '留空保留原值' : '';
  $('secret-help').textContent = record ? '只在更换密钥或密码时填写。' : '填写密钥或密码。';
  $('credential-enabled').checked = record?.enabled ?? true; $('more-settings').open = false;
  $('credential-temporary').checked = record?.temporary === true;
  reconcileForm(); $('edit-dialog').showModal();
}
function hideSecret() {
  ++detailGeneration; clearTimeout(secretTimer); revealed = ''; $('detail-secret').type = 'password';
  $('detail-secret').value = '••••••••'; $('reveal-secret').textContent = '查看';
}
function openDetail(record) {
  detailId = record.id; $('detail-title').textContent = record.name; $('detail-facts').replaceChildren();
  const lastUsed = record.last_used_at ? usageTime.format(new Date(record.last_used_at)) : record.usage_count === 0 ? '暂无记录' : '';
  for (const [label, value] of [['类型', types[record.kind]], ['状态', record.enabled ? '已启用' : '已停用'],
    ['标记', record.temporary === true ? '临时凭证' : '常规凭证'], ['服务', record.service], ['地址', record.address], ['登录账号', record.account], ['备注', record.notes],
    ['调用次数', usageCount(record)], ['最近调用', lastUsed]])
    if (value) $('detail-facts').append(node('dt', label), node('dd', value));
  $('detail-secret-label').textContent = ['model_api', 'api'].includes(record.kind) ? 'API Key' : '密码';
  hideSecret(); $('detail-dialog').showModal();
}
async function readSecret() {
  const identifier = detailId, generation = detailGeneration, cached = Boolean(revealed);
  const value = revealed || (await api('/' + identifier + '/reveal', 'POST', {})).secret;
  if (detailId !== identifier || detailGeneration !== generation || !$('detail-dialog').open)
    throw new Error('窗口已切换，请重新操作。');
  if (!cached) refreshAfterDetail = true;
  revealed = value;
  clearTimeout(secretTimer); secretTimer = setTimeout(hideSecret, 30000);
  return revealed;
}
$('add-credential').addEventListener('click', () => openEditor());
$('search').addEventListener('input', render); $('type-filter').addEventListener('change', render);
$('usage-sort').addEventListener('change', render);
for (const button of usageFilters) button.addEventListener('click', () => {setUsageFilter(button.dataset.usageFilter); render();});
$('refresh-credentials').addEventListener('click', event => {
  if (event.currentTarget.getAttribute('aria-disabled') !== 'true') return load();
});
$('clear-credential-filters').addEventListener('click', () => {
  $('search').value = ''; $('type-filter').value = 'all'; setUsageFilter('all'); render(); $('search').focus();
});
$('credential-kind').addEventListener('change', reconcileForm);
document.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', () => $(button.dataset.close).close()));
$('detail-dialog').addEventListener('close', () => {
  hideSecret();
  if (refreshAfterDetail) {
    refreshAfterDetail = false;
    load();
  }
});
$('edit-dialog').addEventListener('close', () => {
  if ($('edit-dialog').open) return;
  ++editGeneration;
  editingRecord = null; $('credential-secret').value = '';
});
document.addEventListener('visibilitychange', () => {if (document.hidden) hideSecret();});
$('reveal-secret').addEventListener('click', async () => {
  if ($('detail-secret').type === 'text') {hideSecret(); return;}
  try {
    const identifier = detailId, value = await readSecret();
    if (!$('detail-dialog').open || detailId !== identifier) {hideSecret(); return;}
    $('detail-secret').value = value; $('detail-secret').type = 'text'; $('reveal-secret').textContent = '隐藏';
  } catch (error) {notify(error.message);}
});
$('copy-secret').addEventListener('click', async () => {
  const identifier = detailId, generation = detailGeneration;
  try {
    const value = await readSecret();
    if (detailId !== identifier || detailGeneration !== generation || !$('detail-dialog').open) return;
    await navigator.clipboard.writeText(value); notify('已复制');
  }
  catch (error) {notify(error.message || '复制未完成，请使用查看功能。');}
});
$('edit-from-detail').addEventListener('click', () => {
  const record = records.find(item => item.id === detailId); $('detail-dialog').close(); openEditor(record);
});
$('credential-form').addEventListener('submit', async event => {
  event.preventDefault(); const button = event.submitter; button.disabled = true;
  const submittedGeneration = editGeneration;
  $('edit-status').textContent = '';
  try {
    const existing = editingRecord, kind = $('credential-kind').value;
    const values = {kind, enabled:$('credential-enabled').checked};
    for (const field of ['name', 'address', 'account', 'service', 'notes']) values[field] = $('credential-' + field).value.trim();
    if ($('credential-secret').value) values.secret = $('credential-secret').value;
    const temporary = $('credential-temporary').checked;
    const labelOnly = existing && Object.entries(values).every(([key, value]) =>
      value === (typeof value === 'string' ? (existing[key] ?? '').trim() : existing[key]));
    const payload = labelOnly ? {temporary, version:existing.version} : {...values, temporary};
    if (existing) payload.version = existing.version;
    const result = await api(existing ? '/' + existing.id : '', existing ? 'PUT' : 'POST', payload);
    const sameEditor = submittedGeneration === editGeneration && $('edit-dialog').open;
    if (sameEditor) $('edit-dialog').close();
    if (sameEditor && !existing) {
      $('search').value = ''; $('type-filter').value = 'all'; setUsageFilter(result.credential.enabled ? 'enabled' : 'disabled');
    }
    notify(result.warning || (sameEditor ? '已保存' : '已保存 ' + values.name));
    await load('凭证已保存。');
  } catch (error) {
    if (submittedGeneration === editGeneration && $('edit-dialog').open) $('edit-status').textContent = error.message;
    else notify(error.message);
  } finally {button.disabled = false;}
});
window.addEventListener('storage', event => {
  if (event.key === 'huayang_workbench_event' || event.key === null) authError('登录已变化，请返回工作台。');
});
load();
