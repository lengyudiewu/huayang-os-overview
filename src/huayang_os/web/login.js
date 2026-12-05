'use strict';
const form = document.getElementById('login-form');
const submit = document.getElementById('login-submit');
const status = document.getElementById('login-status');
const password = document.getElementById('login-password');
const authEvent = 'huayang_workbench_event';
let revokedDuringLogin = false;
if (window.top !== window.self) window.top.location.replace('/workbench/login#credentials');
function returnToWorkbench() {
  location.replace('/workbench/' + (location.hash === '#login' ? '' : location.hash));
}
function message(text) {
  status.textContent = text;
  status.hidden = !text;
}
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  submit.textContent = '正在登录…';
  revokedDuringLogin = false;
  message('');
  try {
    const response = await fetch('/workbench/api/session/login', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({account: document.getElementById('login-account').value, password: password.value})
    });
    const result = await response.json();
    if (!response.ok || result.authenticated !== true) {
      message(response.status === 401 ? '账号或密码不正确，请重新输入。' :
              response.status === 429 ? '尝试次数过多，请稍后再登录。' : '暂时无法登录，请重试。');
      password.focus();
      return;
    }
    if (revokedDuringLogin) {
      await fetch('/workbench/api/session/logout', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:'{}'});
      message('另一个页面已退出工作台，请重新登录。');
      return;
    }
    localStorage.setItem(authEvent, Date.now()+':login:'+Math.random());
    returnToWorkbench();
  } catch (_) {
    message('工作台暂时无法连接，请重试。');
  } finally {
    password.value = '';
    submit.textContent = '登录';
    submit.disabled = false;
  }
});
window.addEventListener('storage', event => {
  if (event.key !== authEvent) return;
  if (submit.disabled && event.newValue?.includes(':logout:')) revokedDuringLogin = true;
  if (!submit.disabled && event.newValue?.includes(':login:')) returnToWorkbench();
});
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });

