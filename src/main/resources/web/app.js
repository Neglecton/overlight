import {changes, endSession, post, refresh, session, state} from './api.js';
import {$, $$, busy, checkPassword, confirmAction, dismissDialogs, el, empty, formatTime, hidePasswords, icon, invalid, note, setupPasswords} from './ui.js';
import {overviewPage, logsPage, settingsPage} from './pages.js';
import {rulesPage} from './rules.js';
import {certificatesPage} from './certificates.js';

const routes = new Map([
  ['overview', ['状态概览', overviewPage]],
  ['rules', ['代理规则', rulesPage]],
  ['certificates', ['证书管理', certificatesPage]],
  ['logs', ['操作日志', logsPage]],
  ['settings', ['后台设置', settingsPage]]
]);
const auth = $('#auth');
const page = $('#page');
const reload = $('#refresh');
const consoleView = $('#console');
let initializing, route, updatePage, timer;
setupPasswords(auth);

function showLogin(setup, message = '') {
  clearTimeout(timer);
  dismissDialogs();
  updatePage = null;
  route = null;
  page.replaceChildren();
  $('#page-action').replaceChildren();
  $('#toasts').replaceChildren();
  $('#updated').textContent = '';
  $('#version').textContent = '';
  $('#sync-error').hidden = true;
  consoleView.hidden = true;
  $('#welcome').hidden = false;
  $('#checking').hidden = $('#session-failure').hidden = true;
  initializing = setup;
  auth.reset();
  auth.hidden = false;
  hidePasswords(auth);
  $('#setup-code').hidden = $('#setup-repeat').hidden = $('#auth-hint').hidden = !setup;
  $('#code').disabled = $('#auth-repeat').disabled = !setup;
  $('#auth-title').textContent = setup ? '设置管理员' : '管理员登录';
  $('#auth-info').textContent = message || (setup ? '首次使用，请验证初始化码并设置登录密码。' : '请输入密码，进入 Overlight 管理后台。');
  $('#auth-password-label').textContent = setup ? '设置密码' : '管理员密码';
  const password = $('#auth-password');
  password.autocomplete = setup ? 'new-password' : 'current-password';
  password.minLength = setup ? 10 : 1;
  password.placeholder = setup ? '至少输入 10 位密码' : '输入管理员密码';
  $('#auth-submit').replaceChildren(setup ? '创建管理员并登录' : '登录', icon('arrow'));
  note($('#auth-error'), '');
  document.title = `${$('#auth-title').textContent} · Overlight`;
  (setup ? $('#code') : password).focus();
}

async function connect() {
  $('#checking').hidden = false;
  $('#session-failure').hidden = true;
  try {
    const current = await session();
    if (current.authenticated) enter();
    else showLogin(!current.initialized);
  } catch (error) {
    $('#checking').hidden = true;
    $('#session-failure').hidden = false;
    $('#session-message').textContent = error.message;
    $('#reconnect').focus();
  }
}

$('#reconnect').addEventListener('click', connect);
auth.addEventListener('submit', event => {
  event.preventDefault();
  const password = $('#auth-password');
  if (initializing) {
    if (!$('#code').value.trim()) return invalid($('#code'), '请粘贴控制台中的初始化码。');
    if (!checkPassword(password, $('#auth-repeat'))) return;
  }
  const payload = {password: password.value};
  if (initializing) payload.code = $('#code').value.trim();
  busy(auth, $('#auth-submit'), async () => {
    const current = await session(initializing ? 'setup' : 'login', payload);
    if (!current.authenticated) throw new Error('未能登录，请检查输入后重试。');
    auth.reset();
    enter();
  }, $('#auth-error'));
});

$('#logout').addEventListener('click', () => confirmAction({
  title: '退出管理后台？', detail: '退出后，已启用的规则仍会继续运行。', label: '退出登录',
  action: async () => {
    await post('logout', {});
    endSession('已安全退出，请输入管理员密码重新登录。');
  }
}));
changes.addEventListener('signed-out', event => showLogin(false, event.detail));

function enter() {
  $('#welcome').hidden = true;
  auth.hidden = true;
  consoleView.hidden = false;
  $('#service-status').textContent = '正在同步';
  $('#service-dot').className = 'dot';
  navigate();
  refresh();
}

function navigate() {
  if (consoleView.hidden) return;
  const requested = location.hash.slice(1);
  if (requested === 'content' && route) return;
  const next = routes.has(requested) ? requested : 'overview';
  if (route === next) return;
  route = next;
  const [title] = routes.get(route);
  document.title = `${title} · Overlight`;
  $('#page-title').textContent = title;
  $('#page-info').textContent = '';
  for (const item of $$('#nav a')) {
    if (item.hash === `#${route}`) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
  $('#page-action').replaceChildren();
  page.replaceChildren();
  updatePage = null;
  if (state) render();
  else {
    const loading = el('div', 'loading', el('span', 'spinner'), '正在获取服务状态…');
    loading.setAttribute('role', 'status');
    page.append(loading);
  }
  window.scrollTo(0, 0);
  $('#page-title').focus({preventScroll: true});
}

function render() {
  if (!updatePage) {
    page.replaceChildren();
    const [, mount] = routes.get(route);
    updatePage = mount(page, $('#page-action'), $('#page-info'));
  }
  updatePage();
}

function schedule() {
  clearTimeout(timer);
  if (document.hidden || consoleView.hidden) return;
  const waiting = state?.certificates.some(cert => cert.status === 'pending');
  timer = setTimeout(refresh, waiting ? 4000 : 15000);
}

changes.addEventListener('refreshing', () => {
  clearTimeout(timer);
  reload.disabled = true;
  reload.classList.add('spinning');
});
changes.addEventListener('updated', () => {
  reload.disabled = false;
  reload.classList.remove('spinning');
  $('#sync-error').hidden = true;
  $('#service-dot').className = 'dot good';
  $('#service-status').textContent = '服务在线';
  $('#version').textContent = state.version ? `Overlight ${String(state.version).replace(/^v?/, 'v')}` : 'Overlight';
  $('#updated').textContent = `更新于 ${formatTime(Date.now(), 'time')}`;
  render();
  schedule();
});
changes.addEventListener('unavailable', event => {
  reload.disabled = false;
  reload.classList.remove('spinning');
  $('#service-status').textContent = '同步失败';
  $('#service-dot').className = 'dot warn';
  note($('#sync-error'), event.detail + (state ? ' 当前显示上次同步的数据。' : ''), 'warn');
  if (!state) page.replaceChildren(empty('offline', '暂时无法获取状态', '检查连接后，点击上方「刷新」重试。'));
  schedule();
});
reload.addEventListener('click', refresh);
window.addEventListener('hashchange', navigate);
$('.skip').addEventListener('click', event => {
  event.preventDefault();
  $('#content').focus();
});
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !consoleView.hidden) refresh();
  else clearTimeout(timer);
});
connect();
