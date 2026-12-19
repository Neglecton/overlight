// 动态内容一律作为文本节点插入，包括服务器返回的名称、日志和错误。
export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
export const template = id => document.getElementById(id).content.cloneNode(true);
export function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter(item => item != null));
  return node;
}

export function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const use = document.createElementNS(ns, 'use');
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', `./icons.svg#${name}`);
  svg.append(use);
  return svg;
}

export function button(label, symbol, action, classes = '', iconOnly = false) {
  const node = el('button', `btn ${classes}`, symbol ? icon(symbol) : null, iconOnly ? null : label);
  node.type = 'button';
  if (iconOnly) {
    node.title = label;
    node.setAttribute('aria-label', label);
    node.classList.add('square');
  }
  if (action) node.addEventListener('click', action);
  return node;
}

export function link(label, route) {
  const a = el('a', 'text-link', label, icon('right'));
  a.href = `#${route}`;
  return a;
}

export function badge(text, tone = '') {
  return el('span', `badge ${tone}`, el('i', 'dot'), text);
}

export function empty(symbol, title, detail, action) {
  return el('div', 'empty', el('span', 'empty-art', icon(symbol)), el('h3', '', title),
    detail ? el('p', '', detail) : null, action);
}

export function note(node, message, tone = '') {
  node.className = `note ${tone}`;
  node.hidden = !message;
  node.textContent = message || '';
}

export function toast(message, tone = 'good') {
  const item = el('div', `toast ${tone}`, icon(tone === 'good' ? 'check-circle' : 'alert'), el('span', '', message));
  item.append(button('关闭提示', 'close', () => item.remove(), 'quiet tiny', true));
  $('#toasts').append(item);
  setTimeout(() => item.remove(), tone === 'good' ? 3600 : 8000);
}

export function formatTime(value, mode = 'full') {
  if (!value) return '—';
  const date = new Date(value);
  const day = date.toLocaleDateString('zh-CN', {year: 'numeric', month: '2-digit', day: '2-digit'});
  const time = date.toLocaleTimeString('zh-CN', {hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit'});
  if (mode === 'date') return day;
  if (mode === 'time') return time;
  return `${day} ${time}`;
}

export function setupPasswords(root) {
  for (const field of $$('input[type="password"]', root)) {
    const wrap = el('div', 'secret');
    field.before(wrap);
    const toggle = button('显示密码', 'eye', () => {
      const reveal = field.type === 'password';
      field.type = reveal ? 'text' : 'password';
      toggle.replaceChildren(icon(reveal ? 'eye-off' : 'eye'));
      toggle.title = reveal ? '隐藏密码' : '显示密码';
      toggle.setAttribute('aria-label', toggle.title);
    }, 'quiet', true);
    wrap.append(field, toggle);
  }
}

export function hidePasswords(root) {
  for (const revealed of $$('.secret input[type="text"]', root)) revealed.nextElementSibling.click();
}

export function invalid(field, message) {
  const details = field.closest('details');
  if (details) details.open = true;
  field.setCustomValidity(message);
  field.reportValidity();
  field.setCustomValidity('');
  return false;
}

// 向导只校验当前步骤，隐藏的来源和协议字段不参加校验。
export function valid(root) {
  for (const field of $$('input, textarea, select', root)) {
    if (field.disabled || field.closest('[hidden]')) continue;
    if (field.required && ['text', 'textarea', 'email'].includes(field.type) && !field.value.trim()) {
      return invalid(field, '请填写此项，不能只输入空格。');
    }
    if (!field.checkValidity()) {
      if (field.type === 'number' && field.min && field.max) return invalid(field, `请输入 ${field.min} 至 ${field.max} 之间的整数。`);
      if (field.name === 'agree') return invalid(field, '阅读并同意服务条款后才能提交申请。');
      if (field.type === 'file') return invalid(field, '请先选择要上传的证书文件。');
      if (field.type === 'email') return invalid(field, '请填写完整邮箱，例如 admin@example.com。');
      const details = field.closest('details');
      if (details) details.open = true;
      field.reportValidity();
      return false;
    }
  }
  return true;
}

export function checkPassword(password, repeat) {
  if (password.value.length < 10 || password.value.length > 128 || !password.value.trim()) return invalid(password, '密码长度应为 10 至 128 位，不能全为空格。');
  return password.value === repeat.value || invalid(repeat, '两次输入的密码不一致，请再次确认。');
}

// 只恢复本次禁用的控件，以免误启用尚不可用的选项。
export async function busy(root, trigger, work, feedback) {
  if (root.hasAttribute('aria-busy')) return;
  const controls = $$('button:enabled, input:enabled, select:enabled, textarea:enabled', root);
  root.setAttribute('aria-busy', 'true');
  for (const control of controls) control.disabled = true;
  trigger?.classList.add('waiting');
  if (feedback) note(feedback, '');
  try {
    return await work();
  } catch (error) {
    if (error.name === 'AbortError' || !root.isConnected) return;
    if (feedback) {
      note(feedback, error.message, 'danger');
      feedback.scrollIntoView({block: 'nearest'});
    } else toast(error.message, 'danger');
  } finally {
    for (const control of controls) control.disabled = false;
    root.removeAttribute('aria-busy');
    trigger?.classList.remove('waiting');
  }
}

let nextId = 0;
export function modal(title, {symbol, fields, compact = false, protect = false} = {}) {
  const dialog = el('dialog', compact ? 'compact' : '');
  const heading = el('h2', '', symbol ? icon(symbol) : null, title);
  heading.id = `dialog-${++nextId}`;
  dialog.setAttribute('aria-labelledby', heading.id);
  const form = el('form', 'modal-form');
  form.method = 'post';
  form.noValidate = true;
  form.addEventListener('submit', event => event.preventDefault());
  const body = el('div', 'modal-body', fields ? template(fields) : null);
  const feedback = el('div', 'note danger');
  feedback.hidden = true;
  feedback.setAttribute('role', 'alert');
  const footer = el('footer', 'modal-footer');
  let dirty = false;
  const markDirty = () => { dirty = true; };
  form.addEventListener('input', markDirty);
  const close = () => {
    dialog.close();
    dialog.remove();
    if (!$('dialog[open]')) document.body.classList.remove('locked');
  };
  const dismiss = async () => {
    if (form.hasAttribute('aria-busy')) return;
    if (protect && dirty && !await confirmAction({title: '放弃本次编辑？', detail: '关闭后，未保存的内容将丢失。', label: '放弃编辑', danger: true})) return;
    close();
  };
  const cancel = button('取消', '', dismiss, 'quiet');
  const header = el('header', 'modal-header', heading, button('关闭窗口', 'close', dismiss, 'quiet square', true));
  setupPasswords(body);
  form.append(header, body, feedback, footer);
  dialog.addEventListener('cancel', event => { event.preventDefault(); dismiss(); });
  dialog.append(form);
  const show = (focus = cancel) => {
    document.body.append(dialog);
    document.body.classList.add('locked');
    focus.autofocus = true;
    dialog.showModal();
    focus.focus({preventScroll: true});
    body.scrollTop = 0;
  };
  return {dialog, form, body, feedback, footer, cancel, close, show, markDirty};
}

export function dismissDialogs() {
  for (const dialog of $$('dialog').reverse()) {
    dialog.close();
    dialog.remove();
  }
  document.body.classList.remove('locked');
}

export function confirmAction({title, detail, label, danger = false, action}) {
  return new Promise(resolve => {
    const box = modal(title, {compact: true, symbol: danger ? 'alert' : 'info'});
    box.dialog.setAttribute('role', 'alertdialog');
    box.body.append(el('p', 'confirm-detail', detail));
    box.body.id = `${box.dialog.getAttribute('aria-labelledby')}-description`;
    box.dialog.setAttribute('aria-describedby', box.body.id);
    let confirmed = false;
    box.dialog.addEventListener('close', () => resolve(confirmed), {once: true});
    const submit = button(label, '', () => busy(box.form, submit, async () => {
      await action?.();
      confirmed = true;
      box.close();
    }, box.feedback), danger ? 'destructive' : 'primary');
    box.footer.append(box.cancel, submit);
    box.show();
  });
}

export function filters(placeholder, choices, update) {
  const search = el('input');
  search.type = 'search';
  search.placeholder = placeholder;
  search.setAttribute('aria-label', placeholder);
  const select = el('select');
  select.setAttribute('aria-label', choices[0][1]);
  for (const [value, label] of choices) select.add(new Option(label, value));
  search.addEventListener('input', update);
  select.addEventListener('change', update);
  const bar = el('div', 'filters', el('div', 'search', icon('search'), search), select);
  function matches(text) {
    return text.toLowerCase().includes(search.value.trim().toLowerCase());
  }
  const reset = button('清除筛选', 'refresh', () => {
    search.value = '';
    select.selectedIndex = 0;
    update();
    search.focus();
  }, 'small');
  return {bar, select, matches, reset};
}

// 列表内容有变化时才替换节点，并保留原操作按钮的键盘焦点。
export function listRenderer(container) {
  let previous;
  return (data, render) => {
    const key = JSON.stringify(data);
    if (key === previous) return;
    previous = key;
    const focused = document.activeElement;
    const index = container.contains(focused) ? $$('button, a', container).indexOf(focused) : -1;
    container.replaceChildren(render());
    if (index >= 0) $$('button, a', container)[index]?.focus({preventScroll: true});
  };
}
