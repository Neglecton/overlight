import {changes, post, refresh, state} from './api.js';
import {$, $$, badge, button, busy, confirmAction, el, empty, filters, icon, invalid, listRenderer, modal, note, toast, valid} from './ui.js';
import {editCertificate} from './certificates.js';
import {coversDomain, validDomain, validIp, validTarget} from './validation.js';

const isWeb = protocol => protocol === 'HTTP' || protocol === 'HTTPS';
const defaultPort = protocol => ({HTTP: 80, HTTPS: 443})[protocol];
const defaultTimeout = protocol => protocol === 'UDP' ? 120 : 60;
const endpoint = (host, port) => `${host.includes(':') ? `[${host}]` : host}:${port}`;

function websiteUrl(rule) {
  if (!isWeb(rule.protocol) || rule.domain?.startsWith('*.')) return '';
  const any = ['0.0.0.0', '::', '0:0:0:0:0:0:0:0'].includes(rule.bind);
  const host = rule.domain || (any ? location.hostname.replace(/^\[|\]$/g, '') : rule.bind);
  const scheme = rule.protocol === 'HTTPS' ? 'https' : 'http';
  const port = rule.port === defaultPort(rule.protocol) ? '' : `:${rule.port}`;
  return `${scheme}://${host.includes(':') ? `[${host}]` : host}${port}${rule.path || '/'}`;
}

export function ruleAddress(rule) {
  if (!isWeb(rule.protocol)) return endpoint(rule.bind, rule.port);
  return websiteUrl(rule) || `${rule.domain}:${rule.port}${rule.path === '/' ? '' : rule.path}`;
}

export function ruleProblem(rule) {
  if (!rule.enabled) return '';
  return rule.error || (!rule.running ? '规则已启用但未运行，请检查监听端口和证书。' : '');
}

export function ruleStatus(rule) {
  if (!rule.enabled) return badge('已停用');
  if (ruleProblem(rule)) return badge('异常', 'danger');
  return badge('运行中', 'good');
}

// 保存、启停和测试共享同一份请求字段，不回传运行状态或后端错误。
export function ruleData(rule) {
  const {id, name, protocol, bind, port, domain, path, target, certId, enabled, timeout} = rule;
  const web = isWeb(protocol);
  // TCP、UDP 只能转发。
  const redirect = web && rule.action === 'redirect';
  return {
    ...(id != null ? {id} : {}), name, protocol, bind, port,
    domain: web ? domain : '', path: web ? path : '/', target,
    certId: protocol === 'HTTPS' ? certId : '', enabled, timeout,
    action: redirect ? 'redirect' : 'forward', redirectStatus: redirect ? Number(rule.redirectStatus) || 301 : 301,
    redirectKeepPath: redirect && Boolean(rule.redirectKeepPath)
  };
}

async function saveRule(data, message) {
  await post('rules/save', data);
  const synced = await refresh();
  if (!state) return;
  const saved = synced && state.rules.find(item => data.id != null ? item.id === data.id :
    item.name === data.name && item.port === data.port && item.protocol === data.protocol && item.target === data.target && item.action === data.action);
  const issue = saved && ruleProblem(saved);
  if (issue) toast(`规则已保存，但运行异常。${issue}`, 'danger');
  else toast(message);
}

function toggleRule(rule, trigger) {
  const data = ruleData({...rule, enabled: !rule.enabled});
  if (rule.enabled) {
    confirmAction({title: '停用这条规则？', detail: `停用「${rule.name}」后，将不再接收该入口的新连接。`,
      label: '停用规则', danger: true, action: () => saveRule(data, '规则已停用。')});
  } else {
    busy(trigger.parentElement, trigger, () => saveRule(data, '规则已启用。'));
  }
}

function deleteRule(rule) {
  confirmAction({title: '删除代理规则？', detail: `将移除「${rule.name}」及其入口 ${ruleAddress(rule)}。此操作无法撤销，原目标服务和证书会保留。`,
    label: '删除规则', danger: true, action: async () => {
      await post('rules/delete', {id: rule.id});
      toast('已删除代理规则。');
      await refresh();
    }});
}

async function testTarget(data, result) {
  note(result, '正在从 Overlight 所在设备测试目标…');
  try {
    await post('rules/test', data);
    const redirect = data.action === 'redirect';
    note(result, redirect && data.target.startsWith('/') ? '地址格式有效。本站路径由同一入口的其他规则响应，无需测试连接。' :
      redirect ? '重定向地址可以访问。访问者能否打开它，取决于访问者自己的网络。' :
      data.protocol === 'UDP' ? '地址解析成功。UDP 无法确认服务是否在线，请用实际客户端验证。' :
      '目标连接成功。公网访问还需要正确的入口与防火墙设置。', 'good');
  } catch (error) {
    if (error.name !== 'AbortError') note(result, `${error.message} 请检查目标地址、端口及服务是否已启动。`, 'danger');
  }
}

function testSaved(rule) {
  const box = modal('测试目标', {symbol: 'pulse', compact: true});
  const result = el('div', 'note');
  result.setAttribute('role', 'status');
  const retry = button('重新测试', 'refresh', run);
  const done = button('完成', '', box.close, 'primary');
  function run() {
    retry.disabled = true;
    testTarget(ruleData(rule), result).finally(() => { retry.disabled = false; });
  }
  box.body.append(el('p', 'confirm-detail', `${rule.protocol} · ${rule.target}`), result);
  box.footer.append(retry, done);
  box.show(done);
  run();
}

function ruleRow(rule) {
  const web = isWeb(rule.protocol);
  const issue = ruleProblem(rule);
  const redirect = rule.action === 'redirect';
  // 本站路径的重定向没有可连接的目标。
  const local = redirect && rule.target.startsWith('/');
  const toggle = button(`${rule.enabled ? '停用' : '启用'} ${rule.name}`, '', event => toggleRule(rule, event.currentTarget), 'switch', true);
  toggle.setAttribute('role', 'switch');
  toggle.setAttribute('aria-checked', String(rule.enabled));
  const controls = el('div', 'row-actions', toggle,
    local ? null : button('测试目标', 'pulse', () => testSaved(rule), 'quiet', true),
    button('编辑规则', 'edit', () => editRule(web, rule), 'quiet', true),
    button('删除规则', 'trash', () => deleteRule(rule), 'quiet remove', true));
  const name = el('div', 'row-title', el('strong', '', rule.name), el('span', `protocol ${web ? 'mint' : 'blue'}`, rule.protocol));
  const url = rule.running && websiteUrl(rule);
  const address = url ? el('a', 'website-link', url) : ruleAddress(rule);
  if (url) {
    address.href = url;
    address.target = '_blank';
    address.rel = 'noopener noreferrer';
    address.title = '打开网站';
  }
  const source = el('div', 'row-value', el('span', 'mobile-label', '入口'), address,
    web ? el('small', '', `${rule.domain ? '' : '全部域名 · '}监听 ${endpoint(rule.bind, rule.port)}`) : null);
  const target = el('div', 'row-value', el('span', 'mobile-label', redirect ? '跳转至' : '转发至'),
    redirect ? `${rule.redirectStatus} → ${rule.target}${rule.redirectKeepPath ? '（保留路径和参数）' : ''}` : rule.target);
  const row = el('article', 'item-row rule-row', name, source, target, ruleStatus(rule), controls);
  if (issue) row.append(el('div', 'row-issue', icon('alert'), issue));
  return row;
}

export function rulesPage(page, action, info) {
  action.append(button('新建规则', 'plus', chooseRule, 'primary'));
  const filter = filters('搜索名称、入口或目标', [['', '全部协议'], ...['HTTP', 'HTTPS', 'TCP', 'UDP'].map(item => [item, item])], update);
  const body = el('div');
  const render = listRenderer(body);
  page.append(el('section', 'panel', filter.bar, body));
  function update() {
    const rules = state.rules;
    info.textContent = `共 ${rules.length} 条规则，${rules.filter(item => item.running).length} 条运行中`;
    filter.bar.hidden = !rules.length;
    const shown = rules.filter(item => (!filter.select.value || item.protocol === filter.select.value) &&
      filter.matches(`${item.name} ${item.protocol} ${ruleAddress(item)} ${item.bind} ${item.target} ${item.action === 'redirect' ? '重定向' : ''}`));
    render([shown, rules.length], () => {
      if (!rules.length) return empty('route', '添加第一条代理规则', '选择网站反向代理或端口转发，按步骤完成配置。',
        el('div', 'inline wrap', button('发布网站', 'globe', () => editRule(true), 'primary'), button('转发端口', 'arrows', () => editRule(false))));
      if (!shown.length) return empty('search', '未找到匹配的规则', '试试其他关键词或协议。', filter.reset);
      const header = el('div', 'item-header rule-row', ...['规则名称', '访问入口', '目标地址', '状态', '启停与操作'].map(title => el('span', '', title)));
      return el('div', 'items', header, ...shown.map(ruleRow));
    });
  }
  return update;
}

export function chooseRule() {
  const box = modal('新建规则', {compact: true});
  function choice(web, symbol, title, text) {
    const node = button('', '', () => { box.close(); editRule(web); }, 'pick');
    node.append(el('span', `tile ${web ? 'mint' : 'blue'}`, icon(symbol)), el('span', '', title, el('small', '', text)), icon('right'));
    return node;
  }
  const site = choice(true, 'globe', '发布网站', '用 HTTP 或 HTTPS 访问网站，或跳转到新地址');
  box.body.append(site, choice(false, 'arrows', '转发端口', '把 TCP 或 UDP 端口转到其他地址'));
  box.footer.append(box.cancel);
  box.show(site);
}

// 申请证书会打开第二个窗口，原来的向导不卸载。同步完成后按 ID 保留选择。
function connectCertificates(box, originalId) {
  const {form} = box;
  const fields = form.elements;
  const select = fields.certId;
  const hint = $('#cert-hint', form);
  let preferred = originalId || '';
  let created;
  let signature;
  const domain = () => fields.domain.value.trim().toLowerCase();
  const current = () => state.certificates.find(item => String(item.id) === select.value);
  function describe() {
    const cert = current();
    const waiting = state.certificates.find(item => String(item.id) === String(preferred));
    hint.className = '';
    if (!cert) {
      if (waiting?.status === 'error') {
        hint.textContent = `申请失败。${waiting.error || '请检查验证条件后在证书管理中重试。'}`;
        hint.className = 'danger-text';
      } else if (waiting?.status === 'pending') hint.textContent = '证书签发中，完成后将自动选中。你也可以先选择其他可用证书。';
      else if (created) hint.textContent = '已提交证书，等待服务同步。也可以点击下方「刷新证书」。';
      else if (state.certificates.some(item => item.usable)) hint.textContent = '请选择覆盖访问域名的证书，或申请、上传新证书。';
      else hint.textContent = '还没有可用证书。可在下方申请或上传，已填内容会保留。';
      return;
    }
    if (domain() && cert.domains?.length && !coversDomain(cert.domains, domain())) {
      hint.textContent = '此证书未覆盖访问域名，请更换证书或检查第一步的域名。';
      hint.className = 'danger-text';
    } else if (cert.staging) {
      hint.textContent = '这是测试证书，浏览器不会信任。正式发布请更换为正式证书。';
      hint.className = 'danger-text';
    } else if (!domain()) hint.textContent = '将匹配全部域名，只有证书覆盖的域名能通过浏览器验证。';
    else hint.textContent = `证书域名：${(cert.domains || []).join('、') || '未知'}`;
  }
  function update() {
    if (!state || !form.isConnected) return;
    if (created) {
      const match = state.certificates.find(item => !created.ids.has(item.id) && item.name === created.name);
      if (match) { preferred = match.id; created = null; }
    }
    const key = JSON.stringify([state.certificates, domain(), preferred, Boolean(created)]);
    if (key === signature) return;
    signature = key;
    select.replaceChildren(new Option('选择可用的 HTTPS 证书', ''));
    for (const cert of state.certificates) {
      const suffix = !cert.usable ? (cert.status === 'pending' ? '签发中' : '不可用') : (cert.domains || []).join('、');
      const option = new Option(`${cert.name}${cert.staging ? '（测试）' : ''}${suffix ? ` · ${suffix}` : ''}`, cert.id);
      option.disabled = !cert.usable;
      select.add(option);
    }
    const matched = state.certificates.find(cert => cert.usable && String(cert.id) === String(preferred));
    const suggestion = !preferred && !created && domain() && state.certificates.find(cert => cert.usable && !cert.staging && coversDomain(cert.domains, domain()));
    select.value = matched?.id ?? suggestion?.id ?? '';
    describe();
  }
  select.addEventListener('change', () => { preferred = select.value; created = null; describe(); });
  function create(upload) {
    const ids = new Set(state.certificates.map(item => item.id));
    editCertificate({upload, domain: domain(), saved: name => {
      created = {ids, name};
      preferred = '';
      box.markDirty();
      update();
      select.focus();
    }});
  }
  $('#request-cert', form).addEventListener('click', () => create(false));
  $('#upload-cert', form).addEventListener('click', () => create(true));
  $('#refresh-cert', form).addEventListener('click', event => {
    const trigger = event.currentTarget;
    trigger.disabled = true;
    trigger.classList.add('spinning');
    refresh().then(ok => {
      trigger.disabled = false;
      trigger.classList.remove('spinning');
      if (!ok) note(box.feedback, '证书同步失败，请检查连接后重试。', 'danger');
      else note(box.feedback, '');
    });
  });
  changes.addEventListener('updated', update);
  box.dialog.addEventListener('close', () => changes.removeEventListener('updated', update), {once: true});
  return {update, current};
}

export function editRule(web, original) {
  const title = original ? '编辑代理规则' : web ? '发布网站' : '转发端口';
  const box = modal(title, {symbol: web ? 'globe' : 'arrows', fields: 'rule-fields', protect: true});
  const {form, body, feedback} = box;
  const fields = form.elements;
  const sections = $$('[data-step]', form);
  const steps = $$('.steps li', form);
  const bind = web ? fields.webBind : fields.bind;
  const certs = web ? connectCertificates(box, original?.certId) : null;
  const next = button('下一步', '', null, 'primary');
  next.type = 'submit';
  const back = button('上一步', 'left', () => move(step - 1), '');
  box.footer.append(box.cancel, el('span', 'spacer'), back, next);
  let step = 0;
  let protocol = original?.protocol || (web ? 'HTTPS' : 'TCP');
  for (const node of $$('[data-kind]', form)) node.hidden = node.dataset.kind !== (web ? 'web' : 'port');
  fields.name.placeholder = web ? '例如，团队网站' : '例如，办公室远程桌面';
  fields.name.value = original?.name || '';
  fields.protocol.value = protocol;
  fields.port.value = original?.port ?? defaultPort(protocol) ?? '';
  fields.domain.value = original?.domain || '';
  bind.value = original?.bind || '0.0.0.0';
  fields.path.value = original?.path || '/';
  fields.target.value = original?.target || '';
  fields.timeout.value = original?.timeout ?? defaultTimeout(protocol);
  fields.enabled.checked = original?.enabled ?? true;
  fields.action.value = original?.action === 'redirect' ? 'redirect' : 'forward';
  fields.redirectStatus.value = String(original?.redirectStatus || 301);
  fields.redirectKeepPath.checked = Boolean(original?.redirectKeepPath);
  const test = $('#test-target', form);
  const result = $('#test-result', form);
  const choose = $('#choose-cert', form);
  const entry = $('#entry-hint', form);
  // TCP、UDP 只能转发。
  const redirecting = () => web && fields.action.value === 'redirect';

  function configure() {
    const previous = protocol;
    protocol = fields.protocol.value;
    const redirect = redirecting();
    if (web && previous !== protocol && (!fields.port.value || fields.port.valueAsNumber === defaultPort(previous))) fields.port.value = defaultPort(protocol);
    if (fields.timeout.valueAsNumber === defaultTimeout(previous)) fields.timeout.value = defaultTimeout(protocol);
    choose.hidden = protocol !== 'HTTPS';
    $('#redirect-options', form).hidden = !redirect;
    // 重定向不连接目标，没有超时。
    $('#timeout-field', form).hidden = redirect;
    $('#target-label', form).textContent = redirect ? '重定向地址' : '目标地址';
    fields.target.placeholder = redirect ? 'https://www.example.com' : web ? 'http://127.0.0.1:3000' : '192.168.1.20:3389';
    const guide = web ? '把域名的 A / AAAA 记录指向公网 IP。使用非默认端口时，访问网址需带上端口号。' :
      '监听端口是其他设备连接的入口，请避开已占用的端口。只应向可信来源开放内部服务。';
    note(entry, protocol === 'HTTP' ? `HTTP 不加密，请勿传输密码等敏感信息。${guide}` : guide, protocol === 'HTTP' ? 'warn' : '');
    $('#target-hint', form).textContent = redirect
      ? (fields.redirectKeepPath.checked ? '只填协议、主机和可选端口，例如 https://www.example.com。命中的请求会带着原路径和查询参数跳转。' :
        '填完整的 http:// 或 https:// 地址，例如 https://www.example.com/moved.html，或以 / 开头的本站路径，例如 /maintenance.html。')
      : web ? '填写原网站地址，仅含 http:// 或 https://、主机和端口，不带路径。' :
        `填写目标主机和端口，例如 192.168.1.20:3389 或 [::1]:9000。${protocol === 'UDP' ? 'UDP 测试只能检查地址解析。' : ''}`;
  }
  for (const radio of $$('input[name="protocol"]', form)) radio.addEventListener('change', configure);
  for (const radio of $$('input[name="action"]', form)) radio.addEventListener('change', configure);
  fields.redirectKeepPath.addEventListener('change', configure);
  form.addEventListener('input', event => {
    if (['target', 'protocol', 'timeout', 'action', 'redirectStatus', 'redirectKeepPath'].includes(event.target.name)) note(result, '');
    note(feedback, '');
  });

  function data() {
    const target = fields.target.value.trim();
    return ruleData({id: original?.id, name: fields.name.value.trim(), protocol, bind: bind.value.trim(),
      port: fields.port.valueAsNumber, domain: fields.domain.value.trim().toLowerCase(), path: fields.path.value.trim(),
      // 转发目标不带路径，去掉末尾斜杠。重定向地址里的斜杠有含义，按原样提交。
      target: redirecting() ? target : target.replace(/\/$/, ''), certId: certs?.current()?.id ?? '',
      timeout: fields.timeout.valueAsNumber, enabled: fields.enabled.checked, action: fields.action.value,
      redirectStatus: Number(fields.redirectStatus.value), redirectKeepPath: fields.redirectKeepPath.checked});
  }
  function validateEntry() {
    if (!valid(sections[0])) return false;
    const rule = data();
    if (!validIp(rule.bind)) return invalid(bind, '请填本机 IP，例如 0.0.0.0 或 127.0.0.1。');
    if (web && rule.domain && !validDomain(rule.domain)) return invalid(fields.domain, '请填单个域名，如 app.example.com，不带协议、端口或路径。');
    if (web && !/^\/(?!\/)[^?#\s\\]*$/.test(rule.path)) return invalid(fields.path, '请用单个 / 开头，路径中不能有空格、反斜杠、问号或 #。');
    return true;
  }
  function validateTarget() {
    const redirect = redirecting();
    const keepPath = fields.redirectKeepPath.checked;
    if (!validTarget(fields.target.value.trim(), web, redirect, keepPath)) return invalid(fields.target, redirect ?
      (keepPath ? '保留路径时只填 http:// 或 https:// 开头的协议、主机和可选端口，例如 https://www.example.com。' :
        '请填完整的 http:// 或 https:// 地址，或以 / 开头的本站路径，不能包含空格或账号。') : web ?
      '请填 http:// 或 https:// 开头的地址，如 http://127.0.0.1:3000，不能包含路径。' : '请填写主机和端口，如 192.168.1.20:3389 或 [::1]:9000。');
    return redirect || fields.timeout.reportValidity();
  }
  test.addEventListener('click', () => {
    if (validateTarget()) busy(form, test, () => testTarget(data(), result));
  });

  function review() {
    const rule = data();
    const redirect = rule.action === 'redirect';
    const rows = [['规则名称', rule.name], ['监听入口', `${protocol} · ${endpoint(rule.bind, rule.port)}`]];
    if (web) {
      rows.push(['域名与路径', `${rule.domain || '全部域名'} · ${rule.path}`]);
      const url = websiteUrl(rule);
      if (url) rows.push(['访问网址', url]);
    }
    rows.push(redirect ? ['重定向', `${rule.redirectStatus} → ${rule.target}${rule.redirectKeepPath ? '（保留路径和参数）' : ''}`] :
      ['转发目标', rule.target]);
    if (!redirect) rows.push(['超时时间', `${rule.timeout} 秒`]);
    if (protocol === 'HTTPS') rows.push(['证书', certs.current()?.name || '证书不可用']);
    $('#rule-review', form).replaceChildren(...rows.flatMap(([key, value]) => [el('dt', '', key), el('dd', '', value)]));
    const transport = web ? 'TCP' : protocol;
    const guide = $('#publish-guide', form);
    if (rule.bind === '127.0.0.1' || rule.bind === '::1') {
      note(guide, '当前只监听本机回环地址，其他设备无法访问。需要对外提供服务时，请返回第一步调整监听地址。', 'warn');
    } else {
      note(guide, `如需公网访问，请在防火墙放行 ${transport} ${rule.port} 端口。使用路由器时，将公网端口映射到本机的 ${rule.port} 端口。${web ? '请确认域名已解析到公网 IP。' : '请限制允许访问的来源。'}`);
    }
  }
  function move(index) {
    step = index;
    note(feedback, '');
    sections.forEach((section, i) => {
      section.hidden = step !== i;
      if (step === i) steps[i].setAttribute('aria-current', 'step');
      else steps[i].removeAttribute('aria-current');
      steps[i].classList.toggle('done', i < step);
    });
    back.hidden = step === 0;
    next.replaceChildren(...(step === 2 ? [icon('check'), original ? '保存更改' : '保存规则'] : ['下一步', icon('arrow')]));
    if (step === 1 && protocol === 'HTTPS') certs.update();
    if (step === 2) review();
    if (form.isConnected) [fields.name, fields.target, fields.enabled][step].focus({preventScroll: true});
    body.scrollTop = 0;
  }
  form.addEventListener('submit', () => {
    if (step === 0) {
      if (validateEntry()) move(1);
      return;
    }
    if (step === 1 && !validateTarget()) return;
    if (protocol === 'HTTPS') {
      const cert = certs.current();
      if (!cert?.usable) {
        if (step === 2) move(1);
        return invalid(fields.certId, '请先选择可用的证书，或在下方申请、上传。');
      }
      // 更新期间服务端可能仍在使用原证书，只有已就绪的证书才按新域名校验。
      if (cert.status === 'ready' && cert.domains?.length && !coversDomain(cert.domains, data().domain)) {
        if (step === 2) move(1);
        return invalid(fields.certId, '此证书未覆盖访问域名，请更换证书或检查第一步的域名。');
      }
    }
    if (step === 1) {
      if (valid(sections[1])) move(2);
      return;
    }
    const payload = data();
    busy(form, next, async () => {
      await saveRule(payload, original ? '规则更改已保存。' : '代理规则已创建。');
      box.close();
    }, feedback);
  });
  configure();
  move(0);
  box.show(fields.name);
}
