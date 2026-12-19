import {endSession, post, refresh, state} from './api.js';
import {$, badge, button, busy, checkPassword, confirmAction, el, empty, filters, formatTime, icon, link, listRenderer, setupPasswords, template, toast} from './ui.js';
import {chooseRule, editRule, ruleAddress, ruleProblem, ruleStatus} from './rules.js';
import {certificateProblem} from './certificates.js';

function task(web) {
  const art = el('img', 'task-art');
  art.src = web ? './website.svg' : './forwarding.svg';
  art.alt = '';
  const node = el('button', `task ${web ? 'website' : 'forwarding'}`,
    el('strong', '', web ? '发布网站' : '转发端口'),
    el('span', 'task-description', web ? '用域名访问本地网站或应用' : '转发 TCP 或 UDP 流量到目标服务'),
    el('span', 'task-link', '开始配置', icon('arrow')), art);
  node.type = 'button';
  node.addEventListener('click', () => editRule(web));
  return node;
}

function metric(symbol, tone, label, value, detail, route) {
  const stat = el(route ? 'a' : 'div', 'metric panel', el('span', `tile ${tone}`, icon(symbol)),
    el('div', 'metric-value', el('span', 'muted', label),
      el('div', '', el('strong', '', String(value)), el('span', '', detail))), route ? icon('right') : null);
  if (route) stat.href = `#${route}`;
  return stat;
}

function uptime(startedAt) {
  const minutes = Math.max(0, Math.floor((Date.now() - startedAt) / 60000));
  if (minutes < 1) return '服务刚刚启动';
  if (minutes < 60) return `已运行 ${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `已运行 ${hours} 小时 ${minutes % 60} 分钟`;
  return `已运行 ${Math.floor(hours / 24)} 天 ${hours % 24} 小时`;
}

function eventList(events) {
  const list = el('ol', 'timeline');
  for (const item of events) {
    const time = el('time', '', formatTime(item.time));
    list.append(el('li', '', el('div', '', item.message), time));
  }
  return list;
}

function dashboardRules(rules) {
  if (!rules.length) return empty('route', '还没有代理规则', '创建第一条规则，把流量转发到你的服务。', button('新建规则', 'plus', chooseRule, 'small'));
  const rows = el('div', 'preview-rows');
  for (const rule of rules.slice(0, 5)) {
    const web = ['HTTP', 'HTTPS'].includes(rule.protocol);
    const row = el('button', 'preview-rule', el('span', `tile ${web ? 'mint' : 'blue'}`, icon(web ? 'globe' : 'arrows')),
      el('span', 'preview-meta', el('strong', '', rule.name), el('small', '', `${rule.protocol} · ${ruleAddress(rule)} → ${rule.target}`)), ruleStatus(rule));
    row.type = 'button';
    row.title = `编辑规则 ${rule.name}`;
    row.addEventListener('click', () => editRule(web, rule));
    rows.append(row);
  }
  return rows;
}

export function overviewPage(page, action, info) {
  const numbers = el('div', 'metrics');
  const issues = el('div');
  const proxies = el('div');
  const recent = el('div');
  const renderProxies = listRenderer(proxies);
  const renderMetrics = listRenderer(numbers);
  const renderIssues = listRenderer(issues);
  const renderRecent = listRenderer(recent);
  const panel = (title, route, body) => el('section', 'panel dashboard-panel',
    el('header', 'panel-header', el('h2', '', title), link('查看全部', route)), body);
  page.append(el('div', 'tasks', task(true), task(false)), numbers, issues,
    el('div', 'dashboard', panel('代理规则', 'rules', proxies), panel('近期操作', 'logs', recent)));
  return () => {
    const {rules, certificates, events, startedAt} = state;
    info.replaceChildren(icon('clock'), uptime(startedAt));
    const running = rules.filter(rule => rule.running).length;
    const usable = certificates.filter(cert => cert.usable).length;
    const problems = [];
    for (const rule of rules) {
      const issue = ruleProblem(rule);
      if (issue) problems.push(['rules', rule.name, issue]);
    }
    for (const cert of certificates) {
      const issue = certificateProblem(cert);
      if (issue) problems.push(['certificates', cert.name, issue]);
    }
    renderMetrics([running, rules.length, usable, certificates.length, problems.length], () => {
      const fragment = document.createDocumentFragment();
      fragment.append(metric('route', 'mint', '运行中代理', running, `共 ${rules.length} 条`, 'rules'),
        metric('shield', 'blue', '可用证书', usable, `共 ${certificates.length} 张`, 'certificates'),
        metric('alert', 'amber', '异常项目', problems.length, problems.length ? '需要处理' : '暂无异常'));
      return fragment;
    });
    renderIssues(problems, () => {
      if (!problems.length) return document.createDocumentFragment();
      const list = el('div', 'issue-list panel');
      for (const [route, name, detail] of problems) {
        list.append(el('div', '', icon('alert'), el('div', '', el('strong', '', name), ' · ', detail),
          link(route === 'rules' ? '查看规则' : '查看证书', route)));
      }
      return list;
    });
    renderProxies(rules, () => dashboardRules(rules));
    const latest = events.slice(0, 5);
    renderRecent(latest, () => latest.length ? eventList(latest) : empty('clock', '还没有操作记录', '保存规则、申请证书等操作会显示在这里。'));
  };
}

export function logsPage(page, action, info) {
  const body = el('div');
  const render = listRenderer(body);
  let limit = 40;
  const filter = filters('搜索操作内容', [['0', '全部时间'], ['1', '最近 24 小时'], ['7', '最近 7 天']], () => {
    limit = 40;
    update();
  });
  page.append(el('section', 'panel log-panel', filter.bar, body));
  function update() {
    const after = Number(filter.select.value) ? Date.now() - Number(filter.select.value) * 86400000 : 0;
    const results = state.events.filter(item => item.time >= after && filter.matches(item.message));
    const shown = results.slice(0, limit);
    info.textContent = `共 ${results.length} 条记录，按时间从新到旧排列`;
    render([shown, results.length, state.events.length], () => {
      if (!state.events.length) return empty('log', '暂无日志', '操作记录会在这里自动更新。');
      if (!shown.length) return empty('search', '没有匹配的记录', '请更换关键词或时间范围。', filter.reset);
      const list = el('div', 'log-list', eventList(shown));
      if (results.length > limit) list.append(button('加载更多', 'down', () => { limit += 40; update(); }, 'small'));
      return list;
    });
  }
  return update;
}

export function settingsPage(page, action, info) {
  info.textContent = '管理登录安全与后台访问地址';
  page.append(template('settings-fields'));
  const settings = $('#settings-form');
  const password = $('#password-form');
  setupPasswords(password);
  const {host, port, sessionMinutes} = settings.elements;
  const warn = () => { $('#exposure', settings).hidden = host.value !== '0.0.0.0'; };
  let dirty = false;
  settings.addEventListener('input', () => { dirty = true; warn(); });
  settings.addEventListener('submit', async event => {
    event.preventDefault();
    const data = {host: host.value, port: port.valueAsNumber, sessionMinutes: sessionMinutes.valueAsNumber};
    const addressChanged = data.host !== state.settings.host || data.port !== state.settings.port;
    if (addressChanged) {
      const publicBind = data.host === '0.0.0.0';
      const destination = publicBind ? `所有网卡上的 ${data.port} 端口。请用本机或局域网 IP 访问，并用防火墙阻止公网连接。` : `127.0.0.1:${data.port}，仅本机可以访问。`;
      const confirmed = await confirmAction({title: '更改管理地址？', detail: `重启后，管理服务将监听 ${destination}`, label: '确认更改', danger: publicBind});
      if (!confirmed || !settings.isConnected) return;
    }
    busy(settings, event.submitter, async () => {
      await post('settings', data);
      dirty = false;
      toast(addressChanged ? '设置已保存。重启 Overlight 后，新的管理地址和端口生效。' : '后台设置已保存。');
      await refresh();
    }, $('.note.danger', settings));
  });
  password.addEventListener('submit', event => {
    event.preventDefault();
    const fields = password.elements;
    if (!checkPassword(fields.password, fields.repeat)) return;
    busy(password, event.submitter, async () => {
      await post('password', {currentPassword: fields.currentPassword.value, password: fields.password.value});
      password.reset();
      endSession('密码已修改，请使用新密码重新登录。');
    }, $('.note.danger', password));
  });
  return () => {
    $('#admin-url', settings).textContent = state.adminUrl;
    if (dirty) return;
    host.value = state.settings.host;
    port.value = state.settings.port;
    sessionMinutes.value = state.settings.sessionMinutes;
    warn();
  };
}
