import {post, refresh, state} from './api.js';
import {$, badge, button, busy, confirmAction, el, empty, filters, formatTime, icon, invalid, listRenderer, modal, note, toast, valid} from './ui.js';
import {domainList, validDomain} from './validation.js';

const providers = {
  cloudflare: {name: 'Cloudflare', secret: 'API Token', help: '创建仅限该域名的 API Token，授予区域读取（Zone Read）和 DNS 编辑（DNS Edit）权限。'},
  aliyun: {name: '阿里云 DNS', key: 'AccessKey ID', secret: 'AccessKey Secret', help: '使用 RAM 子用户，授权为该域名添加和删除解析记录（AddDomainRecord、DeleteDomainRecord）。'},
  dnspod: {name: '腾讯云 DNSPod', key: 'SecretId', secret: 'SecretKey', help: '使用腾讯云子用户的 API 密钥，授权为该域名创建和删除记录（CreateRecord、DeleteRecord）。'}
};
const bodyLimit = 4 * 1024 * 1024;

export function certificateProblem(cert) {
  if (cert.status === 'error') return cert.error || '证书处理失败，请检查配置后重试。';
  if (cert.status === 'ready' && !cert.usable) return '证书暂时不可用，请检查有效期和证书材料。';
  if (cert.mode === 'upload' && cert.expiresAt > 0 && cert.expiresAt < Date.now() + 7 * 86400000) return '证书将在 7 天内到期，请及时替换。';
  return '';
}

function certStatus(cert) {
  if (cert.status === 'pending') return badge(cert.usable ? '更新中' : '签发中', 'warn');
  if (cert.status === 'error') return badge(cert.usable ? '更新失败' : '异常', 'danger');
  return cert.usable ? badge('可用', 'good') : badge('不可用', 'danger');
}

function renewCertificate(cert) {
  const retry = cert.status === 'error';
  confirmAction({title: retry ? '重新申请证书？' : '立即续期？',
    detail: `将使用「${cert.name}」的现有配置重新验证域名。${retry ? '请先排除上次失败的原因。' : '证书会自动续期，频繁申请可能触发签发机构限流。'}`,
    label: retry ? '重试申请' : '立即续期', action: async () => {
      await post('certs/renew', {id: cert.id});
      toast('已提交签发请求，可在列表中查看进度。');
      await refresh();
    }});
}

function deleteCertificate(cert, usedBy) {
  if (usedBy.length) {
    const box = modal('请先解除证书引用', {compact: true, symbol: 'shield'});
    box.body.append(el('p', 'confirm-detail', `以下规则仍在使用「${cert.name}」。请在代理规则中更换证书后再删除。`),
      el('ul', 'reference-list', ...usedBy.map(name => el('li', '', name))));
    const toRules = button('查看代理规则', 'route', () => { box.close(); location.hash = 'rules'; }, 'primary');
    box.footer.append(box.cancel, toRules);
    box.show();
    return;
  }
  confirmAction({title: '删除证书？', detail: `将永久删除「${cert.name}」在本机保存的证书、私钥和相关配置。此操作无法撤销。`,
    label: '删除证书', danger: true, action: async () => {
      await post('certs/delete', {id: cert.id});
      toast('证书已删除。');
      await refresh();
    }});
}

function certRow(cert, usedBy) {
  const upload = cert.mode === 'upload';
  const mode = upload ? '手动上传' : cert.mode === 'http' ? 'HTTP-01' : `DNS-01 · ${providers[cert.provider]?.name || ''}`;
  const title = el('div', 'row-title', el('strong', '', cert.name), el('small', '', mode));
  if (cert.staging) title.append(el('span', 'protocol amber', '测试环境'));
  const actions = el('div', 'row-actions');
  if (!upload && cert.status !== 'pending') {
    actions.append(button(cert.status === 'error' ? '重试' : '续期', 'refresh', () => renewCertificate(cert), 'small quiet'));
  }
  actions.append(button(upload ? '替换' : '编辑', upload ? 'upload' : 'edit', () => editCertificate({original: cert, upload}), 'small quiet'),
    button('删除证书', 'trash', () => deleteCertificate(cert, usedBy), 'quiet remove', true));
  const domains = el('div', 'row-value', el('span', 'mobile-label', '域名'), (cert.domains || []).join('、') || '—', el('small', '', `${usedBy.length} 条规则引用`));
  const validity = el('div', 'row-value', el('span', 'mobile-label', '到期时间'), formatTime(cert.expiresAt, 'date'),
    cert.usable && cert.status !== 'ready' ? el('small', '', '原证书仍可用') : null);
  const row = el('article', 'item-row cert-row', title, domains, validity, certStatus(cert), actions);
  const issue = certificateProblem(cert);
  if (issue) row.append(el('div', 'row-issue', icon('alert'), issue));
  return row;
}

export function certificatesPage(page, action, info) {
  action.append(button('添加证书', 'plus', () => editCertificate(), 'primary'));
  const filter = filters('搜索证书或域名', [['', '全部状态'], ['ready', '已就绪'], ['pending', '处理中'], ['error', '异常']], update);
  const upload = button('上传证书', 'upload', () => editCertificate({upload: true}), 'small');
  filter.bar.append(upload);
  const body = el('div');
  const render = listRenderer(body);
  page.append(el('section', 'panel', filter.bar, body));
  function update() {
    const certs = state.certificates;
    const shown = certs.filter(cert => (!filter.select.value || cert.status === filter.select.value) &&
      filter.matches(`${cert.name} ${(cert.domains || []).join(' ')}`));
    info.textContent = `共 ${certs.length} 张证书，${certs.filter(item => item.usable).length} 张可用`;
    filter.bar.hidden = !certs.length;
    const refs = state.rules.filter(item => item.certId).map(item => [item.certId, item.name]);
    render([shown, refs, certs.length], () => {
      if (!certs.length) return empty('shield', '为网站添加 HTTPS 证书', '可通过 Let’s Encrypt 自动申请并续期，或上传已有的证书。',
        el('div', 'inline wrap', button('申请证书', 'plus', () => editCertificate(), 'primary'), button('上传证书', 'upload', () => editCertificate({upload: true}))));
      if (!shown.length) return empty('search', '未找到匹配的证书', '试试其他关键词或状态。', filter.reset);
      const header = el('div', 'item-header cert-row', ...['证书名称', '域名', '到期时间', '状态', '操作'].map(label => el('span', '', label)));
      return el('div', 'items', header, ...shown.map(cert => certRow(cert, refs.filter(([id]) => id === cert.id).map(([, name]) => name))));
    });
  }
  return update;
}

function validateAuto(fields) {
  const domains = domainList(fields.domains.value);
  if (!domains.length || domains.length > 100 || domains.some(domain => !validDomain(domain) || !domain.replace(/^\*\./, '').includes('.'))) {
    return invalid(fields.domains, '请填写 1 至 100 个完整域名，如 example.com。不要包含协议、端口或路径。');
  }
  if (fields.mode.value === 'http') {
    if (domains.some(domain => domain.startsWith('*.'))) return invalid(fields.domains, '通配符域名需要使用 DNS-01 验证。');
  } else {
    const zone = fields.zone.value.trim().toLowerCase();
    if (!validDomain(zone, false) || !zone.includes('.') || domains.some(domain => domain !== zone && !domain.endsWith(`.${zone}`))) {
      return invalid(fields.zone, '所有域名需属于同一托管根域名，例如 app.example.com 的根域名可填 example.com。');
    }
  }
  if (!/^[^\s@<>?#/]+@[^\s@<>?#/]+\.[^\s@<>?#/]+$/.test(fields.email.value.trim())) return invalid(fields.email, '请填写完整的联系邮箱。');
  return fields.agree.checked || invalid(fields.agree, '请阅读并同意服务条款后再申请。');
}

function validateUpload(fields) {
  if (fields.format.value === 'p12') {
    return fields.p12.files[0]?.size > 0 || invalid(fields.p12, '请选择有效的 .p12 或 .pfx 证书文件。');
  }
  if (!fields.chainPem.value.includes('-----BEGIN CERTIFICATE-----')) return invalid(fields.chainPem, '请检查是否选择了 PEM 文本格式的证书链。');
  return /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/.test(fields.keyPem.value) || invalid(fields.keyPem, '请选择正确的 PEM 私钥文件，或粘贴完整的私钥内容。');
}

async function toBase64(file) {
  if (file.size > bodyLimit * 0.75) throw new Error('文件过大。请使用小于 3 MiB 的 PKCS#12 文件。');
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = '';
  for (let start = 0; start < bytes.length; start += 8192) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
  }
  return btoa(binary);
}

export async function certData(fields, original) {
  const name = fields.name.value.trim();
  const base = original ? {id: original.id, name} : {name};
  if (fields.source.value === 'upload') {
    const files = fields.format.value === 'pem' ? {chainPem: fields.chainPem.value.trim(), keyPem: fields.keyPem.value.trim()} :
      {p12: await toBase64(fields.p12.files[0])};
    return {...base, mode: 'upload', ...files, password: fields.password.value};
  }
  const mode = fields.mode.value;
  const auto = {...base, mode, domains: domainList(fields.domains.value), email: fields.email.value.trim(),
    staging: fields.staging.checked, agree: fields.agree.checked};
  if (mode === 'http') return auto;
  const provider = fields.provider.value;
  return {...auto, provider, zone: fields.zone.value.trim().toLowerCase(), key: provider === 'cloudflare' ? '' : fields.key.value.trim(), secret: fields.secret.value.trim()};
}

export function editCertificate({original, upload = false, domain = '', saved} = {}) {
  const box = modal(original ? '编辑或替换证书' : '添加证书', {symbol: 'shield', fields: 'cert-fields', protect: true});
  const {form, feedback} = box;
  const fields = form.elements;
  const submit = button('', '', null, 'primary');
  submit.type = 'submit';
  box.footer.append(box.cancel, submit);
  fields.source.value = upload ? 'upload' : 'auto';
  fields.name.value = original?.name || domain;
  fields.domains.value = original?.domains?.join(', ') || domain;
  fields.mode.value = original?.mode === 'dns' || domain.startsWith('*.') ? 'dns' : 'http';
  fields.zone.value = original?.zone || (domain.startsWith('*.') ? domain.slice(2) : '');
  fields.provider.value = original?.provider || 'cloudflare';
  fields.email.value = original?.email || '';
  fields.staging.checked = Boolean(original?.staging);

  function configure() {
    const manual = fields.source.value === 'upload';
    const dns = fields.mode.value === 'dns';
    const pem = fields.format.value === 'pem';
    const provider = fields.provider.value;
    const config = providers[provider];
    const keep = original?.mode === 'dns' && original.provider === provider;
    $('#cert-auto', form).hidden = manual;
    $('#cert-upload', form).hidden = !manual;
    $('#http-guide', form).hidden = dns;
    $('#dns-fields', form).hidden = !dns;
    $('#dns-guide', form).textContent = `无需开放 80 端口。${config.help} 签发与续期时会自动添加和清理 TXT 记录。`;
    $('#key-field', form).hidden = !config.key;
    $('#key-label', form).textContent = config.key || '';
    $('#secret-label', form).textContent = config.secret;
    fields.key.required = Boolean(config.key && !keep);
    fields.secret.required = !keep;
    fields.key.placeholder = fields.secret.placeholder = keep ? '留空沿用已保存的值' : '请填写';
    $('#credential-hint', form).textContent = keep ? '保留原凭据时留空，请勿粘贴掩码。' : '请使用最小权限的专用密钥，并确认管理连接可信。';
    $('#pem-fields', form).hidden = !pem;
    $('#p12-field', form).hidden = pem;
    submit.textContent = manual ? (original ? '替换证书' : '上传证书') : (original ? '保存配置' : '提交申请');
    note(feedback, '');
  }
  form.addEventListener('change', event => {
    if (event.target === fields.provider) {
      fields.key.value = fields.secret.value = '';
    }
    if (['source', 'mode', 'provider', 'format'].includes(event.target.name)) configure();
  });
  fields.domains.addEventListener('input', () => {
    if (domainList(fields.domains.value).some(item => item.startsWith('*.')) && fields.mode.value !== 'dns') {
      fields.mode.value = 'dns';
      configure();
      note(feedback, '已切换到 DNS-01，通配符证书需要通过 DNS 验证。');
    } else if (!feedback.classList.contains('danger')) note(feedback, '');
  });

  // 文件读取仅用于填充当前表单，切换格式时不会携带另一种格式的材料。
  function readPem(input, target) {
    input.addEventListener('change', async () => {
      const file = input.files[0];
      if (!file) return;
      target.value = '';
      target.readOnly = true;
      note(feedback, '');
      try {
        if (file.size > bodyLimit) throw new Error('文件过大，证书和私钥的提交总量需小于 4 MiB。');
        const value = await file.text();
        if (input.files[0] === file) target.value = value;
      } catch (error) {
        note(feedback, error.name === 'Error' ? error.message : '无法读取文件，请重新选择或手动粘贴内容。', 'danger');
      } finally {
        if (input.files[0] === file) target.readOnly = false;
      }
    });
  }
  readPem(fields.chainFile, fields.chainPem);
  readPem(fields.keyFile, fields.keyPem);
  form.addEventListener('submit', async () => {
    const manual = fields.source.value === 'upload';
    if (!valid(form) || !(manual ? validateUpload(fields) : validateAuto(fields))) return;
    if (original) {
      const confirmed = await confirmAction({title: manual ? '替换当前证书？' : '更新证书配置？',
        detail: `引用「${original.name}」的规则会继续使用此证书编号。请确认新证书覆盖这些规则的域名。`, label: '确认保存'});
      if (!confirmed || !form.isConnected) return;
    }
    busy(form, submit, async () => {
      const data = await certData(fields, original);
      if (new TextEncoder().encode(JSON.stringify(data)).length > bodyLimit) throw new Error('提交内容超过 4 MiB，请检查证书链、私钥或文件大小。');
      await post('certs/save', data);
      form.reset();
      await refresh();
      box.close();
      if (!state) return;
      if (saved) saved(data.name);
      else toast(manual ? '证书已上传并保存。' : '证书配置已保存，可在列表中查看签发状态。');
    }, feedback);
  });
  configure();
  box.show(fields.name);
}
