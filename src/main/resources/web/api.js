// 同一主机的不同端口会共享 Cookie。额外校验只属于当前管理页来源的随机值。
const proof = 'overlight.csrf';
let csrf = sessionStorage.getItem(proof) || '';
let generation = 0;
let reading = 0;
export let state = null;
export const changes = new EventTarget();

export function endSession(message = '') {
  generation++;
  reading++;
  csrf = '';
  sessionStorage.removeItem(proof);
  state = null;
  changes.dispatchEvent(new CustomEvent('signed-out', {detail: message}));
}

async function request(path, data) {
  const current = generation;
  const write = data !== undefined;
  const headers = {Accept: 'application/json'};
  if (write) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), write ? 90000 : 15000);
  let response, text;
  try {
    response = await fetch(`/api/${path}`, {
      method: write ? 'POST' : 'GET', headers, credentials: 'same-origin', cache: 'no-store',
      redirect: 'error', signal: controller.signal, body: write ? JSON.stringify(data) : undefined
    });
    text = await response.text();
  } catch {
    if (current !== generation) throw new DOMException('会话已更换', 'AbortError');
    const reason = controller.signal.aborted ? '请求超时。' : '连接失败。';
    throw new Error(reason + (write ? '请检查网络并刷新状态，确认操作结果后再重试。' : '请检查网络和 Overlight 服务是否已启动。'));
  } finally {
    clearTimeout(timeout);
  }
  if (current !== generation) throw new DOMException('会话已更换', 'AbortError');
  if (csrf && (response.status === 401 || response.status === 403)) {
    endSession('登录状态已失效，请重新登录。');
    throw new DOMException('登录已过期', 'AbortError');
  }
  let result;
  if (text.trim()) {
    try { result = JSON.parse(text); }
    catch { throw new Error(`服务返回了无法识别的数据（HTTP ${response.status}），请确认管理地址正确。`); }
  }
  if (!response.ok) throw new Error(result?.error || `请求未成功（HTTP ${response.status}），请稍后重试。`);
  return result;
}

export async function session(path = 'session', data) {
  const result = await request(path, data);
  if (typeof result?.authenticated !== 'boolean' || typeof result.initialized !== 'boolean') {
    throw new Error('没有收到有效的会话信息，请重新连接管理服务。');
  }
  if (result.authenticated) {
    if (!result.csrf) throw new Error('缺少会话校验信息，请刷新页面后重试。');
    generation++;
    csrf = result.csrf;
    sessionStorage.setItem(proof, csrf);
  } else {
    csrf = '';
    sessionStorage.removeItem(proof);
  }
  return result;
}

export function post(path, data) {
  if (!csrf) throw new DOMException('需要登录', 'AbortError');
  return request(path, data);
}

export async function refresh() {
  if (!csrf) return false;
  const ticket = ++reading;
  changes.dispatchEvent(new Event('refreshing'));
  try {
    const next = await request('state');
    if (reading !== ticket) return false;
    if (!Array.isArray(next?.rules) || !Array.isArray(next.certificates) || !Array.isArray(next.events) || !next.settings) {
      throw new Error('管理服务返回的状态不完整，请重新刷新。');
    }
    state = next;
    changes.dispatchEvent(new Event('updated'));
    return true;
  } catch (error) {
    if (reading === ticket && error.name !== 'AbortError') {
      changes.dispatchEvent(new CustomEvent('unavailable', {detail: error.message}));
    }
    return false;
  }
}
