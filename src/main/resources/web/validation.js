// URL 只在本地转换国际化域名，以便和证书中的 ASCII 域名比较。
function canonical(value) {
  const name = value.toLowerCase();
  if (!/[^\x00-\x7f]/.test(name)) return name;
  try { return new URL(`https://${name}`).hostname; }
  catch { return name; }
}

// 通配符只匹配一层子域名，不能据此推断根域名也受保护。
export function coversDomain(domains, domain) {
  if (!domain) return true;
  const host = canonical(domain);
  return (domains || []).some(value => {
    const pattern = canonical(value);
    if (pattern === host) return true;
    return pattern.startsWith('*.') && host.includes('.') && host.slice(host.indexOf('.')) === pattern.slice(1);
  });
}

export function validDomain(value, wildcard = true) {
  const host = wildcard ? value.replace(/^\*\./, '') : value;
  return host.length <= 253 && host.split('.').every(part =>
    /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u.test(part));
}

export function validIp(value) {
  if (!value.includes(':')) {
    const parts = value.split('.');
    return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
  }
  if (!/^[a-f\d:.]+$/i.test(value)) return false;
  try { return Boolean(new URL(`http://[${value}]/`).hostname); }
  catch { return false; }
}

export function adminDomain(value) {
  const name = value.replace(/\.$/, '');
  if (!validDomain(name, false)) return '';
  try {
    // 按浏览器实际发送的 Host 保存国际化域名，排除缩写和十六进制 IP。
    const host = new URL(`http://${name}`).hostname;
    return host !== 'localhost' && validDomain(host, false) && !validIp(host) ? host : '';
  } catch { return ''; }
}

// redirect 为 true 时校验重定向地址：保留路径只填协议和主机，否则可以带路径，或填本站路径。
export function validTarget(target, web, redirect = false, keepPath = false) {
  if (web) {
    if (redirect && !keepPath) {
      if (target.length > 2048 || /[\s\\]/.test(target)) return false;
      if (target.startsWith('/')) return !target.startsWith('//');
      if (!/^https?:\/\/[^\s/?#@\\]+(?=[/?#]|$)/i.test(target)) return false;
      try {
        const url = new URL(target);
        return Boolean(url.hostname) && url.port !== '0' && !url.username && !url.password;
      } catch { return false; }
    }
    if (!/^https?:\/\/[^\s/?#@\\]+\/?$/i.test(target)) return false;
    try {
      const url = new URL(target);
      return Boolean(url.hostname) && url.port !== '0' && !/:\/?$/.test(target);
    } catch { return false; }
  }
  const parts = /^(?:\[([a-f\d:.]+)\]|([^:\s/?#@\\]+)):(\d{1,5})$/i.exec(target);
  return Boolean(parts && (parts[1] ? validIp(parts[1]) : validDomain(parts[2], false)) && Number(parts[3]) > 0 && Number(parts[3]) <= 65535);
}

export function domainList(text) {
  return [...new Set(text.toLowerCase().split(/[\s,，;；]+/).filter(Boolean))];
}
