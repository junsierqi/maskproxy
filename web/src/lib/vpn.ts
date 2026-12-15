import type { OpenVpnProfile } from './types';

function concatenate(...values: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(values.reduce((total, value) => total + value.length, 0));
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

function der(tag: number, value: Uint8Array): Uint8Array {
  const length: number[] = [];
  let size = value.length;
  do {
    length.unshift(size & 255);
    size >>>= 8;
  } while (size);
  return concatenate(
    new Uint8Array([
      tag,
      ...(value.length < 128 ? [value.length] : [128 + length.length, ...length]),
    ]),
    value,
  );
}

function sequence(...values: Uint8Array[]): Uint8Array {
  return der(0x30, concatenate(...values));
}

function buffer(value: Uint8Array): ArrayBuffer {
  const result = new ArrayBuffer(value.length);
  new Uint8Array(result).set(value);
  return result;
}

function pem(label: string, value: Uint8Array): string {
  const encoded = btoa(String.fromCharCode(...value));
  return (
    '-----BEGIN ' +
    label +
    '-----\n' +
    (encoded.match(/.{1,64}/g) ?? []).join('\n') +
    '\n-----END ' +
    label +
    '-----\n'
  );
}

function signatureInteger(value: Uint8Array): Uint8Array {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0) start++;
  const positive = value.slice(start);
  return der(2, (positive[0] ?? 0) & 128 ? concatenate(new Uint8Array([0]), positive) : positive);
}

export async function generateDeviceRequest(): Promise<{ csr: string; privateKey: string }> {
  if (!crypto.subtle) throw new Error('当前浏览器无法生成安全密钥，请使用 HTTPS 或本机地址访问。');
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey));
  const subject = sequence(
    der(
      0x31,
      sequence(
        der(6, new Uint8Array([0x55, 4, 3])),
        der(0x0c, new TextEncoder().encode('maskproxy-device')),
      ),
    ),
  );
  const information = sequence(
    der(2, new Uint8Array([0])),
    subject,
    spki,
    der(0xa0, new Uint8Array()),
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keys.privateKey,
      buffer(information),
    ),
  );
  if (signature.length !== 64) throw new Error('浏览器返回了不支持的签名格式。');
  const encodedSignature = sequence(
    signatureInteger(signature.slice(0, 32)),
    signatureInteger(signature.slice(32)),
  );
  const request = sequence(
    information,
    sequence(der(6, new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]))),
    der(3, concatenate(new Uint8Array([0]), encodedSignature)),
  );
  return {
    csr: pem('CERTIFICATE REQUEST', request),
    privateKey: pem(
      'PRIVATE KEY',
      new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey)),
    ),
  };
}

export function openVpnConfiguration(profile: OpenVpnProfile, privateKey: string): string {
  if (!privateKey.startsWith('-----BEGIN PRIVATE KEY-----'))
    throw new Error('缺少此设备的本地私钥，请重新生成配置。');
  const separator = profile.endpoint.lastIndexOf(':');
  const host = profile.endpoint.slice(0, separator);
  const port = profile.endpoint.slice(separator + 1);
  if (
    !/^[a-zA-Z0-9.-]+$/.test(host) ||
    !/^\d{1,5}$/.test(port) ||
    Number(port) < 1 ||
    Number(port) > 65535
  )
    throw new Error('VPN 连接地址无效，请联系管理员。');
  return [
    'client',
    'dev tun',
    'proto ' + (profile.protocol === 'tcp' ? 'tcp-client' : 'udp'),
    'remote ' + host + ' ' + port,
    'nobind',
    'persist-key',
    'persist-tun',
    'remote-cert-tls server',
    'verify-x509-name maskproxy-server name',
    'tls-version-min 1.2',
    'allow-compression no',
    'tun-mtu 1280',
    'auth-retry nointeract',
    'verb 3',
    '<ca>',
    profile.ca_certificate_pem.trim(),
    '</ca>',
    '<cert>',
    profile.certificate_pem.trim(),
    '</cert>',
    '<key>',
    privateKey.trim(),
    '</key>',
    '',
  ].join('\n');
}
