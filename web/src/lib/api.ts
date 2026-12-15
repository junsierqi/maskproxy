const messages: Record<string, string> = {
  unauthorized: '登录已失效，请重新登录。',
  invalid_credentials: '邮箱或密码不正确，或账号已停用。',
  forbidden: '你没有执行此操作的权限。',
  conflict: '该邮箱已经注册，请直接登录。',
  invalid_email: '请输入有效的邮箱地址，目前支持 ASCII 邮箱。',
  invalid_password: '密码长度需为 12–128 字节。',
  invalid_name: '名称不能为空，且不能超过 80 字节。',
  resource_limit: '已达到当前套餐的设备或凭证上限，请移除旧记录或选择更高上限的套餐。',
  quota_reserved: '可用额度已暂分配给 VPN 节点，请稍后刷新或续费增加额度。',
  vpn_node_unavailable: 'OpenVPN 服务暂不可用，请稍后重试或联系管理员。',
  invalid_csr: '无法验证设备的证书请求，请重新生成配置。',
  pki_unavailable: '证书服务暂不可用，请联系管理员。',
  certificate_key_in_use: '此密钥已用于其他设备，请为当前设备重新生成配置。',
  certificate_conflict: '设备证书已变更，请刷新后重试。',
  certificate_revoked: '配置证书已失效，请检查当前配置。',
  device_switch_pending: '旧设备撤权仍待确认，请稍后刷新；此时不能批准新设备。',
  device_owner_approval_required: '请先在账号中确认要绑定的设备密钥指纹。',
  stale_device_generation: '设备授权已变更，请刷新状态后重新确认操作。',
  stale_device_approval: '目标批准已变更，请刷新状态后重新核对指纹。',
  device_rebind_not_required: '当前配置不需要换绑批准，请刷新设备绑定状态。',
  separate_device_key_required: '请使用注册工具显示的独立设备密钥指纹，不能使用配置证书密钥。',
  invalid_device_key: '请输入注册工具显示的完整 64 位小写十六进制设备密钥指纹。',
  device_generation_exhausted: '设备授权版本达到上限，请联系支持。',
  service_unavailable: '需要有效且有剩余额度的套餐才能批准设备绑定。',
  vpn_address_limit: 'VPN 设备容量已满，请联系管理员。',
  proxy_ip_limit: '已达到套餐的 Proxy 在线来源 IP 上限。',
  public_key_in_use: '此公钥已用于其他设备，请为当前设备生成独立密钥。',
  registration_closed: '此实例暂未开放注册，请联系管理员。',
  protected_account: '管理员账号受到保护，不能在这里停用。',
  rate_limited: '操作过于频繁，请一分钟后再试。',
  not_found: '记录不存在或已被移除，请刷新页面。',
  invalid_field: '输入不符合要求，请检查数值、名称和必填项。',
  plan_unavailable: '该套餐已下架或不可用，请刷新套餐列表。',
  order_already_active: '订单已开通，不能取消。',
  order_cancelled: '订单已取消，不能开通。',
  idempotency_conflict: '请求标识已用于不同操作，请刷新后重试。',
  account_disabled: '账号已停用，无法开通或使用服务。',
  subscription_required: '请先申请套餐并由管理员开通。',
  subscription_expired: '套餐已到期，请续费开通新的有效期。',
  quota_exhausted: '流量额度已用完，请申请新的流量包。',
  quota_limit: '累计额度超过支持范围，请联系管理员。',
  pending_order_limit: '最多保留 20 个待开通订单，请先取消不需要的申请。',
  validity_limit: '累计有效期超过支持范围，请联系管理员。',
};

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
  ) {
    super(messages[code] ?? `请求未完成（${status}），请稍后重试。`);
  }
}

export async function api<T>(
  path: string,
  method = 'GET',
  data?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-Maskproxy-Request': '1' },
      body: data === undefined ? undefined : JSON.stringify(data),
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(15_000)])
        : AbortSignal.timeout(15_000),
    });
  } catch {
    throw new Error('暂时无法连接服务，请稍后重试或联系管理员。');
  }
  if (!response.ok) {
    const value = (await response.json().catch(() => null)) as {
      error?: { code?: string };
    } | null;
    if (response.status === 401 && !path.startsWith('/auth/') && path !== '/me') {
      window.dispatchEvent(new Event('maskproxy:unauthorized'));
    }
    throw new ApiError(response.status, value?.error?.code ?? 'unknown');
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : '操作失败，请重试。';
}

export function formatDate(timestamp: number): string {
  return new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(timestamp * 1000);
}
