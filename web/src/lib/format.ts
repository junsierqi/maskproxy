import type { Entitlement, Order } from './types';

export function bytes(value: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return `${new Intl.NumberFormat('zh-CN', { maximumFractionDigits: index ? 2 : 0 }).format(value)} ${units[index]}`;
}

export function money(minor: number): string {
  return new Intl.NumberFormat('zh-CN', { style: 'currency', currency: 'CNY' }).format(minor / 100);
}

export function dateTime(value: number | null): string {
  return value === null
    ? '—'
    : new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' }).format(
        value * 1000,
      );
}

export function entitlementStatus(status: Entitlement['status']): string {
  return {
    no_subscription: '尚未开通',
    active: '有效',
    allocated: '额度已分配给节点',
    expired: '已到期',
    exhausted: '流量已用完',
    disabled: '账号已停用',
  }[status];
}

export function orderStatus(status: Order['status']): string {
  return { pending_activation: '待管理员开通', activated: '已开通', cancelled: '已取消' }[status];
}
