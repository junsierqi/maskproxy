<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { api, errorMessage } from '../lib/api';
import { bytes, dateTime, money, orderStatus } from '../lib/format';
import type { Order, OrderPage } from '../lib/types';

interface AuditItem {
  id: string;
  action: string;
  actor_id: string | null;
  subject_id: string | null;
  object_id: string;
  created_at: number;
}
const page = ref<OrderPage>({ items: [], total: 0, offset: 0, limit: 50 });
const audits = ref<AuditItem[]>([]);
const initialStatus = useRoute().query.status;
const status = ref(
  typeof initialStatus === 'string' &&
    ['pending_activation', 'activated', 'cancelled'].includes(initialStatus)
    ? initialStatus
    : '',
);
const loading = ref(true);
const busy = ref('');
const error = ref('');
const success = ref('');
async function load(offset = page.value.offset) {
  loading.value = true;
  error.value = '';
  try {
    const [orders, audit] = await Promise.all([
      api<OrderPage>(
        `/admin/orders?offset=${offset}${status.value ? `&status=${status.value}` : ''}`,
      ),
      api<{ items: AuditItem[] }>('/admin/audit'),
    ]);
    page.value = orders;
    audits.value = audit.items;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function activate(order: Order) {
  if (
    !window.confirm(
      `为 ${order.user?.email} 授权“${order.plan.name}”：${bytes(order.plan.quota_bytes)}，${order.plan.duration_days} 天？确认后立即开通套餐权益，页面不执行扣款。`,
    )
  )
    return;
  busy.value = order.id;
  error.value = '';
  success.value = '';
  try {
    await api(`/admin/orders/${order.id}/activate`, 'POST');
    success.value = '权益已开通并记录审计。重复处理同一订单不会重复增加额度。';
    await load();
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = '';
  }
}
onMounted(() => load());
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">开通与审计</span>
      <h1>订单管理</h1>
      <p>核对开通申请，并明确授权账户权益。</p>
    </div>
    <button
      class="button button-outline button-small"
      :disabled="loading || !!busy"
      @click="load()"
    >
      刷新订单
    </button>
  </div>
  <div class="notice">
    支付网关暂未接入。管理员授权不会把订单标记为“已支付”；只会按订单快照授予流量、有效期和限制。有效期内续费累计流量与时长，过期后开启新周期。
  </div>
  <p v-if="error" class="alert" role="alert">{{ error }}</p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        全部订单 <span class="count-label">{{ page.total }} 条</span>
      </h2>
      <div class="filter-control">
        <label class="sr-only" for="order-status">订单状态</label
        ><select id="order-status" v-model="status" :disabled="loading || !!busy" @change="load(0)">
          <option value="">全部状态</option>
          <option value="pending_activation">待管理员开通</option>
          <option value="activated">已开通</option>
          <option value="cancelled">已取消</option>
        </select>
      </div>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载订单…</div>
    <div v-else-if="!page.items.length" class="empty-state">没有符合条件的订单。</div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>用户 / 订单</th>
            <th>申请套餐</th>
            <th>流量与时长</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="order in page.items" :key="order.id">
            <td>
              <strong>{{ order.user?.email }}</strong
              ><small class="record-id"
                >{{ order.id.slice(0, 12) }} · {{ dateTime(order.created_at) }}</small
              >
            </td>
            <td>
              {{ order.plan.name
              }}<small class="record-id">{{ money(order.plan.price_minor) }} · 人工确认开通</small>
            </td>
            <td>{{ bytes(order.plan.quota_bytes) }} / {{ order.plan.duration_days }} 天</td>
            <td>
              <span class="badge" :class="{ 'badge-neutral': order.status !== 'activated' }">{{
                orderStatus(order.status)
              }}</span>
            </td>
            <td>
              <button
                v-if="order.status === 'pending_activation'"
                class="button button-small"
                :disabled="!!busy"
                :aria-label="`开通订单 ${order.id}`"
                @click="activate(order)"
              >
                {{ busy === order.id ? '开通中…' : '授权开通' }}</button
              ><span v-else class="muted">{{
                order.activated_at ? dateTime(order.activated_at) : '—'
              }}</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="pagination">
      <button
        class="button button-outline button-small"
        :disabled="loading || !!busy || page.offset === 0"
        @click="load(Math.max(0, page.offset - 50))"
      >
        上一页</button
      ><span
        >{{ page.total ? page.offset + 1 : 0 }}–{{ Math.min(page.offset + 50, page.total) }} /
        {{ page.total }}</span
      ><button
        class="button button-outline button-small"
        :disabled="loading || !!busy || page.offset + 50 >= page.total"
        @click="load(page.offset + 50)"
      >
        下一页
      </button>
    </div>
  </section>
  <section class="panel">
    <div class="panel-heading">
      <h2>最近操作审计</h2>
      <span class="muted">只读 · 最近 50 条</span>
    </div>
    <div v-if="!audits.length" class="empty-state">暂无审计记录。</div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>事件</th>
            <th>操作者 / 对象用户</th>
            <th>关联对象</th>
            <th>时间</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in audits" :key="item.id">
            <td class="mono">{{ item.action }}</td>
            <td>{{ item.actor_id ?? '—' }} / {{ item.subject_id ?? '—' }}</td>
            <td class="mono">{{ item.object_id.slice(0, 12) }}</td>
            <td>{{ dateTime(item.created_at) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
