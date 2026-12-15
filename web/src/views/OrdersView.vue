<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { api, errorMessage } from '../lib/api';
import { bytes, dateTime, money, orderStatus } from '../lib/format';
import type { Order, OrderPage } from '../lib/types';

const page = ref<OrderPage>({ items: [], total: 0, offset: 0, limit: 50 });
const loading = ref(true);
const busy = ref('');
const error = ref('');
const success = ref('');
async function load(offset = page.value.offset) {
  loading.value = true;
  error.value = '';
  try {
    page.value = await api<OrderPage>(`/orders?offset=${offset}`);
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function cancel(order: Order) {
  if (!window.confirm(`取消“${order.plan.name}”的开通申请？`)) return;
  busy.value = order.id;
  error.value = '';
  success.value = '';
  try {
    await api(`/orders/${order.id}/cancel`, 'POST');
    success.value = '申请已取消，未发生在线扣款。';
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
      <span class="eyebrow">开通与续费</span>
      <h1>我的订单</h1>
      <p>查看套餐申请、开通状态与历史记录。</p>
    </div>
    <RouterLink class="button button-small" to="/console/plans">选择套餐</RouterLink>
  </div>
  <div class="notice">
    套餐申请由管理员确认生效。订单保留申请时的套餐内容，之后修改套餐不会影响本订单。
  </div>
  <p v-if="error" class="alert" role="alert">{{ error }}</p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        订单记录 <span class="count-label">{{ page.total }} 条</span>
      </h2>
      <button class="text-button" :disabled="loading || !!busy" @click="load()">刷新订单</button>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载订单…</div>
    <div v-else-if="!page.items.length" class="empty-state">
      <h3>还没有订单</h3>
      <p>选择套餐并提交申请，管理员授权后即可获得权益。</p>
    </div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>套餐 / 订单</th>
            <th>流量与时长</th>
            <th>金额参考</th>
            <th>申请时间</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="order in page.items" :key="order.id">
            <td>
              <strong>{{ order.plan.name }}</strong
              ><small class="record-id">{{ order.id.slice(0, 12) }}</small>
            </td>
            <td>{{ bytes(order.plan.quota_bytes) }} / {{ order.plan.duration_days }} 天</td>
            <td>
              {{ money(order.plan.price_minor) }}<small class="record-id">人工确认开通</small>
            </td>
            <td>{{ dateTime(order.created_at) }}</td>
            <td>
              <span class="badge" :class="{ 'badge-neutral': order.status !== 'activated' }">{{
                orderStatus(order.status)
              }}</span>
            </td>
            <td>
              <button
                v-if="order.status === 'pending_activation'"
                class="text-button danger"
                :disabled="!!busy"
                :aria-label="`取消订单 ${order.id}`"
                @click="cancel(order)"
              >
                取消申请</button
              ><span v-else class="muted">—</span>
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
</template>
