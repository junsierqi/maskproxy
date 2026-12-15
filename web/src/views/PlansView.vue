<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { api, errorMessage } from '../lib/api';
import { bytes, money, dateTime, entitlementStatus } from '../lib/format';
import type { Entitlement, Order, Plan } from '../lib/types';

const router = useRouter();
const plans = ref<Plan[]>([]);
const entitlement = ref<Entitlement | null>(null);
const loading = ref(true);
const busy = ref('');
const error = ref('');
const requestIds = new Map<string, string>();
async function load() {
  loading.value = true;
  error.value = '';
  try {
    const [catalog, quota] = await Promise.all([
      api<{ items: Plan[] }>('/plans'),
      api<{ entitlement: Entitlement }>('/quota'),
    ]);
    plans.value = catalog.items;
    entitlement.value = quota.entitlement;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function order(plan: Plan) {
  if (
    busy.value ||
    !window.confirm(`提交“${plan.name}”开通申请？页面不会直接扣款，需管理员确认后生效。`)
  )
    return;
  busy.value = plan.id;
  error.value = '';
  if (!requestIds.has(plan.id)) requestIds.set(plan.id, crypto.randomUUID());
  try {
    await api<{ order: Order }>('/orders', 'POST', {
      plan_id: plan.id,
      request_id: requestIds.get(plan.id),
    });
    requestIds.delete(plan.id);
    await router.push('/console/orders');
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = '';
  }
}
onMounted(load);
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">按需开通</span>
      <h1>套餐与配额</h1>
      <p>一个账号，共享 VPN 与 Proxy 的流量额度。</p>
    </div>
    <RouterLink class="button button-outline button-small" to="/console/orders"
      >查看我的订单</RouterLink
    >
  </div>
  <div class="notice">
    提交申请后由管理员确认开通，页面不会直接扣款。流量包含上传和下载；有效期内续费增加流量与时长，到期后重新开通新周期。
  </div>
  <p v-if="error" class="alert" role="alert">
    {{ error }} <button class="text-button" @click="load">重新加载</button>
  </p>
  <section v-if="entitlement" class="panel quota-panel" aria-label="当前账户配额">
    <div class="panel-heading">
      <h2>当前权益 · {{ entitlement.plan_name || '尚未选择套餐' }}</h2>
      <span class="badge" :class="{ 'badge-neutral': entitlement.status !== 'active' }">{{
        entitlementStatus(entitlement.status)
      }}</span>
    </div>
    <div class="quota-body">
      <div>
        <span class="muted">剩余流量</span
        ><strong class="quota-number">{{ bytes(entitlement.remaining_bytes) }}</strong
        ><span class="muted"
          >已用 {{ bytes(entitlement.used_bytes) }} / 总量
          {{ bytes(entitlement.quota_bytes) }}</span
        >
      </div>
      <div>
        <span class="muted">有效期至</span><strong>{{ dateTime(entitlement.valid_until) }}</strong
        ><span class="muted">{{
          entitlement.rate_limit_kbps
            ? `${entitlement.rate_limit_kbps} Kbps · 上传和下载合计`
            : '开通后显示速率限制'
        }}</span>
      </div>
    </div>
    <p class="muted">
      配置 VPN 设备后，VPN 与 Proxy
      各使用套餐速率上限的一半；两个协议内均合计上传、下载和多连接。仅使用 Proxy 时可使用完整上限。
    </p>
    <p v-if="entitlement.reserved_bytes" class="muted">
      连接使用中预留
      {{ bytes(entitlement.reserved_bytes) }}，已从可用余额中扣除；结算后未用部分返还。
    </p>
    <p v-if="entitlement.unconfirmed_bytes" class="notice">
      已计入配额的未确认用量
      {{
        bytes(entitlement.unconfirmed_bytes)
      }}；包括连接异常时无法确认的预留部分，不属于已确认的上传或下载。
    </p>
  </section>
  <p v-if="loading" class="empty-state" role="status">正在加载套餐…</p>
  <div v-else-if="!plans.length && !error" class="panel empty-state">
    <h2>暂无可申请的套餐</h2>
    <p>请联系实例管理员配置并上架套餐。</p>
  </div>
  <section v-else class="plan-grid" aria-label="可选套餐">
    <article v-for="plan in plans" :key="plan.id" class="panel plan-card">
      <span class="eyebrow">VPN + Proxy 共享流量</span>
      <h2>{{ plan.name }}</h2>
      <p class="muted">{{ plan.description || 'VPN 与 Proxy 共用流量包' }}</p>
      <div class="plan-price">
        {{ money(plan.price_minor) }}<small>{{ plan.duration_days }} 天有效期 · 人工确认开通</small>
      </div>
      <dl>
        <div>
          <dt>总流量</dt>
          <dd>{{ bytes(plan.quota_bytes) }}</dd>
        </div>
        <div>
          <dt>有效期</dt>
          <dd>{{ plan.duration_days }} 天</dd>
        </div>
        <div>
          <dt>速率上限</dt>
          <dd>{{ plan.rate_limit_kbps }} Kbps</dd>
        </div>
        <div>
          <dt>VPN 设备</dt>
          <dd>{{ plan.max_devices }} 台</dd>
        </div>
        <div>
          <dt>Proxy 在线来源 IP</dt>
          <dd>{{ plan.max_proxy_ips }} 个</dd>
        </div>
        <div>
          <dt>独立代理凭证</dt>
          <dd>{{ plan.max_credentials }} 组</dd>
        </div>
      </dl>
      <button
        class="button full-width"
        :disabled="!!busy"
        :aria-label="`申请 ${plan.name}`"
        @click="order(plan)"
      >
        {{ busy === plan.id ? '正在提交…' : '提交开通申请' }}
      </button>
    </article>
  </section>
</template>
