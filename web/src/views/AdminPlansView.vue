<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue';
import { api, errorMessage } from '../lib/api';
import { bytes, money } from '../lib/format';
import type { Plan } from '../lib/types';

const plans = ref<Plan[]>([]);
const loading = ref(true);
const busy = ref(false);
const error = ref('');
const success = ref('');
const defaults = () => ({
  id: '',
  name: '',
  description: '',
  price: '9.90',
  quotaGiB: '10',
  duration: 30,
  devices: 3,
  credentials: 5,
  proxyIps: 3,
  rate: 10000,
  enabled: true,
});
const draft = reactive(defaults());
function reset() {
  Object.assign(draft, defaults());
}
function edit(plan: Plan) {
  Object.assign(draft, {
    id: plan.id,
    name: plan.name,
    description: plan.description,
    price: (plan.price_minor / 100).toFixed(2),
    quotaGiB: String(plan.quota_bytes / 1024 ** 3),
    duration: plan.duration_days,
    devices: plan.max_devices,
    credentials: plan.max_credentials,
    proxyIps: plan.max_proxy_ips,
    rate: plan.rate_limit_kbps,
    enabled: plan.enabled,
  });
  document.getElementById('plan-name')?.focus();
}
async function load() {
  loading.value = true;
  error.value = '';
  try {
    plans.value = (await api<{ items: Plan[] }>('/admin/plans')).items;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function save() {
  if (busy.value) return;
  error.value = '';
  success.value = '';
  if (!/^\d+(\.\d{1,2})?$/.test(draft.price)) {
    error.value = '参考金额最多保留两位小数。';
    return;
  }
  const [yuan = '', cents = ''] = draft.price.split('.');
  const value = {
    name: draft.name.trim(),
    description: draft.description.trim(),
    price_minor: Number(yuan) * 100 + Number(cents.padEnd(2, '0')),
    currency: 'CNY',
    quota_bytes: Math.round(Number(draft.quotaGiB) * 1024 ** 3),
    duration_days: Number(draft.duration),
    max_devices: Number(draft.devices),
    max_credentials: Number(draft.credentials),
    max_proxy_ips: Number(draft.proxyIps),
    rate_limit_kbps: Number(draft.rate),
    enabled: draft.enabled,
  };
  busy.value = true;
  try {
    await api(
      draft.id ? `/admin/plans/${draft.id}` : '/admin/plans',
      draft.id ? 'PATCH' : 'POST',
      value,
    );
    success.value = draft.id ? '套餐已更新，已有订单内容保持不变。' : '套餐已创建。';
    reset();
    await load();
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
async function toggle(plan: Plan) {
  if (
    !window.confirm(
      `${plan.enabled ? '下架' : '上架'}套餐“${plan.name}”？已提交订单及已开通权益不会改变。`,
    )
  )
    return;
  busy.value = true;
  error.value = '';
  success.value = '';
  try {
    await api(`/admin/plans/${plan.id}`, 'PATCH', { enabled: !plan.enabled });
    await load();
    success.value = '套餐状态已更新。';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
onMounted(load);
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">订阅与权益</span>
      <h1>套餐管理</h1>
      <p>配置共享流量、有效期、VPN 设备与 Proxy 来源 IP 上限。</p>
    </div>
    <button class="button button-outline button-small" :disabled="loading || busy" @click="load">
      刷新套餐
    </button>
  </div>
  <div class="notice">
    VPN 与 Proxy 共用套餐流量，在线数量分别限制。新限制在开通或续费时生效，已有订单保留原申请内容。
  </div>
  <p v-if="error" class="alert" role="alert">{{ error }}</p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <section class="panel">
    <div class="panel-heading">
      <h2>{{ draft.id ? '编辑套餐' : '新增套餐' }}</h2>
      <button v-if="draft.id" class="text-button" @click="reset">取消编辑</button>
    </div>
    <form class="admin-plan-form" @submit.prevent="save">
      <div class="form-grid">
        <div>
          <label for="plan-name">套餐名称</label
          ><input id="plan-name" v-model="draft.name" required maxlength="100" :disabled="busy" />
        </div>
        <div>
          <label for="plan-price">参考金额（元）</label
          ><input
            id="plan-price"
            v-model="draft.price"
            inputmode="decimal"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-quota">流量额度（GiB）</label
          ><input
            id="plan-quota"
            v-model="draft.quotaGiB"
            type="number"
            min="0.00000095367431640625"
            max="1048576"
            step="any"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-duration">有效期（天）</label
          ><input
            id="plan-duration"
            v-model="draft.duration"
            type="number"
            min="1"
            max="3650"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-rate">速率上限（Kbps）</label
          ><input
            id="plan-rate"
            v-model="draft.rate"
            type="number"
            min="64"
            max="10000000"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-devices">VPN 设备上限</label
          ><input
            id="plan-devices"
            v-model="draft.devices"
            type="number"
            min="1"
            max="100"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-credentials">代理凭证上限</label
          ><input
            id="plan-credentials"
            v-model="draft.credentials"
            type="number"
            min="1"
            max="100"
            required
            :disabled="busy"
          />
        </div>
        <div>
          <label for="plan-proxy-ips">Proxy 在线来源 IP 上限</label
          ><input
            id="plan-proxy-ips"
            v-model="draft.proxyIps"
            type="number"
            min="1"
            max="100"
            required
            :disabled="busy"
          />
        </div>
        <div class="checkbox-field">
          <label
            ><input v-model="draft.enabled" type="checkbox" :disabled="busy" />
            允许新用户申请此套餐</label
          >
        </div>
      </div>
      <label for="plan-description">套餐说明</label
      ><textarea
        id="plan-description"
        v-model="draft.description"
        maxlength="1000"
        rows="3"
        :disabled="busy"
      ></textarea>
      <div class="form-actions">
        <button class="button" :disabled="busy">
          {{ busy ? '保存中…' : draft.id ? '保存修改' : '创建套餐' }}
        </button>
      </div>
    </form>
  </section>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        全部套餐 <span class="count-label">{{ plans.length }} 个</span>
      </h2>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载…</div>
    <div v-else-if="!plans.length" class="empty-state">尚未创建套餐，请先配置一个流量包。</div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>套餐</th>
            <th>流量 / 有效期</th>
            <th>参考金额</th>
            <th>速率</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="plan in plans" :key="plan.id">
            <td>
              <strong>{{ plan.name }}</strong
              ><small class="record-id"
                >VPN {{ plan.max_devices }} 台 · Proxy {{ plan.max_proxy_ips }} 个来源 IP</small
              >
            </td>
            <td>{{ bytes(plan.quota_bytes) }} / {{ plan.duration_days }} 天</td>
            <td>{{ money(plan.price_minor) }}</td>
            <td>{{ plan.rate_limit_kbps }} Kbps</td>
            <td>
              <span class="badge" :class="{ 'badge-neutral': !plan.enabled }">{{
                plan.enabled ? '已上架' : '已下架'
              }}</span>
            </td>
            <td>
              <button
                class="text-button"
                :disabled="busy"
                :aria-label="`编辑 ${plan.name}`"
                @click="edit(plan)"
              >
                编辑
              </button>
              <button
                class="text-button"
                :disabled="busy"
                :aria-label="`${plan.enabled ? '下架' : '上架'} ${plan.name}`"
                @click="toggle(plan)"
              >
                {{ plan.enabled ? '下架' : '上架' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
