<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import Icon from '../components/Icon.vue';
import { api, errorMessage } from '../lib/api';
import { bytes, dateTime, entitlementStatus } from '../lib/format';
import type { ConnectionCounts, Entitlement, Resource, RuntimeNodes } from '../lib/types';

interface Snapshot {
  entitlement: Entitlement;
  nodes: RuntimeNodes;
  connections: ConnectionCounts;
  devices: number;
}
const snapshot = ref<Snapshot | null>(null);
const loading = ref(false);
const error = ref('');
const updatedAt = ref<number | null>(null);
let timer: ReturnType<typeof setInterval> | undefined;
const usedPercent = computed(() => {
  const quota = snapshot.value?.entitlement;
  return quota?.quota_bytes ? Math.min(100, (quota.used_bytes / quota.quota_bytes) * 100) : 0;
});
const vpnOnline = computed(
  () => snapshot.value?.nodes.vpn.online && snapshot.value.nodes.vpn.protocol === 'openvpn',
);
async function load() {
  if (loading.value) return;
  loading.value = true;
  error.value = '';
  try {
    const [quota, nodes, connections, devices] = await Promise.all([
      api<{ entitlement: Entitlement }>('/quota'),
      api<{ nodes: RuntimeNodes }>('/nodes'),
      api<{ connections: ConnectionCounts }>('/connections'),
      api<{ items: Resource[] }>('/devices'),
    ]);
    snapshot.value = {
      entitlement: quota.entitlement,
      nodes: nodes.nodes,
      connections: connections.connections,
      devices: devices.items.length,
    };
    updatedAt.value = Date.now() / 1000;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
onMounted(() => {
  void load();
  timer = setInterval(() => {
    void load();
  }, 15000);
});
onUnmounted(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">欢迎回来</span>
      <h1>账户总览</h1>
      <p>查看套餐用量，管理你的 VPN 与代理连接。</p>
    </div>
    <button
      class="button button-outline button-small"
      :disabled="loading"
      aria-label="刷新状态"
      @click="load"
    >
      <Icon name="refresh" :size="15" />{{ loading ? '刷新中…' : '刷新状态' }}
    </button>
  </div>
  <div v-if="error" class="alert" role="alert">
    {{ error }}<button class="text-button" @click="load">重新加载</button>
  </div>
  <div v-if="!snapshot && loading" class="panel empty-state" role="status">正在加载账户信息…</div>
  <template v-if="snapshot">
    <div v-if="snapshot.entitlement.status === 'no_subscription'" class="welcome-strip">
      <div>
        <strong>选择套餐，开始你的第一次连接</strong>
        <p>开通后可生成 OpenVPN 配置，或为应用创建 Proxy 凭证。</p>
      </div>
      <RouterLink class="button button-small" to="/console/plans"
        >选择套餐<Icon name="arrow" :size="15"
      /></RouterLink>
    </div>
    <section class="stat-grid four-columns" aria-label="当前连接统计">
      <article class="stat-card">
        <div class="stat-top">
          <span>VPN 在线设备</span><span class="stat-icon"><Icon name="shield" :size="18" /></span>
        </div>
        <strong
          >{{ snapshot.connections.vpn_sessions
          }}<small class="inline-limit">
            /
            {{
              snapshot.entitlement.status === 'no_subscription'
                ? '—'
                : snapshot.entitlement.max_devices
            }}</small
          ></strong
        ><small>每份设备证书仅允许一个会话</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>Proxy 在线来源 IP</span
          ><span class="stat-icon green"><Icon name="globe" :size="18" /></span>
        </div>
        <strong
          >{{ snapshot.connections.proxy_source_ips
          }}<small class="inline-limit">
            / {{ snapshot.entitlement.max_proxy_ips || '—' }}</small
          ></strong
        ><small>同一来源的多条连接只计一次</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>Proxy TCP 连接</span
          ><span class="stat-icon blue"><Icon name="activity" :size="18" /></span>
        </div>
        <strong>{{ snapshot.connections.proxy_connections }}</strong
        ><small>连接条数不作为设备数量</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>已登记 VPN 设备</span
          ><span class="stat-icon amber"><Icon name="server" :size="18" /></span>
        </div>
        <strong>{{ snapshot.devices }}</strong
        ><small><RouterLink to="/console/devices">管理设备与证书</RouterLink></small>
      </article>
    </section>
    <div class="dashboard-grid">
      <section class="panel" aria-label="账户流量配额">
        <div class="panel-heading">
          <h2>{{ snapshot.entitlement.plan_name || '我的套餐' }}</h2>
          <span
            class="badge"
            :class="{
              'badge-neutral': !['active', 'allocated'].includes(snapshot.entitlement.status),
            }"
            >{{ entitlementStatus(snapshot.entitlement.status) }}</span
          >
        </div>
        <div class="quota-highlight">
          <div>
            <span class="quota-caption">剩余可用流量</span
            ><strong class="quota-number">{{ bytes(snapshot.entitlement.remaining_bytes) }}</strong
            ><span class="quota-caption">总额度 {{ bytes(snapshot.entitlement.quota_bytes) }}</span>
          </div>
          <RouterLink class="button button-outline button-small" to="/console/plans">{{
            snapshot.entitlement.plan_name ? '续费 / 查看套餐' : '选择套餐'
          }}</RouterLink>
        </div>
        <div
          class="progress-track"
          role="progressbar"
          aria-label="已用流量占比"
          :aria-valuenow="Math.round(usedPercent)"
          aria-valuemin="0"
          aria-valuemax="100"
        >
          <div class="progress-fill" :style="{ width: usedPercent + '%' }"></div>
        </div>
        <div class="progress-labels">
          <span>已用 {{ bytes(snapshot.entitlement.used_bytes) }}</span
          ><span>{{ usedPercent.toFixed(1) }}%</span>
        </div>
        <div class="quota-details">
          <div>
            <span>上传流量</span><strong>{{ bytes(snapshot.entitlement.upload_bytes) }}</strong>
          </div>
          <div>
            <span>下载流量</span><strong>{{ bytes(snapshot.entitlement.download_bytes) }}</strong>
          </div>
          <div>
            <span>套餐有效期至</span
            ><strong>{{ dateTime(snapshot.entitlement.valid_until) }}</strong>
          </div>
        </div>
        <p class="panel-footnote">VPN 与 Proxy 共享上下行额度，在线数量分别限制。</p>
        <p v-if="snapshot.entitlement.reserved_bytes" class="quota-caption">
          连接使用中的预留流量
          {{ bytes(snapshot.entitlement.reserved_bytes) }}，结算后返还未使用部分。
        </p>
        <p v-if="snapshot.entitlement.unconfirmed_bytes" class="quota-caption">
          已计入额度的未确认用量
          {{ bytes(snapshot.entitlement.unconfirmed_bytes) }}，包括连接失联时无法确认的预留流量。
        </p>
      </section>
      <section class="panel" aria-label="连接服务状态">
        <div class="panel-heading">
          <h2>连接服务</h2>
          <span class="quota-caption">当前状态</span>
        </div>
        <article class="service-card">
          <div class="service-card-head">
            <span class="stat-icon"><Icon name="shield" :size="19" /></span>
            <div><strong>OpenVPN</strong><small>独立证书的设备连接</small></div>
            <span class="badge" :class="{ 'badge-neutral': !vpnOnline }"
              ><span class="status-dot"></span>{{ vpnOnline ? '可连接' : '暂不可用' }}</span
            >
          </div>
          <div class="service-card-bottom">
            <span>{{ vpnOnline ? snapshot.nodes.vpn.endpoint : '等待服务节点接入' }}</span
            ><RouterLink to="/console/devices"
              >配置设备<Icon name="chevron" :size="13"
            /></RouterLink>
          </div>
        </article>
        <article class="service-card">
          <div class="service-card-head">
            <span class="stat-icon green"><Icon name="key" :size="19" /></span>
            <div><strong>Proxy</strong><small>HTTP CONNECT / SOCKS5 TCP</small></div>
            <span class="badge" :class="{ 'badge-neutral': !snapshot.nodes.proxy.online }"
              ><span class="status-dot"></span
              >{{ snapshot.nodes.proxy.online ? '可连接' : '暂不可用' }}</span
            >
          </div>
          <div class="service-card-bottom">
            <span>{{
              snapshot.nodes.proxy.online ? snapshot.nodes.proxy.endpoint : '等待服务节点接入'
            }}</span
            ><RouterLink to="/console/credentials"
              >管理凭证<Icon name="chevron" :size="13"
            /></RouterLink>
          </div>
        </article>
        <p class="panel-footnote">
          连接还需套餐有效且流量充足。节点可用状态不代表公网链路已检测通过。
        </p>
      </section>
    </div>
    <nav class="action-links" aria-label="快捷操作">
      <RouterLink class="action-link" to="/console/devices"
        ><Icon name="plus" :size="20" />添加 VPN 设备<Icon name="arrow" :size="16" /></RouterLink
      ><RouterLink class="action-link" to="/console/credentials"
        ><Icon name="key" :size="20" />创建代理凭证<Icon name="arrow" :size="16" /></RouterLink
      ><RouterLink class="action-link" to="/console/orders"
        ><Icon name="receipt" :size="20" />查看我的订单<Icon name="arrow" :size="16"
      /></RouterLink>
    </nav>
    <p class="updated-note">更新于 {{ dateTime(updatedAt) }} · 每 15 秒刷新</p>
  </template>
</template>
