<script setup lang="ts">
import { onMounted, ref } from 'vue';
import Icon from '../components/Icon.vue';
import { api, errorMessage } from '../lib/api';
import { bytes, dateTime } from '../lib/format';
import type { AdminOverview } from '../lib/types';

const data = ref<AdminOverview | null>(null);
const loading = ref(false);
const error = ref('');
async function load() {
  if (loading.value) return;
  loading.value = true;
  error.value = '';
  try {
    data.value = await api<AdminOverview>('/admin/overview');
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
onMounted(load);
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">服务运营</span>
      <h1>运营总览</h1>
      <p>关注待处理申请、账户权益与当前服务状态。</p>
    </div>
    <button class="button button-outline button-small" :disabled="loading" @click="load">
      <Icon name="refresh" :size="15" />刷新总览
    </button>
  </div>
  <p v-if="error" class="alert" role="alert">
    {{ error }} <button class="text-button" @click="load">重新加载</button>
  </p>
  <p v-if="!data && loading" class="panel empty-state" role="status">正在读取运营数据…</p>
  <template v-if="data">
    <section class="stat-grid four-columns" aria-label="运营统计">
      <article class="stat-card">
        <div class="stat-top">
          <span>账户总数</span><span class="stat-icon"><Icon name="users" :size="18" /></span>
        </div>
        <strong>{{ data.users }}</strong
        ><small><RouterLink to="/admin/users">查看与管理用户</RouterLink></small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>有效订阅</span
          ><span class="stat-icon green"><Icon name="shield" :size="18" /></span>
        </div>
        <strong>{{ data.active_subscriptions }}</strong
        ><small>账号启用且套餐尚未到期</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>待开通订单</span
          ><span class="stat-icon amber"><Icon name="receipt" :size="18" /></span>
        </div>
        <strong>{{ data.pending_orders }}</strong
        ><small
          ><RouterLink to="/admin/orders?status=pending_activation">处理开通申请</RouterLink></small
        >
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>在售套餐</span
          ><span class="stat-icon blue"><Icon name="package" :size="18" /></span>
        </div>
        <strong>{{ data.enabled_plans }}</strong
        ><small><RouterLink to="/admin/plans">编辑套餐与限制</RouterLink></small>
      </article>
    </section>
    <div class="dashboard-grid">
      <section class="panel">
        <div class="panel-heading">
          <h2>待处理开通申请</h2>
          <RouterLink to="/admin/orders?status=pending_activation"
            >查看全部<Icon name="chevron" :size="14"
          /></RouterLink>
        </div>
        <div v-if="!data.recent_orders.length" class="empty-state">
          <span class="empty-icon"><Icon name="check" :size="25" /></span>
          <h3>暂时没有待处理申请</h3>
          <p>新的套餐申请会显示在这里。</p>
        </div>
        <div v-else class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>用户 / 套餐</th>
                <th>流量</th>
                <th>申请时间</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="order in data.recent_orders" :key="order.id">
                <td>
                  <strong>{{ order.user?.email }}</strong
                  ><small class="record-id">{{ order.plan.name }}</small>
                </td>
                <td>{{ bytes(order.plan.quota_bytes) }}</td>
                <td>{{ dateTime(order.created_at) }}</td>
                <td><span class="badge badge-warning">待开通</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
      <section class="panel">
        <div class="panel-heading">
          <h2>服务状态</h2>
          <RouterLink to="/admin/nodes">节点详情<Icon name="chevron" :size="14" /></RouterLink>
        </div>
        <article class="service-card">
          <div class="service-card-head">
            <span class="stat-icon"><Icon name="shield" :size="19" /></span>
            <div><strong>OpenVPN</strong><small>独立证书的设备隧道</small></div>
            <span
              class="badge"
              :class="{
                'badge-neutral': !data.nodes.vpn.online || data.nodes.vpn.protocol !== 'openvpn',
              }"
              >{{
                data.nodes.vpn.online && data.nodes.vpn.protocol === 'openvpn' ? '在线' : '未就绪'
              }}</span
            >
          </div>
          <div class="service-card-bottom">
            <span>当前 VPN 会话</span><strong>{{ data.connections.vpn_sessions }}</strong>
          </div>
        </article>
        <article class="service-card">
          <div class="service-card-head">
            <span class="stat-icon green"><Icon name="key" :size="19" /></span>
            <div><strong>Proxy</strong><small>HTTP CONNECT / SOCKS5 TCP</small></div>
            <span class="badge" :class="{ 'badge-neutral': !data.nodes.proxy.online }">{{
              data.nodes.proxy.online ? '在线' : '未就绪'
            }}</span>
          </div>
          <div class="service-card-bottom">
            <span>在线来源 IP / TCP 连接</span
            ><strong
              >{{ data.connections.proxy_source_ips }}
              <small>/ {{ data.connections.proxy_connections }}</small></strong
            >
          </div>
        </article>
        <p class="panel-footnote">Proxy 来源 IP 按账户分别计数，不代表物理设备数量。</p>
      </section>
    </div>
    <nav class="action-links" aria-label="管理快捷操作">
      <RouterLink class="action-link" to="/admin/users"
        ><Icon name="users" />查找用户<Icon name="arrow" :size="16" /></RouterLink
      ><RouterLink class="action-link" to="/admin/plans"
        ><Icon name="package" />管理套餐<Icon name="arrow" :size="16" /></RouterLink
      ><RouterLink class="action-link" to="/admin/orders"
        ><Icon name="receipt" />订单与审计<Icon name="arrow" :size="16"
      /></RouterLink>
    </nav>
    <p class="updated-note">数据更新于 {{ dateTime(data.updated_at) }}</p>
  </template>
</template>
