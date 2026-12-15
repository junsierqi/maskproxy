<script setup lang="ts">
import { onMounted, ref } from 'vue';
import Icon from '../components/Icon.vue';
import { api, errorMessage } from '../lib/api';
import { dateTime } from '../lib/format';
import type { AdminOverview } from '../lib/types';

const data = ref<AdminOverview | null>(null);
const loading = ref(false);
const error = ref('');
async function load() {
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
      <span class="eyebrow">基础服务</span>
      <h1>节点状态</h1>
      <p>查看服务接入、近期同步与当前连接数量。</p>
    </div>
    <button class="button button-outline button-small" :disabled="loading" @click="load">
      <Icon name="refresh" :size="15" />刷新状态
    </button>
  </div>
  <p v-if="error" class="alert" role="alert">{{ error }}</p>
  <p v-if="!data && loading" class="panel empty-state" role="status">正在读取节点状态…</p>
  <template v-if="data">
    <section class="stat-grid">
      <article class="stat-card">
        <div class="stat-top">
          <span>VPN 会话</span><span class="stat-icon"><Icon name="shield" :size="18" /></span>
        </div>
        <strong>{{ data.connections.vpn_sessions }}</strong
        ><small>独立设备证书的有效会话</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>Proxy 在线来源 IP</span
          ><span class="stat-icon green"><Icon name="globe" :size="18" /></span>
        </div>
        <strong>{{ data.connections.proxy_source_ips }}</strong
        ><small>按账户分别统计来源 IP</small>
      </article>
      <article class="stat-card">
        <div class="stat-top">
          <span>Proxy TCP 连接</span
          ><span class="stat-icon blue"><Icon name="activity" :size="18" /></span>
        </div>
        <strong>{{ data.connections.proxy_connections }}</strong
        ><small>每条实际代理连接单独计数</small>
      </article>
    </section>
    <section class="panel">
      <div class="panel-heading">
        <h2>接入节点</h2>
        <span class="quota-caption">单实例服务</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>服务</th>
              <th>连接入口</th>
              <th>最近同步</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                <strong>{{
                  data.nodes.vpn.protocol === 'openvpn' ? 'OpenVPN' : 'WireGuard（历史节点）'
                }}</strong
                ><small class="record-id">独立证书 · 共享流量预算</small>
              </td>
              <td>
                <span class="mono">{{ data.nodes.vpn.endpoint || '暂无可用入口' }}</span>
              </td>
              <td>{{ dateTime(data.nodes.vpn.last_seen) }}</td>
              <td>
                <span class="badge" :class="{ 'badge-neutral': !data.nodes.vpn.online }">{{
                  data.nodes.vpn.online ? '在线' : data.nodes.vpn.last_seen ? '离线' : '未接入'
                }}</span>
              </td>
            </tr>
            <tr>
              <td>
                <strong>Proxy</strong><small class="record-id">HTTP CONNECT / SOCKS5 TCP</small>
              </td>
              <td>
                <span class="mono">{{ data.nodes.proxy.endpoint || '暂无可用入口' }}</span>
              </td>
              <td>{{ dateTime(data.nodes.proxy.last_seen) }}</td>
              <td>
                <span class="badge" :class="{ 'badge-neutral': !data.nodes.proxy.online }">{{
                  data.nodes.proxy.online ? '在线' : data.nodes.proxy.last_seen ? '离线' : '未接入'
                }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="panel-footnote">
        状态依据近期节点回报。OpenVPN 只有成功应用策略后才显示就绪；入口地址不代表公网连通性已测试。
      </p>
    </section>
    <section class="panel">
      <h2>接入与维护</h2>
      <p class="muted">
        节点和证书由部署环境管理，此处提供只读状态。节点未接入或离线时，请在服务器检查进程、私有配置和控制链路，再刷新确认。
      </p>
      <div class="detail-grid">
        <div><span>OpenVPN</span><strong>独立 Agent · 原生 OpenVPN · 内核配额</strong></div>
        <div><span>Proxy</span><strong>C++ TCP 转发 · 来源 IP 限制</strong></div>
      </div>
      <p class="panel-footnote">
        远程 Proxy 需配置 TLS
        入口并保留真实来源地址。修改节点配置、密钥或地址池前，应先备份并停止数据面。
      </p>
    </section>
  </template>
</template>
