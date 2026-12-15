<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { api, errorMessage, formatDate } from '../lib/api';
import type { CreatedCredential, Resource, RuntimeNodes, ConnectionCounts } from '../lib/types';
import Icon from '../components/Icon.vue';
import { session } from '../lib/session';

const limit = computed(() => session.user.value?.entitlement?.max_credentials ?? 20);

const items = ref<Resource[]>([]);
const name = ref('');
const error = ref('');
const success = ref('');
const revealed = ref<CreatedCredential | null>(null);
const loading = ref(true);
const busy = ref(false);
const nodes = ref<RuntimeNodes | null>(null);
const connections = ref<ConnectionCounts | null>(null);
onUnmounted(() => {
  revealed.value = null;
});
async function load() {
  loading.value = true;
  error.value = '';
  try {
    const [resources, runtime, counts] = await Promise.all([
      api<{ items: Resource[] }>('/credentials'),
      api<{ nodes: RuntimeNodes }>('/nodes'),
      api<{ connections: ConnectionCounts }>('/connections'),
      session.refresh(),
    ]);
    items.value = resources.items;
    nodes.value = runtime.nodes;
    connections.value = counts.connections;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function create() {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  success.value = '';
  try {
    const item = await api<CreatedCredential>('/credentials', 'POST', { name: name.value.trim() });
    revealed.value = item;
    const { secret: _secret, ...record } = item;
    void _secret;
    items.value.unshift(record);
    name.value = '';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
async function remove(item: Resource) {
  if (!window.confirm(`撤销代理凭证“${item.name}”？此操作无法恢复。`)) return;
  busy.value = true;
  error.value = '';
  success.value = '';
  try {
    await api(`/credentials/${item.id}`, 'DELETE');
    items.value = items.value.filter((entry) => entry.id !== item.id);
    if (revealed.value?.id === item.id) revealed.value = null;
    success.value = '代理凭证已撤销。';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
async function copy() {
  if (!revealed.value) return;
  try {
    await navigator.clipboard.writeText(`${revealed.value.username}:${revealed.value.secret}`);
    success.value = '已复制，请保存在密码管理器中。';
  } catch {
    error.value = '浏览器未允许复制，请手动选择并保存凭证。';
  }
}
onMounted(load);
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">按应用访问</span>
      <h1>Proxy 凭证</h1>
      <p>为不同用途创建独立凭证，需要时单独撤销。</p>
    </div>
    <span class="badge" :class="{ 'badge-neutral': !nodes?.proxy.online }">{{
      nodes?.proxy.online ? '节点已连接' : '节点未连接'
    }}</span>
  </div>
  <div class="notice">
    每组凭证可单独撤销。套餐按账户同时在线的来源 IP 限制，不按浏览器或 TCP
    连接条数限制；同一网络下多台设备可能共用一个 IP。
  </div>
  <section class="panel" aria-label="Proxy 连接信息">
    <div class="panel-heading">
      <h2>连接信息</h2>
      <Icon name="key" :size="20" />
    </div>
    <div v-if="connections" class="detail-grid">
      <div>
        <span>当前在线来源 IP / 上限</span
        ><strong
          >{{ connections.proxy_source_ips }} /
          {{ session.user.value?.entitlement?.max_proxy_ips || '—' }}</strong
        >
      </div>
      <div>
        <span>当前 TCP 连接</span><strong>{{ connections.proxy_connections }} 条</strong>
      </div>
    </div>
    <template v-if="nodes?.proxy.online">
      <p class="connection-address">
        <strong class="mono">{{ nodes.proxy.endpoint }}</strong>
      </p>
      <p v-if="nodes.proxy.transport === 'loopback'" class="muted">
        此入口仅供本机使用。远程访问请向管理员获取加密入口。
      </p>
      <p v-else class="muted">
        远程加密入口。HTTP CONNECT 请使用支持 HTTPS Proxy 的客户端；SOCKS5 需按管理员提供的方式建立
        TLS 通道。
      </p>
    </template>
    <p v-else class="muted">代理服务暂不可用。可先保存凭证，服务恢复后刷新查看连接地址。</p>
  </section>
  <section v-if="revealed" class="secret-panel" aria-labelledby="secret-title">
    <div class="panel-heading">
      <h2 id="secret-title">请现在保存密钥</h2>
      <span class="badge">仅显示一次</span>
    </div>
    <p>关闭提示或离开页面后，服务端无法再次提供明文密钥。</p>
    <label for="credential-username">代理用户名</label
    ><input id="credential-username" :value="revealed.username" readonly /><label
      for="credential-secret"
      >代理密钥</label
    ><input id="credential-secret" :value="revealed.secret" readonly />
    <div class="form-actions">
      <button class="button button-small" @click="copy">复制凭证</button
      ><button class="button button-outline button-small" @click="revealed = null">
        我已保存，关闭提示
      </button>
    </div>
  </section>
  <section class="panel create-panel">
    <div>
      <h2>创建代理凭证</h2>
      <p class="muted">名称用于区分用途，不作为登录用户名。</p>
    </div>
    <form class="inline-form" @submit.prevent="create">
      <label class="sr-only" for="credential-name">凭证名称</label
      ><input
        id="credential-name"
        v-model="name"
        placeholder="例如：浏览器专用"
        maxlength="80"
        required
        :disabled="busy || !!revealed"
      /><button class="button" :disabled="busy || loading || !!revealed || items.length >= limit">
        {{ busy ? '处理中…' : '创建凭证' }}
      </button>
    </form>
  </section>
  <p v-if="error" class="alert" role="alert">
    {{ error }} <button class="text-button" @click="load">重新加载</button>
  </p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        我的凭证 <span class="count-label">{{ items.length }} / {{ limit }}</span>
      </h2>
      <button class="text-button" :disabled="loading || busy" @click="load">刷新</button>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载凭证…</div>
    <div v-else-if="!items.length" class="empty-state">
      <span class="empty-icon"><Icon name="key" :size="25" /></span>
      <h3>还没有代理凭证</h3>
      <p>创建一组独立凭证，记录清晰的使用用途。</p>
    </div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>名称与用户名</th>
            <th>创建日期</th>
            <th>当前连接</th>
            <th class="align-right">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in items" :key="item.id">
            <td>
              <strong>{{ item.name }}</strong
              ><small class="record-id">{{ item.username }}</small>
            </td>
            <td>{{ formatDate(item.created_at) }}</td>
            <td>
              <span class="badge" :class="{ 'badge-neutral': !item.online_connections }"
                >{{ item.online_connections ?? 0 }} 条连接</span
              >
            </td>
            <td class="align-right">
              <button
                class="text-button danger"
                :disabled="busy"
                :aria-label="`撤销 ${item.name}`"
                @click="remove(item)"
              >
                撤销
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
