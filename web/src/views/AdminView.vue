<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { api, errorMessage, formatDate } from '../lib/api';
import type { User, UserPage } from '../lib/types';
import { bytes, dateTime, entitlementStatus } from '../lib/format';
import Icon from '../components/Icon.vue';

const page = ref<UserPage>({ items: [], total: 0, offset: 0, limit: 50 });
const loading = ref(false);
const query = ref('');
const busy = ref(false);
const error = ref('');
const success = ref('');
async function load(offset = page.value.offset) {
  if (loading.value) return;
  loading.value = true;
  error.value = '';
  try {
    page.value = await api<UserPage>(
      `/admin/users?offset=${offset}&q=${encodeURIComponent(query.value.trim())}`,
    );
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    loading.value = false;
  }
}
async function toggle(user: User) {
  if (
    !window.confirm(
      `${user.enabled ? '停用' : '启用'}账号 ${user.email}？${user.enabled ? '该用户的现有登录会话会立即撤销。' : ''}`,
    )
  )
    return;
  busy.value = true;
  error.value = '';
  success.value = '';
  try {
    const result = await api<{ user: User }>(`/admin/users/${user.id}`, 'PATCH', {
      enabled: !user.enabled,
    });
    page.value.items = page.value.items.map((item) => (item.id === user.id ? result.user : item));
    success.value = `账号已${result.user.enabled ? '启用' : '停用'}。`;
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
onMounted(() => load());
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">账户与访问</span>
      <h1>用户管理</h1>
      <p>查找用户，查看套餐用量和分别受限的在线数量。</p>
    </div>
    <button class="button button-outline button-small" :disabled="loading || busy" @click="load()">
      <Icon name="refresh" :size="15" />刷新列表
    </button>
  </div>
  <p v-if="error" class="alert" role="alert">{{ error }}</p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        用户列表 <span class="count-label">共 {{ page.total }} 人</span>
      </h2>
      <form class="inline-form user-search" @submit.prevent="load(0)">
        <label class="sr-only" for="user-search">搜索用户</label
        ><input
          id="user-search"
          v-model="query"
          type="search"
          maxlength="254"
          placeholder="搜索邮箱或用户 ID"
        /><button class="button button-outline button-small" :disabled="loading">
          <Icon name="search" :size="15" />搜索
        </button>
      </form>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载用户…</div>
    <div v-else-if="!page.items.length && !error" class="empty-state">未找到匹配的用户。</div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>用户</th>
            <th>角色</th>
            <th>注册日期</th>
            <th>账号状态</th>
            <th>流量 / 有效期</th>
            <th>在线数量 / 套餐上限</th>
            <th class="align-right">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="user in page.items" :key="user.id">
            <td>
              <strong>{{ user.email }}</strong
              ><small class="record-id">ID {{ user.id }}</small>
            </td>
            <td>{{ user.role === 'admin' ? '管理员' : '普通用户' }}</td>
            <td>{{ formatDate(user.created_at) }}</td>
            <td>
              <span class="badge" :class="user.enabled ? '' : 'badge-neutral'">{{
                user.enabled ? '已启用' : '已停用'
              }}</span>
            </td>
            <td class="align-right">
              <template v-if="user.entitlement"
                ><strong
                  >{{ bytes(user.entitlement.remaining_bytes) }} /
                  {{ bytes(user.entitlement.quota_bytes) }}</strong
                ><small class="record-id"
                  >{{ entitlementStatus(user.entitlement.status) }} ·
                  {{ dateTime(user.entitlement.valid_until) }}</small
                ></template
              ><span v-else class="muted">—</span>
            </td>
            <td>
              VPN {{ user.connections?.vpn_sessions ?? 0 }} /
              {{
                user.entitlement?.status === 'no_subscription'
                  ? '—'
                  : (user.entitlement?.max_devices ?? '—')
              }}
              <small class="record-id"
                >Proxy IP {{ user.connections?.proxy_source_ips ?? 0 }} /
                {{ user.entitlement?.max_proxy_ips || '—' }}</small
              >
              <small class="record-id"
                >TCP {{ user.connections?.proxy_connections ?? 0 }} 条 · 设备
                {{ user.device_count ?? 0 }} 台</small
              >
            </td>
            <td class="align-right">
              <span v-if="user.role === 'admin'" class="muted">受保护</span
              ><button
                v-else
                class="text-button"
                :class="{ danger: user.enabled }"
                :disabled="busy"
                :aria-label="`${user.enabled ? '停用' : '启用'} ${user.email}`"
                @click="toggle(user)"
              >
                {{ user.enabled ? '停用' : '启用' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="pagination">
      <button
        class="button button-outline button-small"
        :disabled="loading || busy || page.offset === 0"
        @click="load(Math.max(0, page.offset - 50))"
      >
        上一页</button
      ><span
        >{{ page.total ? page.offset + 1 : 0 }}–{{ Math.min(page.offset + 50, page.total) }} /
        {{ page.total }}</span
      ><button
        class="button button-outline button-small"
        :disabled="loading || busy || page.offset + 50 >= page.total"
        @click="load(page.offset + 50)"
      >
        下一页
      </button>
    </div>
    <p class="panel-footnote">
      停用账户会撤销登录并阻止继续访问。管理员账户受保护；Proxy 来源 IP 数不代表物理设备数量。
    </p>
  </section>
</template>
