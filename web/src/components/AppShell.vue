<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { session } from '../lib/session';
import { errorMessage } from '../lib/api';
import Icon from './Icon.vue';

const route = useRoute();
const router = useRouter();
const error = ref('');
const busy = ref(false);
const menuOpen = ref(false);
const admin = computed(() => route.path.startsWith('/admin'));
const links = computed(() =>
  admin.value
    ? [
        { to: '/admin', title: '运营总览', icon: 'grid' },
        { to: '/admin/users', title: '用户管理', icon: 'users' },
        { to: '/admin/plans', title: '套餐管理', icon: 'package' },
        { to: '/admin/orders', title: '订单管理', icon: 'receipt' },
        { to: '/admin/nodes', title: '节点状态', icon: 'server' },
      ]
    : [
        { to: '/console', title: '账户总览', icon: 'grid' },
        { to: '/console/devices', title: 'VPN 设备', icon: 'shield' },
        { to: '/console/credentials', title: 'Proxy 凭证', icon: 'key' },
        { to: '/console/plans', title: '套餐与配额', icon: 'package' },
        { to: '/console/orders', title: '我的订单', icon: 'receipt' },
      ],
);
const pageTitle = computed(
  () => links.value.find((item) => item.to === route.path)?.title ?? '控制台',
);
watch(
  () => route.fullPath,
  () => {
    menuOpen.value = false;
  },
);
async function logout() {
  busy.value = true;
  error.value = '';
  try {
    await session.logout();
    await router.push('/login');
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="app-layout">
    <header class="mobile-bar">
      <RouterLink to="/" class="brand"
        ><span class="brand-mark"><Icon name="shield" :size="20" /></span>maskproxy<span
          class="brand-dot"
          >.</span
        ></RouterLink
      >
      <button
        class="icon-button"
        :aria-expanded="menuOpen"
        aria-controls="workspace-navigation"
        :aria-label="menuOpen ? '收起导航' : '展开导航'"
        @click="menuOpen = !menuOpen"
      >
        <Icon :name="menuOpen ? 'close' : 'menu'" />
      </button>
    </header>
    <aside id="workspace-navigation" class="sidebar" :class="{ 'mobile-open': menuOpen }">
      <RouterLink to="/" class="brand desktop-brand"
        ><span class="brand-mark"><Icon name="shield" :size="20" /></span>maskproxy<span
          class="brand-dot"
          >.</span
        ></RouterLink
      >
      <span class="nav-caption">{{ admin ? '管理后台' : '个人服务' }}</span>
      <nav class="side-nav" :aria-label="admin ? '管理后台导航' : '用户控制台导航'">
        <RouterLink
          v-for="item in links"
          :key="item.to"
          :to="item.to"
          :class="{ selected: route.path === item.to }"
        >
          <Icon :name="item.icon" /><span>{{ item.title }}</span
          ><Icon class="nav-chevron" name="chevron" :size="15" />
        </RouterLink>
      </nav>
      <div v-if="session.user.value?.role === 'admin'" class="workspace-switch">
        <RouterLink :to="admin ? '/console' : '/admin'"
          ><Icon :name="admin ? 'shield' : 'users'" :size="18" />{{
            admin ? '返回用户控制台' : '进入管理后台'
          }}<Icon name="arrow" :size="16"
        /></RouterLink>
      </div>
      <div class="sidebar-spacer"></div>
      <div class="sidebar-support">
        <Icon name="globe" :size="18" />
        <div><strong>一个账户，两种连接</strong><span>VPN 与 Proxy 共享流量</span></div>
      </div>
      <div class="account-block">
        <div class="avatar">{{ session.user.value?.email.slice(0, 1).toUpperCase() }}</div>
        <div class="account-text">
          <strong>{{ session.user.value?.role === 'admin' ? '管理员' : '个人账户' }}</strong
          ><span :title="session.user.value?.email">{{ session.user.value?.email }}</span>
        </div>
        <button
          class="icon-button logout-button"
          :disabled="busy"
          aria-label="退出登录"
          @click="logout"
        >
          <Icon name="logout" :size="18" />
        </button>
      </div>
      <p v-if="error" class="sidebar-error" role="alert">{{ error }}</p>
    </aside>
    <div class="app-content">
      <header class="app-topbar">
        <div class="breadcrumb">
          <span>{{ admin ? '管理后台' : '个人控制台' }}</span
          ><Icon name="chevron" :size="14" /><strong>{{ pageTitle }}</strong>
        </div>
        <RouterLink to="/" class="topbar-link"><Icon name="globe" :size="16" />返回官网</RouterLink>
      </header>
      <main id="main" class="main-content"><RouterView /></main>
      <footer class="app-footer">
        <span>MaskProxy · 连接与访问管理</span><span>OpenVPN &amp; Proxy</span>
      </footer>
    </div>
  </div>
</template>
