<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api, errorMessage } from '../lib/api';
import { session } from '../lib/session';
import type { Health } from '../lib/types';
import Icon from '../components/Icon.vue';

const route = useRoute();
const router = useRouter();
const registering = computed(() => route.path === '/register');
const email = ref('');
const password = ref('');
const busy = ref(false);
const error = ref(route.query.service ? '服务暂时不可用，请稍后重试。' : '');
const registrationOpen = ref(true);
watch(registering, () => {
  error.value = '';
  password.value = '';
});
onMounted(async () => {
  try {
    registrationOpen.value = (await api<Health>('/health')).capabilities.registration;
  } catch (cause) {
    error.value = errorMessage(cause);
  }
});
async function submit() {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  try {
    if (registering.value)
      await api('/auth/register', 'POST', { email: email.value, password: password.value });
    await session.login(email.value, password.value);
    password.value = '';
    const next = route.query.next;
    await router.push(
      typeof next === 'string' && /^\/(console|admin)(\/|$|\?)/.test(next)
        ? next
        : session.user.value?.role === 'admin'
          ? '/admin'
          : '/console',
    );
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="auth-page">
    <aside class="auth-story">
      <RouterLink class="brand" to="/"
        ><span class="brand-mark"><Icon name="shield" :size="20" /></span>maskproxy<span
          class="brand-dot"
          >.</span
        ></RouterLink
      >
      <div>
        <span class="eyebrow">连接与管理，简单有序</span>
        <h1>更简单的连接，<br />更清晰的管理。</h1>
        <p>独立的设备证书，统一的流量额度。<br />在一个控制台管理 VPN 与 Proxy。</p>
        <div class="auth-art">
          <Icon name="shield" :size="25" /><span>OpenVPN</span>
          <div></div>
          <Icon name="key" :size="25" /><span>Proxy</span>
        </div>
      </div>
      <small>MaskProxy · OpenVPN 与 Proxy 访问服务</small>
    </aside>
    <main id="main" class="auth-main">
      <div class="auth-form-wrap">
        <RouterLink class="back-link" to="/">返回官网</RouterLink
        ><span class="eyebrow">{{ registering ? '开始使用' : '欢迎回来' }}</span>
        <h2>{{ registering ? '创建你的账号' : '登录控制台' }}</h2>
        <p class="muted">
          {{ registering ? '使用一个账号，集中管理你的设备与凭证。' : '继续管理你的网络服务。' }}
        </p>
        <div v-if="registering && !registrationOpen" class="alert" role="alert">
          此实例暂未开放注册，请联系管理员。
        </div>
        <form @submit.prevent="submit">
          <label for="email">邮箱地址</label
          ><input
            id="email"
            v-model="email"
            type="email"
            autocomplete="username"
            maxlength="254"
            placeholder="请输入邮箱地址"
            required
            :disabled="busy"
          /><label for="password">密码</label
          ><input
            id="password"
            v-model="password"
            type="password"
            :autocomplete="registering ? 'new-password' : 'current-password'"
            minlength="12"
            maxlength="128"
            placeholder="至少 12 位字符"
            required
            :disabled="busy"
          />
          <p class="field-hint">密码需为 12–128 字节，建议使用密码管理器生成。</p>
          <p v-if="error" class="alert" role="alert">{{ error }}</p>
          <button class="button full-width" :disabled="busy || (registering && !registrationOpen)">
            {{ busy ? '正在处理…' : registering ? '创建账号并登录' : '登录' }}
          </button>
        </form>
        <p class="auth-switch">
          {{ registering ? '已有账号？' : '还没有账号？' }}
          <RouterLink :to="registering ? '/login' : '/register'">{{
            registering ? '登录' : '创建账号'
          }}</RouterLink>
        </p>
        <div class="auth-boundary">请妥善保存登录密码。如无法访问账户，请联系管理员。</div>
      </div>
    </main>
  </div>
</template>
