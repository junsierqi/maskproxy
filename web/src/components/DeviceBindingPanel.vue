<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, errorMessage } from '../lib/api';
import type { DeviceBindingState, Resource } from '../lib/types';

const props = defineProps<{ device: Resource; disabled: boolean }>();
const emit = defineEmits<{ busy: [value: boolean]; clearSecret: []; revoked: [] }>();
const state = ref<DeviceBindingState | null>(null);
const loading = ref(false);
const writing = ref(false);
const error = ref('');
const notice = ref('');
const target = ref('');
const heading = ref<HTMLElement | null>(null);
defineExpose({ focus: () => heading.value?.focus() });
const pollExpired = ref(false);
let timer: ReturnType<typeof setTimeout> | undefined;
let epoch = 0;
let mounted = true;
let pollUntil = 0;
let readController: AbortController | undefined;
const approvalAllowed = computed(
  () =>
    state.value?.state === 'unbound' &&
    state.value.approval_required &&
    Number.isSafeInteger(state.value.generation) &&
    Number.isSafeInteger(state.value.approval_revision) &&
    !!props.device.vpn &&
    !props.device.vpn.expired,
);
function stopTimer() {
  clearTimeout(timer);
  timer = undefined;
  readController?.abort();
  readController = undefined;
}
function schedule() {
  stopTimer();
  if (!mounted || state.value?.state !== 'revoking') return;
  if (performance.now() >= pollUntil) {
    pollExpired.value = true;
    return;
  }
  timer = setTimeout(() => void refresh(false), Math.min(1000, pollUntil - performance.now()));
}
async function refresh(reset = true) {
  stopTimer();
  if (writing.value) return;
  if (reset) {
    pollUntil = performance.now() + 30_000;
    pollExpired.value = false;
  }
  if (!reset && performance.now() >= pollUntil) {
    pollExpired.value = true;
    return;
  }
  const requestEpoch = ++epoch;
  const id = props.device.id;
  loading.value = true;
  error.value = '';
  try {
    readController = new AbortController();
    const deadline = AbortSignal.timeout(Math.max(1, Math.ceil(pollUntil - performance.now())));
    const result = await api<DeviceBindingState>(
      '/devices/' + id + '/binding',
      'GET',
      undefined,
      AbortSignal.any([readController.signal, deadline]),
    );
    if (!mounted || requestEpoch !== epoch || id !== props.device.id) return;
    state.value = result;
    schedule();
  } catch (cause) {
    if (!mounted || requestEpoch !== epoch) return;
    if (state.value?.state === 'revoking' && performance.now() >= pollUntil) {
      pollExpired.value = true;
      return;
    }
    state.value = null;
    error.value = errorMessage(cause);
  } finally {
    if (mounted && requestEpoch === epoch) loading.value = false;
  }
}
async function mutate(operation: 'unbind' | 'approve' | 'revoke') {
  if (writing.value || props.disabled) return;
  const snapshot = state.value;
  const serial = props.device.vpn?.serial;
  if (operation !== 'revoke' && (!snapshot || loading.value)) return;
  let path = '/devices/' + props.device.id;
  let data: object;
  let confirmation: string;
  if (operation === 'unbind') {
    if (!snapshot?.binding || snapshot.state !== 'bound') return;
    path += '/binding/unbind';
    data = { binding_id: snapshot.binding.id };
    confirmation =
      '解绑“' +
      snapshot.binding.label +
      '”？共享配置证书、套餐和用量会保留。旧连接撤权确认完成前，不能绑定其他设备。';
  } else if (operation === 'approve') {
    if (!approvalAllowed.value || !snapshot || !serial || !/^[a-f0-9]{64}$/.test(target.value))
      return;
    path += '/binding/approve';
    data = {
      serial,
      generation: snapshot.generation,
      approval_revision: snapshot.approval_revision,
      public_key_hash: target.value,
    };
    confirmation =
      '请与目标设备注册工具逐字核对指纹：\n' +
      target.value +
      '\n\n只批准这把密钥，十分钟内可登记一次。确认？';
  } else {
    if (!serial) return;
    path += '/openvpn/revoke';
    data = { serial };
    confirmation =
      '注销这份配置证书？所有旧副本和设备授权将失效，已有连接进入撤权确认。此操作不能恢复；正常换机请使用“解绑设备”。';
  }
  if (!window.confirm(confirmation)) return;
  stopTimer();
  const requestEpoch = ++epoch;
  writing.value = true;
  loading.value = false;
  error.value = '';
  notice.value = '';
  emit('busy', true);
  if (operation === 'revoke') emit('clearSecret');
  try {
    const result = await api<DeviceBindingState>(path, 'POST', data);
    if (!mounted || requestEpoch !== epoch) return;
    state.value = result;
    pollUntil = performance.now() + 30_000;
    pollExpired.value = false;
    if (operation === 'revoke') {
      emit('revoked');
    } else if (operation === 'approve') {
      target.value = '';
      notice.value =
        '目标密钥已批准；请在目标设备上明确登记。此批准不会自动连接，也不会延长已有批准的期限。';
    } else {
      notice.value =
        result.state === 'revoking'
          ? '解绑已提交，正在确认旧连接撤权；共享配置证书和用量保留。'
          : '请求已处理，请核对当前设备绑定状态。';
    }
    schedule();
  } catch (cause) {
    if (!mounted || requestEpoch !== epoch) return;
    state.value = null;
    error.value = errorMessage(cause) + ' 请刷新状态后再决定下一步，操作不会自动重试。';
  } finally {
    writing.value = false;
    emit('busy', false);
  }
}
watch(
  () => [props.device.id, props.device.vpn?.serial],
  () => {
    ++epoch;
    state.value = null;
    target.value = '';
    notice.value = '';
    pollExpired.value = false;
    void refresh();
  },
  { immediate: true },
);
onUnmounted(() => {
  mounted = false;
  ++epoch;
  stopTimer();
});
</script>

<template>
  <section class="binding-panel" aria-label="设备绑定与换机">
    <div class="panel-heading">
      <h2 ref="heading" tabindex="-1">设备绑定与换机</h2>
      <button class="text-button" :disabled="loading || writing || disabled" @click="refresh()">
        刷新绑定状态
      </button>
    </div>
    <p>
      <strong>配置：{{ device.name }}</strong>
    </p>
    <p v-if="error" class="alert" role="alert">{{ error }}</p>
    <p v-if="notice" class="success" role="status">{{ notice }}</p>
    <p v-if="loading && !state" role="status">正在读取绑定状态…</p>
    <template v-if="state">
      <template v-if="state.state === 'bound' && state.binding">
        <p role="status"><strong>已绑定，离线也保留名额</strong></p>
        <p>注册设备：{{ state.binding.label }} · {{ state.binding.platform }}</p>
        <p>
          设备密钥指纹：<code class="fingerprint">{{ state.binding.public_key_hash }}</code>
        </p>
        <p class="field-hint">
          此状态证明已登记密钥的持有授权，不代表服务器验证了物理硬件或防克隆能力。
        </p>
        <button
          class="button button-small"
          :disabled="loading || writing || disabled"
          @click="mutate('unbind')"
        >
          解绑设备
        </button>
      </template>
      <template v-else-if="state.state === 'revoking'">
        <p role="status"><strong>正在确认旧连接撤权</strong></p>
        <p>此时不能批准或登记新设备。断开确认完成后才会释放绑定。</p>
        <p v-if="pollExpired" role="status">
          自动刷新已结束，撤权仍待确认。请手动刷新；等待超时不会跳过确认。
        </p>
      </template>
      <template v-else>
        <p role="status"><strong>当前没有设备绑定</strong></p>
        <p v-if="!state.approval_required">
          首次使用需要设备注册工具的独立密钥证明；首个有效登记会占用绑定。
        </p>
        <template v-else>
          <p>换机需由你确认目标设备的密钥指纹。原设备不能仅凭旧配置自动取回名额。</p>
          <p v-if="state.rebind_approval && !state.rebind_approval.consumed">
            最近批准的目标：<code class="fingerprint">{{
              state.rebind_approval.public_key_hash
            }}</code>
            <span class="approval-time"
              >有效期至
              {{
                new Date(state.rebind_approval.expires_at * 1000).toLocaleString('zh-CN')
              }}；登记时仍会重新校验。</span
            >
          </p>
          <form v-if="approvalAllowed" @submit.prevent="mutate('approve')">
            <label :for="'target-key-' + device.id">目标设备密钥指纹</label>
            <input
              :id="'target-key-' + device.id"
              v-model="target"
              class="fingerprint"
              required
              minlength="64"
              maxlength="64"
              pattern="[a-f0-9]{64}"
              autocomplete="off"
              :spellcheck="false"
              :disabled="loading || writing || disabled"
              aria-describedby="target-key-help"
            />
            <p id="target-key-help" class="field-hint">
              输入目标设备注册工具显示的完整 64 位小写十六进制指纹，确认前请在目标设备上逐字核对。
            </p>
            <button
              class="button button-small"
              :disabled="loading || writing || disabled || !/^[a-f0-9]{64}$/.test(target)"
            >
              确认目标设备
            </button>
          </form>
          <p v-else class="field-hint">
            需要当前有效配置证书及可验证的授权版本才能批准；请刷新或检查配置。
          </p>
        </template>
      </template>
    </template>
    <div class="revoke-control">
      <p>怀疑配置泄露？注销证书会使旧配置的所有副本失效。普通换机只需解绑，保留共享配置。</p>
      <button
        v-if="device.vpn"
        class="text-button danger"
        :disabled="writing || disabled"
        @click="mutate('revoke')"
      >
        注销配置证书
      </button>
      <p v-else class="field-hint">当前没有可用的配置证书。</p>
    </div>
  </section>
</template>

<style scoped>
.binding-panel {
  margin: 0 0 22px;
  padding: 22px;
  border: 1px solid #d7deea;
  border-radius: 11px;
  min-width: 0;
}
.fingerprint {
  font-family: monospace;
  overflow-wrap: anywhere;
  word-break: break-all;
}
code.fingerprint,
.approval-time {
  display: block;
  margin-top: 6px;
}
.revoke-control {
  border-top: 1px solid #d7deea;
  margin-top: 22px;
  padding-top: 14px;
}
</style>
