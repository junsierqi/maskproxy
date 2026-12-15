<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';
import Icon from '../components/Icon.vue';
import DeviceBindingPanel from '../components/DeviceBindingPanel.vue';
import { api, errorMessage, formatDate } from '../lib/api';
import { session } from '../lib/session';
import type { OpenVpnProfile, Resource, RuntimeNodes } from '../lib/types';
import { generateDeviceRequest, openVpnConfiguration } from '../lib/vpn';

const items = ref<Resource[]>([]);
const nodes = ref<RuntimeNodes | null>(null);
const name = ref('');
const error = ref('');
const success = ref('');
const loading = ref(true);
const busy = ref(false);
const selected = ref<Resource | null>(null);
const clientConfig = ref('');
const showConfig = ref(false);
const bindingPanel = ref<InstanceType<typeof DeviceBindingPanel> | null>(null);
const limit = computed(() => session.user.value?.entitlement?.max_devices ?? 20);
const vpnOnline = computed(() => nodes.value?.vpn.online && nodes.value.vpn.protocol === 'openvpn');
const hasPackage = computed(() =>
  ['active', 'allocated'].includes(session.user.value?.entitlement?.status ?? ''),
);
function closeConfig() {
  selected.value = null;
  clientConfig.value = '';
  showConfig.value = false;
}
async function load() {
  loading.value = true;
  error.value = '';
  try {
    const [resources, runtime] = await Promise.all([
      api<{ items: Resource[] }>('/devices'),
      api<{ nodes: RuntimeNodes }>('/nodes'),
      session.refresh(),
    ]);
    items.value = resources.items;
    if (selected.value) {
      const current = resources.items.find((item) => item.id === selected.value?.id);
      if (!current || current.vpn?.serial !== selected.value.vpn?.serial) closeConfig();
      else selected.value = current;
    }
    nodes.value = runtime.nodes;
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
    const item = await api<Resource>('/devices', 'POST', { name: name.value.trim() });
    items.value.unshift(item);
    name.value = '';
    success.value = '设备已添加，可以生成独立的 OpenVPN 配置。';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
async function configure(item: Resource) {
  if (busy.value) return;
  closeConfig();
  selected.value = item;
  error.value = '';
  await nextTick();
  bindingPanel.value?.focus();
}
async function certificateRevoked() {
  closeConfig();
  success.value =
    '指定配置证书已注销，所有旧副本失效；已有连接撤权仍需确认。设备记录、套餐和用量保留。';
  await load();
}
async function generate() {
  if (!selected.value || busy.value) return;
  if (
    selected.value.vpn &&
    !window.confirm('生成新配置会撤销此设备的旧证书，旧配置将无法继续使用。继续？')
  )
    return;
  busy.value = true;
  error.value = '';
  clientConfig.value = '';
  showConfig.value = false;
  try {
    const request = await generateDeviceRequest();
    const profile = await api<OpenVpnProfile>('/devices/' + selected.value.id + '/openvpn', 'PUT', {
      csr: request.csr,
    });
    clientConfig.value = openVpnConfiguration(profile, request.privateKey);
    selected.value.status = 'configured';
    selected.value.vpn = {
      serial: profile.serial,
      expires_at: profile.expires_at,
      expired: false,
      online: false,
    };
    success.value = '配置已生成，请妥善保存；连接还需要设备注册工具的独立密钥证明。';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
function download() {
  if (!clientConfig.value || !selected.value) return;
  const url = URL.createObjectURL(
    new Blob([clientConfig.value], { type: 'application/x-openvpn-profile' }),
  );
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'maskproxy-' + selected.value.id.slice(0, 8) + '.ovpn';
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function remove(item: Resource) {
  if (busy.value) return;
  if (!window.confirm('删除设备“' + item.name + '”？对应 VPN 证书会被撤销，此操作无法恢复。'))
    return;
  busy.value = true;
  error.value = '';
  success.value = '';
  try {
    await api('/devices/' + item.id, 'DELETE');
    items.value = items.value.filter((entry) => entry.id !== item.id);
    if (selected.value?.id === item.id) closeConfig();
    success.value = '设备已删除，VPN 访问已撤销。';
  } catch (cause) {
    error.value = errorMessage(cause);
  } finally {
    busy.value = false;
  }
}
onMounted(load);
onUnmounted(closeConfig);
</script>

<template>
  <div class="page-heading">
    <div>
      <span class="eyebrow">加密隧道</span>
      <h1>VPN 设备</h1>
      <p>共享配置由独立设备密钥绑定；换机可自行解绑，配置证书、套餐和用量保留。</p>
    </div>
    <span class="badge" :class="{ 'badge-neutral': !vpnOnline }"
      ><span class="status-dot"></span>{{ vpnOnline ? '服务可连接' : '服务暂不可用' }}</span
    >
  </div>
  <div v-if="!hasPackage" class="notice">
    套餐尚未生效，可以预先登记设备。<RouterLink to="/console/plans">选择套餐</RouterLink
    >并开通后，再生成连接配置。
  </div>
  <p v-if="error" class="alert" role="alert">
    {{ error }} <button class="text-button" @click="load">重新加载</button>
  </p>
  <p v-if="success" class="success" role="status">{{ success }}</p>
  <DeviceBindingPanel
    v-if="selected"
    ref="bindingPanel"
    :key="selected.id + ':' + (selected.vpn?.serial ?? '')"
    :device="selected"
    :disabled="busy"
    @busy="busy = $event"
    @clear-secret="
      clientConfig = '';
      showConfig = false;
    "
    @revoked="certificateRevoked"
  />
  <section class="panel create-panel">
    <div>
      <h2>添加一台设备</h2>
      <p class="muted">为电脑、手机或其他设备取一个便于识别的名称。</p>
    </div>
    <form class="inline-form" @submit.prevent="create">
      <label class="sr-only" for="device-name">设备名称</label
      ><input
        id="device-name"
        v-model="name"
        maxlength="80"
        placeholder="例如：我的笔记本"
        required
        :disabled="busy"
      /><button class="button" :disabled="busy || loading || items.length >= limit">
        <Icon name="plus" :size="17" />{{ busy ? '处理中…' : '添加设备' }}
      </button>
    </form>
  </section>
  <section v-if="selected" class="secret-panel" aria-label="设备 OpenVPN 配置">
    <div class="panel-heading">
      <h2>配置 {{ selected.name }}</h2>
      <button
        class="icon-button"
        :disabled="busy"
        aria-label="关闭并清除本地密钥"
        @click="closeConfig"
      >
        <Icon name="close" :size="18" />
      </button>
    </div>
    <div class="config-steps">
      <span class="done"><b>1</b>登记设备</span
      ><span :class="{ done: !!clientConfig }"><b>2</b>生成配置</span
      ><span><b>3</b>导入客户端</span>
    </div>
    <template v-if="!clientConfig"
      ><p>
        配置私钥在当前浏览器生成，服务器只接收签名请求。下载文件可导入多台机器，但只有已登记的独立设备密钥能获授权；请妥善保护配置。
      </p>
      <button
        class="button button-small"
        :disabled="busy || !vpnOnline || !hasPackage"
        @click="generate"
      >
        <Icon name="shield" :size="16" />{{ busy ? '正在生成证书…' : '生成 OpenVPN 配置' }}
      </button>
      <p v-if="!vpnOnline" class="field-hint">VPN 节点尚未就绪，请稍后重试或联系管理员。</p>
      <p v-if="selected.vpn" class="field-hint">
        此设备已有证书，生成新配置将撤销旧证书。
      </p></template
    >
    <template v-else
      ><p>
        <strong>配置已就绪。</strong>连接还需设备注册工具的独立密钥证明；仅导入普通 OpenVPN
        客户端不能完成设备授权。
      </p>
      <div class="form-actions">
        <button class="button button-small" @click="download">
          <Icon name="download" :size="16" />下载 .ovpn 配置</button
        ><button class="text-button" @click="showConfig = !showConfig">
          {{ showConfig ? '隐藏配置内容' : '查看配置内容' }}
        </button>
      </div>
      <label v-if="showConfig" class="sr-only" for="vpn-configuration">OpenVPN 配置内容</label
      ><textarea
        v-if="showConfig"
        id="vpn-configuration"
        :value="clientConfig"
        rows="9"
        readonly
        spellcheck="false"
      ></textarea>
      <p class="field-hint">
        离开或关闭此区域后，本地私钥会清除。之后如需重新下载，请生成新配置；不要将配置分享给他人。
      </p></template
    >
  </section>
  <section class="panel">
    <div class="panel-heading">
      <h2>
        我的设备<span class="count-label">{{ items.length }} / {{ limit }}</span>
      </h2>
      <button class="text-button" :disabled="loading || busy" @click="load">刷新设备</button>
    </div>
    <div v-if="loading" class="empty-state" role="status">正在加载设备…</div>
    <div v-else-if="!items.length" class="empty-state">
      <span class="empty-icon"><Icon name="shield" :size="26" /></span>
      <h3>添加你的第一台设备</h3>
      <p>生成独立配置，让每台设备的访问都可单独管理。</p>
    </div>
    <div v-else class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>设备</th>
            <th>证书有效期</th>
            <th>连接状态</th>
            <th class="align-right">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in items" :key="item.id">
            <td>
              <strong>{{ item.name }}</strong
              ><small class="record-id">添加于 {{ formatDate(item.created_at) }}</small>
            </td>
            <td>
              <template v-if="item.vpn"
                ><span>{{ formatDate(item.vpn.expires_at) }}</span
                ><small class="record-id">{{
                  item.vpn.expired ? '证书已到期，请重新生成' : '独立设备证书'
                }}</small></template
              ><span v-else class="muted">尚未生成配置</span>
            </td>
            <td>
              <span class="badge" :class="{ 'badge-neutral': !item.vpn?.online }">{{
                item.vpn?.online ? '最近在线' : '未在线'
              }}</span>
            </td>
            <td class="align-right">
              <button
                class="text-button"
                :disabled="busy"
                :aria-label="'配置 ' + item.name"
                @click="configure(item)"
              >
                配置</button
              ><button
                class="text-button danger"
                :disabled="busy"
                :aria-label="'删除 ' + item.name"
                @click="remove(item)"
              >
                删除
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="panel-footnote">
      同一配置的设备绑定在离线时仍保留。配置证书可复制；设备密钥持有证明不等于已验证的物理防克隆。
    </p>
  </section>
  <section class="panel client-guide">
    <div class="panel-heading">
      <h2>如何连接</h2>
      <span class="muted">需要独立设备注册工具</span>
    </div>
    <div class="steps-grid">
      <article>
        <span class="step-number">01</span>
        <h3>生成并下载</h3>
        <p>选择设备，生成独立的 .ovpn 配置文件。</p>
      </article>
      <article>
        <span class="step-number">02</span>
        <h3>导入配置</h3>
        <p>在设备注册工具中导入固定配置并使用本机独立密钥登记。正式桌面工具仍在开发中。</p>
      </article>
      <article>
        <span class="step-number">03</span>
        <h3>换机确认</h3>
        <p>
          后续换机先解绑，等待撤权确认，再核对并批准目标设备指纹。单独导入普通客户端不能获得设备证明。
        </p>
      </article>
    </div>
  </section>
</template>
