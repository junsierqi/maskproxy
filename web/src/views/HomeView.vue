<script setup lang="ts">
import Icon from '../components/Icon.vue';
</script>

<template>
  <div class="public-page">
    <header class="public-header">
      <RouterLink class="brand" to="/"
        ><span class="brand-mark"><Icon name="shield" :size="20" /></span>maskproxy<span
          class="brand-dot"
          >.</span
        ></RouterLink
      >
      <nav aria-label="官网导航" class="public-nav">
        <a href="#services">服务介绍</a><a href="#getting-started">使用方式</a
        ><a href="#questions">常见问题</a
        ><RouterLink class="button button-small button-outline" to="/login">登录控制台</RouterLink>
      </nav>
    </header>
    <main id="main">
      <section class="hero">
        <div class="hero-copy">
          <span class="hero-kicker"
            ><span class="status-dot"></span>OpenVPN 与 Proxy，统一管理</span
          >
          <h1>连接你的世界，<br /><span>管理每一份流量。</span></h1>
          <p>
            一个账户，按需使用 VPN 或代理。<br />套餐、设备、访问凭证与用量，都在一个清晰的控制台。
          </p>
          <div class="hero-actions">
            <RouterLink class="button" to="/register"
              >创建账户<Icon name="arrow" :size="18" /></RouterLink
            ><RouterLink class="button button-outline" to="/login">进入控制台</RouterLink>
          </div>
          <div class="hero-points">
            <span><Icon name="check" :size="16" />独立设备证书</span
            ><span><Icon name="check" :size="16" />共享流量额度</span
            ><span><Icon name="check" :size="16" />标准 OpenVPN 协议</span>
          </div>
        </div>
        <div class="hero-orbit" aria-hidden="true">
          <div class="orbit-circle orbit-circle-outer"></div>
          <div class="orbit-circle orbit-circle-inner"></div>
          <div class="orbit-globe"><Icon name="globe" :size="170" /></div>
          <div class="orbit-tag orbit-tag-vpn">
            <span class="orbit-icon"><Icon name="shield" :size="24" /></span>
            <div><strong>OpenVPN</strong><span>设备证书 · 加密隧道</span></div>
          </div>
          <div class="orbit-tag orbit-tag-proxy">
            <span class="orbit-icon"><Icon name="key" :size="24" /></span>
            <div><strong>Proxy</strong><span>HTTP CONNECT · SOCKS5</span></div>
          </div>
          <div class="orbit-bottom">
            <Icon name="link" :size="16" /><span>一个账户 · 两种连接方式</span>
          </div>
        </div>
      </section>
      <section id="services" class="public-section">
        <div class="section-intro">
          <span class="eyebrow">为日常使用设计</span>
          <h2>连接方式不同，管理同样简单。</h2>
          <p>选择适合应用的接入方式，流量统一计入账户额度。</p>
        </div>
        <div class="feature-grid">
          <article>
            <span class="feature-icon"><Icon name="shield" :size="25" /></span>
            <h3>OpenVPN 连接</h3>
            <p>
              标准 OpenVPN
              引擎配合设备注册工具使用，单独导入配置不能获得设备授权。换机可在账号内解绑，配置泄露时另行注销证书。
            </p>
            <span class="feature-caption">正式桌面注册工具仍在开发中</span>
          </article>
          <article>
            <span class="feature-icon"><Icon name="key" :size="25" /></span>
            <h3>按应用使用 Proxy</h3>
            <p>为浏览器或应用创建独立凭证。支持 HTTP CONNECT 和 SOCKS5 TCP，需要时可单独撤销。</p>
            <span class="feature-caption">适合支持代理设置的应用</span>
          </article>
          <article>
            <span class="feature-icon"><Icon name="activity" :size="25" /></span>
            <h3>用量清晰可见</h3>
            <p>查看剩余流量、有效期和在线数量。上下行计入同一额度，耗尽后停止转发，续费后恢复。</p>
            <span class="feature-caption">VPN 与 Proxy 共用流量额度</span>
          </article>
        </div>
      </section>
      <section id="getting-started" class="public-section getting-started">
        <div class="section-intro">
          <span class="eyebrow">开始使用</span>
          <h2>确认工具，再配置账号。</h2>
        </div>
        <div class="steps-grid">
          <article>
            <span class="step-number">01</span>
            <h3>创建账户，选择套餐</h3>
            <p>查看流量、有效期及连接限制，提交适合自己的开通申请。</p>
          </article>
          <article>
            <span class="step-number">02</span>
            <h3>确认开通，配置访问</h3>
            <p>管理员确认开通后，添加 VPN 设备，或创建 Proxy 凭证。</p>
          </article>
          <article>
            <span class="step-number">03</span>
            <h3>确认工具，再连接</h3>
            <p>
              VPN 连接还需独立设备密钥证明；正式桌面工具尚在开发。Proxy 可使用支持相应协议的应用。
            </p>
          </article>
        </div>
      </section>
      <section id="questions" class="public-section faq-section">
        <div class="section-intro">
          <span class="eyebrow">常见问题</span>
          <h2>使用前，你可能想了解。</h2>
        </div>
        <div class="faq-list">
          <details>
            <summary>VPN 和 Proxy 可以同时使用吗？</summary>
            <p>
              可以。使用同一账户的套餐额度，上传和下载都会计费。VPN 设备与 Proxy 在线来源 IP
              分别限制，具体上限以所选套餐为准。
            </p>
          </details>
          <details>
            <summary>需要专用客户端吗？</summary>
            <p>
              VPN 使用标准 OpenVPN
              引擎，但还需要设备注册工具提供独立密钥证明；单独导入普通客户端不能连接。正式桌面工具仍在开发中。Proxy
              可使用支持 HTTP CONNECT 或 SOCKS5 的应用，远程入口还需相应的 TLS 接入方式。
            </p>
          </details>
          <details>
            <summary>Proxy 的在线 IP 数等于设备数吗？</summary>
            <p>
              不等于。同一网络下多台设备可能共用一个公网
              IP，同一电脑的多个浏览器通常也共用一个来源。套餐明确按在线来源 IP
              计数，不保证物理设备身份。
            </p>
          </details>
          <details>
            <summary>套餐如何生效，流量如何续用？</summary>
            <p>
              提交开通申请后，由管理员确认生效。有效期内续费追加额度和时长；额度耗尽时停止转发。到期后重新开通开始新周期，不自动按自然月重置。
            </p>
          </details>
        </div>
      </section>
      <section class="public-cta">
        <div>
          <h2>让每一次连接，都清楚可控。</h2>
          <p>从一个账户开始，管理你的 VPN 与代理访问。</p>
        </div>
        <RouterLink class="button button-white" to="/register"
          >创建我的账户<Icon name="arrow" :size="18"
        /></RouterLink>
      </section>
    </main>
    <footer class="public-footer">
      <RouterLink class="brand" to="/">maskproxy<span class="brand-dot">.</span></RouterLink
      ><span>OpenVPN 与 Proxy 访问服务</span
      ><RouterLink to="/login">登录控制台<Icon name="arrow" :size="15" /></RouterLink>
    </footer>
  </div>
</template>
