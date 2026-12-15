export interface User {
  id: string;
  email: string;
  role: 'user' | 'admin';
  enabled: boolean;
  created_at: number;
  entitlement?: Entitlement;
  device_count?: number;
  bound_device_count?: number;
  connections?: ConnectionCounts;
}

export interface Entitlement {
  status: 'no_subscription' | 'active' | 'allocated' | 'expired' | 'exhausted' | 'disabled';
  plan_name: string;
  quota_bytes: number;
  upload_bytes: number;
  download_bytes: number;
  used_bytes: number;
  remaining_bytes: number;
  reserved_bytes: number;
  unconfirmed_bytes: number;
  valid_until: number | null;
  max_devices: number;
  max_credentials: number;
  max_proxy_ips: number;
  rate_limit_kbps: number;
  epoch: string;
}

export interface Plan {
  id: string;
  name: string;
  description: string;
  price_minor: number;
  currency: 'CNY';
  quota_bytes: number;
  duration_days: number;
  max_devices: number;
  max_credentials: number;
  max_proxy_ips: number;
  rate_limit_kbps: number;
  enabled: boolean;
}

export interface Order {
  id: string;
  plan: Omit<Plan, 'max_proxy_ips'> & { max_proxy_ips?: number };
  status: 'pending_activation' | 'activated' | 'cancelled';
  payment_status: 'not_integrated';
  created_at: number;
  activated_at: number | null;
  user?: { id: string; email: string };
}

export interface OrderPage {
  items: Order[];
  total: number;
  offset: number;
  limit: number;
}

export interface Resource {
  id: string;
  name: string;
  created_at: number;
  status: 'pending_engine' | 'configured';
  username?: string;
  online_connections?: number;
  vpn?: { serial: string; expires_at: number; expired: boolean; online: boolean } | null;
}

export interface VpnConfig {
  device_id: string;
  public_key: string;
  address: string;
  server_public_key: string;
  endpoint: string;
  dns: string;
  allowed_ips: string;
  mtu: number;
}

export interface CreatedCredential extends Resource {
  username: string;
  secret: string;
}

export interface Health {
  status: 'ok';
  version: string;
  capabilities: { registration: boolean; vpn: boolean; proxy: boolean; billing?: boolean };
}

export interface RuntimeNodes {
  proxy: {
    online: boolean;
    endpoint: string | null;
    transport: 'loopback' | 'tls_tunnel' | null;
    protocols: string[];
    last_seen: number | null;
  };
  vpn: {
    online: boolean;
    endpoint: string | null;
    last_seen: number | null;
    protocol: 'openvpn' | 'wireguard';
  };
}

export interface ConnectionCounts {
  vpn_sessions: number;
  proxy_source_ips: number;
  proxy_connections: number;
}

export interface OpenVpnProfile {
  device_id: string;
  serial: string;
  certificate_pem: string;
  ca_certificate_pem: string;
  endpoint: string;
  protocol: 'udp' | 'tcp';
  dns: string;
  expires_at: number;
}

export interface DeviceBindingState {
  state: 'unbound' | 'bound' | 'revoking';
  generation: number;
  binding: {
    id: string;
    device_id: string;
    generation: number;
    label: string;
    platform: string;
    public_key_hash: string;
    assurance: 'registered-key-possession';
    hardware_attestation_verified: boolean;
  } | null;
  switch_id: string | null;
  approval_required: boolean;
  approval_revision: number;
  rebind_approval: {
    serial: string;
    generation: number;
    public_key_hash: string;
    expires_at: number;
    consumed: boolean;
  } | null;
}

export interface AdminOverview {
  users: number;
  active_subscriptions: number;
  pending_orders: number;
  enabled_plans: number;
  connections: ConnectionCounts;
  nodes: RuntimeNodes;
  recent_orders: Order[];
  updated_at: number;
}

export interface UserPage {
  items: User[];
  total: number;
  offset: number;
  limit: number;
}
