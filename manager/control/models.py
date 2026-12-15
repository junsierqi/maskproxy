import secrets

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.db import models
from django.db.models import F, Q
from django.utils import timezone


def resource_id():
    return secrets.token_hex(16)


class UserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra):
        if not email:
            raise ValueError("Email is required")
        user = self.model(email=email.lower(), **extra)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra):
        extra.update(is_staff=True, is_superuser=True, is_active=True)
        return self.create_user(email, password, **extra)


class User(AbstractBaseUser, PermissionsMixin):
    email = models.EmailField(max_length=254, unique=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = []
    objects = UserManager()

    class Meta:
        ordering = ["id"]


class PortalSession(models.Model):
    token_hash = models.CharField(max_length=64, primary_key=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="portal_sessions")
    expires_at = models.DateTimeField(db_index=True)
    created_at = models.DateTimeField(default=timezone.now)


class Device(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="devices")
    name = models.CharField(max_length=80)
    created_at = models.DateTimeField(default=timezone.now)
    deleted_at = models.DateTimeField(null=True)
    auth_generation = models.PositiveBigIntegerField(default=0)

    class Meta:
        ordering = ["-created_at", "id"]


class ProxyCredential(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="credentials")
    name = models.CharField(max_length=80)
    username = models.CharField(max_length=64, unique=True)
    secret_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-created_at", "id"]


class Plan(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True, default="")
    price_minor = models.PositiveIntegerField()
    currency = models.CharField(max_length=3, default="CNY")
    quota_bytes = models.PositiveBigIntegerField()
    duration_days = models.PositiveIntegerField()
    max_devices = models.PositiveIntegerField(default=3)
    max_credentials = models.PositiveIntegerField(default=5)
    max_proxy_ips = models.PositiveIntegerField(default=3)
    rate_limit_kbps = models.PositiveIntegerField(default=10000)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["price_minor", "created_at", "id"]


class Order(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    user = models.ForeignKey(User, on_delete=models.PROTECT, related_name="orders")
    plan = models.ForeignKey(Plan, on_delete=models.PROTECT)
    request_id = models.CharField(max_length=36)
    snapshot = models.JSONField()
    status = models.CharField(max_length=24, default="pending_activation")
    payment_status = models.CharField(max_length=24, default="not_integrated")
    activated_by = models.ForeignKey(
        User, null=True, on_delete=models.SET_NULL, related_name="activated_orders"
    )
    created_at = models.DateTimeField(default=timezone.now)
    activated_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at", "id"]
        constraints = [
            models.UniqueConstraint(fields=["user", "request_id"], name="unique_order_request")
        ]


class AccountEntitlement(models.Model):
    rate_ready_at = models.DateTimeField(null=True)
    unconfirmed_bytes = models.PositiveBigIntegerField(default=0)
    user = models.OneToOneField(
        User, on_delete=models.PROTECT, primary_key=True, related_name="entitlement"
    )
    plan_name = models.CharField(max_length=100)
    epoch = models.CharField(max_length=32, default=resource_id)
    quota_bytes = models.PositiveBigIntegerField()
    upload_bytes = models.PositiveBigIntegerField(default=0)
    download_bytes = models.PositiveBigIntegerField(default=0)
    reserved_bytes = models.PositiveBigIntegerField(default=0)
    valid_until = models.DateTimeField()
    max_devices = models.PositiveIntegerField()
    max_credentials = models.PositiveIntegerField()
    max_proxy_ips = models.PositiveIntegerField(default=3)
    rate_limit_kbps = models.PositiveIntegerField()
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(
                    quota_bytes__gte=F("upload_bytes")
                    + F("download_bytes")
                    + F("unconfirmed_bytes")
                    + F("reserved_bytes")
                ),
                name="entitlement_budget_nonnegative",
            )
        ]


class UsageEvent(models.Model):
    unconfirmed_bytes = models.PositiveBigIntegerField(default=0)
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    user = models.ForeignKey(User, on_delete=models.PROTECT)
    event_id = models.CharField(max_length=80)
    epoch = models.CharField(max_length=32)
    protocol = models.CharField(max_length=8)
    upload_bytes = models.PositiveBigIntegerField()
    download_bytes = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "event_id"], name="unique_usage_event")
        ]


class VpnNode(models.Model):
    ready_at = models.DateTimeField(null=True)
    applied_request_id = models.CharField(max_length=32, blank=True, default="")
    id = models.CharField(max_length=32, primary_key=True, default="primary")
    instance_id = models.CharField(max_length=32)
    public_key = models.CharField(max_length=44)
    endpoint = models.CharField(max_length=300)
    server_address = models.CharField(max_length=32)
    dns = models.GenericIPAddressField(protocol="IPv4")
    updated_at = models.DateTimeField(default=timezone.now)


class ProxyNode(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default="primary")
    endpoint = models.CharField(max_length=300)
    transport = models.CharField(max_length=16)
    updated_at = models.DateTimeField(default=timezone.now)


class VpnPeer(models.Model):
    device = models.OneToOneField(Device, primary_key=True, on_delete=models.CASCADE)
    public_key = models.CharField(max_length=44, unique=True)
    address = models.GenericIPAddressField(protocol="IPv4", unique=True)


class OpenVpnCertificate(models.Model):
    serial = models.CharField(max_length=40, primary_key=True)
    device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="certificates")
    certificate_pem = models.TextField()
    public_key_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["device"],
                condition=Q(revoked_at__isnull=True),
                name="one_device_certificate",
            ),
            models.UniqueConstraint(
                fields=["public_key_hash"],
                condition=Q(revoked_at__isnull=True),
                name="one_device_certificate_key",
            ),
        ]


class OpenVpnNode(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default="primary")
    instance_id = models.CharField(max_length=32)
    fingerprint = models.CharField(max_length=64)
    endpoint = models.CharField(max_length=300)
    protocol = models.CharField(max_length=8, default="udp")
    server_address = models.CharField(max_length=32)
    dns = models.GenericIPAddressField(protocol="IPv4")
    updated_at = models.DateTimeField(default=timezone.now)
    ready_at = models.DateTimeField(null=True)
    applied_request_id = models.CharField(max_length=32, default="")


class OpenVpnPeer(models.Model):
    device = models.OneToOneField(Device, primary_key=True, on_delete=models.PROTECT)
    address = models.GenericIPAddressField(protocol="IPv4", unique=True)


class OpenVpnSession(models.Model):
    id = models.CharField(max_length=32, primary_key=True)
    node = models.ForeignKey(OpenVpnNode, on_delete=models.PROTECT)
    instance_id = models.CharField(max_length=32)
    client_id = models.PositiveBigIntegerField()
    certificate = models.ForeignKey(OpenVpnCertificate, on_delete=models.PROTECT)
    source_ip = models.GenericIPAddressField()
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)
    binding = models.ForeignKey("DeviceBinding", null=True, on_delete=models.PROTECT)
    auth_generation = models.PositiveBigIntegerField(default=0)
    disconnected_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["instance_id", "client_id"], name="openvpn_instance_client"
            )
        ]


class OpenVpnLease(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    node = models.ForeignKey(OpenVpnNode, on_delete=models.PROTECT)
    user = models.ForeignKey(User, on_delete=models.PROTECT)
    epoch = models.CharField(max_length=32)
    amount = models.PositiveIntegerField()
    upload_bytes = models.PositiveIntegerField(default=0)
    download_bytes = models.PositiveIntegerField(default=0)
    unconfirmed_bytes = models.PositiveIntegerField(default=0)
    state = models.CharField(max_length=16, default="active")
    expires_at = models.DateTimeField(db_index=True)


class OpenVpnSyncReceipt(models.Model):
    id = models.CharField(max_length=32, primary_key=True)
    instance_id = models.CharField(max_length=32)
    payload_hash = models.CharField(max_length=64)
    result = models.JSONField()
    created_at = models.DateTimeField(default=timezone.now, db_index=True)


class VpnLease(models.Model):
    unconfirmed_bytes = models.PositiveIntegerField(default=0)
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    node = models.ForeignKey(VpnNode, on_delete=models.PROTECT)
    user = models.ForeignKey(User, on_delete=models.PROTECT)
    epoch = models.CharField(max_length=32)
    amount = models.PositiveIntegerField()
    upload_bytes = models.PositiveIntegerField(default=0)
    download_bytes = models.PositiveIntegerField(default=0)
    state = models.CharField(max_length=16, default="active")
    expires_at = models.DateTimeField(db_index=True)


class VpnSyncReceipt(models.Model):
    instance_id = models.CharField(max_length=32, default="")
    id = models.CharField(max_length=32, primary_key=True)
    payload_hash = models.CharField(max_length=64)
    result = models.JSONField()
    created_at = models.DateTimeField(default=timezone.now, db_index=True)


class NodeReceipt(models.Model):
    event_id = models.CharField(max_length=64, primary_key=True)
    credential_id = models.CharField(max_length=32)
    direction = models.CharField(max_length=8)
    requested_bytes = models.PositiveIntegerField()
    result = models.JSONField()
    created_at = models.DateTimeField(default=timezone.now, db_index=True)


class ProxyConnection(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    credential = models.ForeignKey(ProxyCredential, on_delete=models.CASCADE)
    source_ip = models.GenericIPAddressField()
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)


class DeviceBinding(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="bindings")
    certificate = models.ForeignKey(OpenVpnCertificate, on_delete=models.PROTECT)
    generation = models.PositiveBigIntegerField()
    public_key_pem = models.TextField()
    public_key_hash = models.CharField(max_length=64)
    label = models.CharField(max_length=80)
    platform = models.CharField(max_length=16)
    # A client assertion for display, never remotely verified hardware identity.
    key_protection = models.CharField(max_length=32)
    created_at = models.DateTimeField(default=timezone.now)
    revoked_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["device"],
                condition=Q(revoked_at__isnull=True),
                name="one_active_device_binding",
            ),
            models.UniqueConstraint(
                fields=["public_key_hash"],
                condition=Q(revoked_at__isnull=True),
                name="one_active_device_binding_key",
            ),
        ]


class DeviceRebindApproval(models.Model):
    device = models.OneToOneField(Device, primary_key=True, on_delete=models.PROTECT)
    certificate = models.ForeignKey(OpenVpnCertificate, on_delete=models.PROTECT)
    generation = models.PositiveBigIntegerField()
    public_key_hash = models.CharField(max_length=64)
    revision = models.PositiveBigIntegerField()
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True)


class DeviceSwitch(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="switches")
    binding = models.ForeignKey(DeviceBinding, null=True, on_delete=models.PROTECT)
    generation = models.PositiveBigIntegerField()
    node_instance_id = models.CharField(max_length=32, default="")
    tunnel_address = models.GenericIPAddressField(protocol="IPv4", null=True)
    reason = models.CharField(max_length=32)
    requested_at = models.DateTimeField(default=timezone.now)
    completed_at = models.DateTimeField(null=True)
    policy_request_id = models.CharField(max_length=32, default="")

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["device"],
                condition=Q(completed_at__isnull=True),
                name="one_pending_device_switch",
            )
        ]


class DeviceProofReceipt(models.Model):
    # Public challenge nonce; one durable row prevents replay, not a bearer secret.
    id = models.CharField(max_length=32, primary_key=True)
    device = models.ForeignKey(Device, on_delete=models.PROTECT)
    certificate = models.ForeignKey(OpenVpnCertificate, on_delete=models.PROTECT)
    purpose = models.CharField(max_length=12)
    public_key_hash = models.CharField(max_length=64)
    generation = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)


class DeviceAuthTicket(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    binding = models.ForeignKey(DeviceBinding, on_delete=models.PROTECT, related_name="tickets")
    certificate = models.ForeignKey(OpenVpnCertificate, on_delete=models.PROTECT)
    generation = models.PositiveBigIntegerField()
    node_instance_id = models.CharField(max_length=32)
    secret_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True)
    used_session_id = models.CharField(max_length=32, default="")
    used_client_id = models.PositiveBigIntegerField(null=True)
    used_key_id = models.PositiveBigIntegerField(null=True)


class AuditEvent(models.Model):
    id = models.CharField(max_length=32, primary_key=True, default=resource_id)
    actor = models.ForeignKey(
        User, null=True, on_delete=models.SET_NULL, related_name="audit_actions"
    )
    subject = models.ForeignKey(
        User, null=True, on_delete=models.SET_NULL, related_name="audit_subjects"
    )
    action = models.CharField(max_length=64)
    object_id = models.CharField(max_length=80)
    details = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-created_at", "id"]
