import hashlib
import secrets
import uuid

from django.contrib.auth.models import User
from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver

from apps.accounts.fields import EncryptedCharField


class UserProfile(models.Model):
    AI_PROVIDER_CHOICES = [
        ("groq", "Groq (LLama 3.3)"),
        ("gemini", "Google Gemini"),
        ("openai", "OpenAI"),
        ("anthropic", "Anthropic Claude"),
    ]

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    avatar = models.ImageField(upload_to="avatars/", blank=True, default="")
    github_access_token = EncryptedCharField(max_length=512, blank=True, default="")
    github_login = models.CharField(max_length=150, blank=True, default="")
    ai_provider = models.CharField(max_length=20, choices=AI_PROVIDER_CHOICES, default="groq")
    gemini_api_key = EncryptedCharField(max_length=512, blank=True, default="")
    openai_api_key = EncryptedCharField(max_length=512, blank=True, default="")
    anthropic_api_key = EncryptedCharField(max_length=512, blank=True, default="")
    bio = models.TextField(max_length=300, blank=True, default="")

    def __str__(self):
        return f"Profile({self.user.email})"


class APIKey(models.Model):
    """API key for public API / CLI access."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="api_keys")
    name = models.CharField(max_length=100)
    prefix = models.CharField(max_length=8, unique=True, db_index=True)
    key_hash = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"APIKey({self.prefix}… — {self.name})"

    @classmethod
    def generate(cls, user, name="Default"):
        """Create a new API key. Returns (instance, raw_key)."""
        raw_key = f"sk_{secrets.token_hex(24)}"
        prefix = raw_key[:8]
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        instance = cls.objects.create(
            user=user, name=name, prefix=prefix, key_hash=key_hash,
        )
        return instance, raw_key

    @classmethod
    def authenticate(cls, raw_key):
        """Look up an active key. Returns (user, api_key) or None."""
        if not raw_key or not raw_key.startswith("sk_"):
            return None
        prefix = raw_key[:8]
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        try:
            api_key = cls.objects.select_related("user").get(
                prefix=prefix, key_hash=key_hash, is_active=True,
            )
            return api_key.user, api_key
        except cls.DoesNotExist:
            return None


class Webhook(models.Model):
    """Webhook endpoint for scan event notifications."""
    EVENT_CHOICES = [
        ("scan.completed", "Scan Completed"),
        ("scan.failed", "Scan Failed"),
        ("finding.critical", "Critical Finding Detected"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="webhooks")
    url = models.URLField()
    events = models.JSONField(default=list, help_text="List of event types to subscribe to")
    secret = models.CharField(max_length=64, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Webhook({self.url})"

    def save(self, *args, **kwargs):
        if not self.secret:
            self.secret = secrets.token_hex(32)
        super().save(*args, **kwargs)


class GitHubAppInstallation(models.Model):
    """Tracks GitHub App installations linked to SecureScan users."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="github_installations")
    installation_id = models.IntegerField(unique=True, db_index=True)
    account_login = models.CharField(max_length=150)
    account_type = models.CharField(max_length=20, default="User")
    is_active = models.BooleanField(default=True)
    installed_at = models.DateTimeField(auto_now_add=True)
    suspended_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-installed_at"]

    def __str__(self):
        return f"GitHubApp({self.account_login}, installation={self.installation_id})"


@receiver(post_save, sender=User)
def create_user_profile(sender, instance, created, **kwargs):
    if created:
        UserProfile.objects.get_or_create(user=instance)
