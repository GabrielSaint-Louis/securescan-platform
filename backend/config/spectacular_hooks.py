"""drf-spectacular preprocessing hooks for automatic tag assignment."""


def custom_preprocessing_hook(endpoints):
    """Auto-tag endpoints based on URL path patterns."""
    tagged = []
    for path, path_regex, method, callback in endpoints:
        # Skip schema endpoint itself
        if path.startswith("/api/schema"):
            continue

        # Auto-assign tags based on path
        if "/accounts/api-keys/" in path:
            callback.cls.kwargs = getattr(callback.cls, "kwargs", {})
            tag = "API Keys"
        elif "/accounts/webhooks/" in path:
            tag = "Webhooks"
        elif "/accounts/" in path:
            tag = "Auth"
        elif "/findings/" in path and "/fix" in path:
            tag = "AI Fix"
        elif "/findings/" in path and "/poc" in path:
            tag = "AI Fix"
        elif "/findings/" in path and "/apply" in path:
            tag = "AI Fix"
        elif "/fix-all-pr/" in path:
            tag = "AI Fix"
        elif "/chat/" in path:
            tag = "AI Fix"
        elif "/findings/" in path:
            tag = "Findings"
        elif "/report/" in path:
            tag = "Reports"
        elif "/badge/" in path:
            tag = "Reports"
        elif "/stats/" in path or "/owasp-chart/" in path or "/top-files/" in path or "/health/" in path:
            tag = "Dashboard"
        elif "/scans/" in path:
            tag = "Scans"
        else:
            tag = "Other"

        # Inject tag into the callback if not already set via @extend_schema
        if not hasattr(callback, "_spectacular_tags"):
            callback._spectacular_tags = [tag]

        tagged.append((path, path_regex, method, callback))
    return tagged
