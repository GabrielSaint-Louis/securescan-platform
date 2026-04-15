"""Infrastructure-as-Code scanner for Docker, Kubernetes, and Terraform misconfigurations.

Pure Python pattern-based detection — no external tools required.
"""

import logging
import os
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# Directories to skip during scanning
_SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv", "vendor", "dist", "build"}


def _should_skip(path: Path) -> bool:
    """Return True if path is inside a directory we should skip."""
    return any(part in _SKIP_DIRS for part in path.parts)


def _rel_path(filepath: str, workspace: str) -> str:
    """Make path relative to workspace for cleaner display."""
    try:
        return str(Path(filepath).relative_to(workspace))
    except ValueError:
        return filepath


def _make_finding(
    rule_id: str,
    file_path: str,
    line_start: int,
    code_snippet: str,
    severity: str,
    title: str,
    description: str,
) -> dict:
    """Build a finding dict matching the Finding model format."""
    return {
        "tool": "infra_scanner",
        "rule_id": rule_id,
        "file_path": file_path,
        "line_start": line_start,
        "line_end": line_start,
        "code_snippet": code_snippet[:2000],
        "severity": severity,
        "title": title,
        "description": description,
    }


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_infra_scan(workspace: str) -> list[dict]:
    """Scan workspace for IaC misconfigurations. Returns list of finding dicts."""
    findings = []
    findings.extend(_scan_dockerfiles(workspace))
    findings.extend(_scan_docker_compose(workspace))
    findings.extend(_scan_kubernetes(workspace))
    findings.extend(_scan_terraform(workspace))
    return findings


# ---------------------------------------------------------------------------
# Dockerfile checks
# ---------------------------------------------------------------------------

_ENV_SECRET_RE = re.compile(
    r"^\s*ENV\s+\w*(PASSWORD|SECRET|KEY|TOKEN|PRIVATE|CREDENTIAL)\w*\s*=\s*\S+",
    re.IGNORECASE,
)

_FROM_RE = re.compile(r"^\s*FROM\s+(\S+)", re.IGNORECASE)
_USER_RE = re.compile(r"^\s*USER\s+", re.IGNORECASE)
_HEALTHCHECK_RE = re.compile(r"^\s*HEALTHCHECK\s+", re.IGNORECASE)
_COPY_WILDCARD_RE = re.compile(r"^\s*COPY\s+\.\s+\.", re.IGNORECASE)
_ADD_WILDCARD_RE = re.compile(r"^\s*ADD\s+\.\s+\.", re.IGNORECASE)
_ADD_RE = re.compile(r"^\s*ADD\s+", re.IGNORECASE)
_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(\d+)", re.IGNORECASE)


def _scan_dockerfiles(workspace: str) -> list[dict]:
    """Scan Dockerfile* for common misconfigurations."""
    findings = []
    ws = Path(workspace)

    dockerfiles = [
        p for p in ws.rglob("Dockerfile*")
        if p.is_file() and not _should_skip(p)
    ]

    for dockerfile in dockerfiles:
        try:
            content = dockerfile.read_text(errors="replace")
        except Exception:
            continue

        lines = content.splitlines()
        rel = _rel_path(str(dockerfile), workspace)

        has_user = False
        has_healthcheck = False

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Skip comments and empty lines
            if not stripped or stripped.startswith("#"):
                continue

            # Check USER instruction
            if _USER_RE.match(stripped):
                has_user = True

            # Check HEALTHCHECK instruction
            if _HEALTHCHECK_RE.match(stripped):
                has_healthcheck = True

            # Check FROM with latest tag or no tag
            from_match = _FROM_RE.match(stripped)
            if from_match:
                image = from_match.group(1)
                # Skip scratch and build stages with AS
                if image.lower() not in ("scratch",):
                    if ":" not in image or image.endswith(":latest"):
                        findings.append(_make_finding(
                            rule_id="INFRA-DOCKER-002",
                            file_path=rel,
                            line_start=i,
                            code_snippet=stripped,
                            severity="medium",
                            title="Docker image using latest tag",
                            description=(
                                f"Image '{image}' uses the 'latest' tag or no tag at all. "
                                "This makes builds non-reproducible and may pull unexpected versions. "
                                "Pin to a specific version tag (e.g., 'python:3.12-slim')."
                            ),
                        ))

            # Check COPY . . or ADD . .
            if _COPY_WILDCARD_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-DOCKER-003",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="medium",
                    title="COPY with wildcard may leak secrets",
                    description=(
                        "Using 'COPY . .' copies the entire build context into the image, "
                        "which may include .env files, credentials, or other secrets. "
                        "Use a .dockerignore file and copy only specific files needed."
                    ),
                ))

            if _ADD_WILDCARD_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-DOCKER-003",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="medium",
                    title="ADD with wildcard may leak secrets",
                    description=(
                        "Using 'ADD . .' copies the entire build context into the image, "
                        "which may include .env files, credentials, or other secrets. "
                        "Use COPY with specific files and a .dockerignore file instead."
                    ),
                ))

            # Check exposed secrets in ENV (skip variable references like $VAR or ${VAR})
            if _ENV_SECRET_RE.match(stripped) and not re.search(r"\$\{?\w+\}?", stripped.split("=", 1)[-1] if "=" in stripped else ""):
                findings.append(_make_finding(
                    rule_id="INFRA-DOCKER-004",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="critical",
                    title="Secret exposed in Dockerfile ENV",
                    description=(
                        "A secret value (password, key, or token) is hardcoded in an ENV instruction. "
                        "Secrets in Dockerfiles are baked into the image layer and visible to anyone "
                        "who can pull the image. Use build-time secrets (--mount=type=secret) or "
                        "runtime environment variables instead."
                    ),
                ))

            # Check ADD instead of COPY (non-wildcard)
            if _ADD_RE.match(stripped) and not _ADD_WILDCARD_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-DOCKER-005",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="low",
                    title="Using ADD instead of COPY",
                    description=(
                        "ADD can fetch remote URLs and auto-extract archives, which introduces "
                        "unexpected behavior. Use COPY for simple file copying and only use ADD "
                        "when you specifically need its extra features."
                    ),
                ))

            # Check privileged ports
            expose_match = _EXPOSE_RE.match(stripped)
            if expose_match:
                port = int(expose_match.group(1))
                if port < 1024:
                    findings.append(_make_finding(
                        rule_id="INFRA-DOCKER-007",
                        file_path=rel,
                        line_start=i,
                        code_snippet=stripped,
                        severity="info",
                        title="Container exposes privileged port",
                        description=(
                            f"Port {port} is a privileged port (below 1024). Containers binding "
                            "to privileged ports may need elevated capabilities. Consider using "
                            "a non-privileged port (>= 1024) and mapping it externally."
                        ),
                    ))

        # File-level checks (after scanning all lines)
        if not has_user:
            findings.append(_make_finding(
                rule_id="INFRA-DOCKER-001",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="high",
                title="Container running as root",
                description=(
                    "No USER instruction found in the Dockerfile. The container will run as root, "
                    "which increases the impact of a container escape vulnerability. "
                    "Add a USER instruction to run the container as a non-root user."
                ),
            ))

        if not has_healthcheck:
            findings.append(_make_finding(
                rule_id="INFRA-DOCKER-006",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="low",
                title="No HEALTHCHECK instruction",
                description=(
                    "No HEALTHCHECK instruction found in the Dockerfile. Without a health check, "
                    "Docker and orchestrators cannot detect if the application inside the container "
                    "is healthy. Add a HEALTHCHECK instruction."
                ),
            ))

    return findings


# ---------------------------------------------------------------------------
# docker-compose checks
# ---------------------------------------------------------------------------

_PRIVILEGED_RE = re.compile(r"^\s*privileged\s*:\s*true", re.IGNORECASE)
_HOST_NETWORK_RE = re.compile(r"^\s*network_mode\s*:\s*[\"']?host[\"']?", re.IGNORECASE)
_COMPOSE_SECRET_RE = re.compile(
    r"^\s*-?\s*\w*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL)\w*\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_PORTS_RE = re.compile(r"^\s*-\s*[\"']?(\d+:\d+)[\"']?", re.IGNORECASE)
_RESOURCE_LIMITS_RE = re.compile(r"^\s*limits\s*:", re.IGNORECASE)


def _scan_docker_compose(workspace: str) -> list[dict]:
    """Scan docker-compose*.yml and compose*.yml for misconfigurations."""
    findings = []
    ws = Path(workspace)

    compose_files = []
    for pattern in ("docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml"):
        compose_files.extend(
            p for p in ws.rglob(pattern)
            if p.is_file() and not _should_skip(p)
        )

    for compose_file in compose_files:
        try:
            content = compose_file.read_text(errors="replace")
        except Exception:
            continue

        lines = content.splitlines()
        rel = _rel_path(str(compose_file), workspace)

        has_resource_limits = False
        in_environment = False

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            if not stripped or stripped.startswith("#"):
                in_environment = False if not stripped else in_environment
                continue

            # Track resource limits
            if _RESOURCE_LIMITS_RE.match(stripped):
                has_resource_limits = True

            # Track environment section
            if stripped.startswith("environment"):
                in_environment = True
                continue

            # Check privileged mode
            if _PRIVILEGED_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-COMPOSE-001",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="critical",
                    title="Container running in privileged mode",
                    description=(
                        "The container is configured with 'privileged: true', granting it full "
                        "access to the host system. This effectively disables container isolation "
                        "and is a critical security risk. Remove the privileged flag or use "
                        "specific capabilities instead."
                    ),
                ))

            # Check host network
            if _HOST_NETWORK_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-COMPOSE-002",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Container using host network",
                    description=(
                        "The container uses 'network_mode: host', sharing the host's network stack. "
                        "This bypasses Docker's network isolation and can expose host services. "
                        "Use a bridge network with explicit port mappings instead."
                    ),
                ))

            # Check secrets in environment variables (skip variable references like ${VAR})
            if in_environment and _COMPOSE_SECRET_RE.match(stripped) and not re.search(r"\$\{?\w+\}?", stripped.split(":", 1)[-1] if ":" in stripped else stripped.split("=", 1)[-1] if "=" in stripped else ""):
                findings.append(_make_finding(
                    rule_id="INFRA-COMPOSE-003",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="critical",
                    title="Secret in docker-compose environment",
                    description=(
                        "A secret value appears to be hardcoded in the docker-compose environment section. "
                        "Use Docker secrets, an .env file (excluded from version control), or a secrets "
                        "management solution instead."
                    ),
                ))

            # Check ports exposed to 0.0.0.0
            port_match = _PORTS_RE.match(stripped)
            if port_match:
                port_mapping = port_match.group(1)
                # If it's just port:port without IP binding, it binds to 0.0.0.0
                if port_mapping.count(":") == 1:
                    findings.append(_make_finding(
                        rule_id="INFRA-COMPOSE-005",
                        file_path=rel,
                        line_start=i,
                        code_snippet=stripped,
                        severity="medium",
                        title="Port exposed to all interfaces",
                        description=(
                            f"Port mapping '{port_mapping}' binds to all interfaces (0.0.0.0). "
                            "Restrict the binding to localhost (127.0.0.1:port:port) unless "
                            "external access is explicitly required."
                        ),
                    ))

        # File-level checks
        if not has_resource_limits:
            findings.append(_make_finding(
                rule_id="INFRA-COMPOSE-004",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="medium",
                title="No resource limits defined",
                description=(
                    "No resource limits (deploy.resources.limits) found in the compose file. "
                    "Without resource limits, a single container can consume all host resources, "
                    "leading to denial of service. Add CPU and memory limits."
                ),
            ))

    return findings


# ---------------------------------------------------------------------------
# Kubernetes checks
# ---------------------------------------------------------------------------

_K8S_KIND_RE = re.compile(
    r"^\s*kind\s*:\s*(Deployment|Pod|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob)\s*$",
    re.IGNORECASE,
)
_RUN_AS_ROOT_RE = re.compile(r"^\s*runAsUser\s*:\s*0\s*$")
_K8S_PRIVILEGED_RE = re.compile(r"^\s*privileged\s*:\s*true", re.IGNORECASE)
_HOST_NETWORK_K8S_RE = re.compile(r"^\s*hostNetwork\s*:\s*true", re.IGNORECASE)
_HOST_PID_RE = re.compile(r"^\s*hostPID\s*:\s*true", re.IGNORECASE)
_HOST_IPC_RE = re.compile(r"^\s*hostIPC\s*:\s*true", re.IGNORECASE)
_K8S_IMAGE_RE = re.compile(r"^\s*-?\s*image\s*:\s*(\S+)", re.IGNORECASE)
_SECURITY_CONTEXT_RE = re.compile(r"^\s*securityContext\s*:", re.IGNORECASE)
_RESOURCES_RE = re.compile(r"^\s*resources\s*:", re.IGNORECASE)
_LIMITS_RE = re.compile(r"^\s*limits\s*:", re.IGNORECASE)
_READINESS_RE = re.compile(r"^\s*readinessProbe\s*:", re.IGNORECASE)
_LIVENESS_RE = re.compile(r"^\s*livenessProbe\s*:", re.IGNORECASE)
_K8S_ENV_SECRET_RE = re.compile(
    r"^\s*-?\s*value\s*:\s*[\"']?\w*(password|secret|key|token)\w*[\"']?",
    re.IGNORECASE,
)
_K8S_ENV_VALUE_RE = re.compile(
    r"^\s*value\s*:\s*\S+",
    re.IGNORECASE,
)
_K8S_ENV_NAME_SECRET_RE = re.compile(
    r"^\s*-?\s*name\s*:\s*\w*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL)\w*",
    re.IGNORECASE,
)


def _scan_kubernetes(workspace: str) -> list[dict]:
    """Scan Kubernetes manifest files for misconfigurations."""
    findings = []
    ws = Path(workspace)

    yaml_files = list(ws.rglob("*.yml")) + list(ws.rglob("*.yaml"))
    yaml_files = [p for p in yaml_files if p.is_file() and not _should_skip(p)]

    # Filter to only k8s manifests (must contain a k8s kind)
    for yaml_file in yaml_files:
        try:
            content = yaml_file.read_text(errors="replace")
        except Exception:
            continue

        # Quick check: does this look like a Kubernetes manifest?
        if not _K8S_KIND_RE.search(content):
            continue

        # Skip docker-compose files
        if "docker-compose" in yaml_file.name.lower() or "compose" in yaml_file.name.lower():
            continue

        lines = content.splitlines()
        rel = _rel_path(str(yaml_file), workspace)

        has_security_context = False
        has_resource_limits = False
        has_readiness_probe = False
        has_liveness_probe = False
        last_env_name_is_secret = False

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            if not stripped or stripped.startswith("#"):
                continue

            # Track security context
            if _SECURITY_CONTEXT_RE.match(stripped):
                has_security_context = True

            # Track resources/limits
            if _RESOURCES_RE.match(stripped):
                # Look ahead for limits
                for j in range(i, min(i + 5, len(lines))):
                    if _LIMITS_RE.match(lines[j].strip()):
                        has_resource_limits = True
                        break

            # Track probes
            if _READINESS_RE.match(stripped):
                has_readiness_probe = True
            if _LIVENESS_RE.match(stripped):
                has_liveness_probe = True

            # Check runAsUser: 0
            if _RUN_AS_ROOT_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-K8S-001",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Container running as root user",
                    description=(
                        "The container is configured with 'runAsUser: 0' (root). "
                        "Running containers as root increases the attack surface. "
                        "Set runAsUser to a non-zero UID and runAsNonRoot: true."
                    ),
                ))

            # Check privileged container
            if _K8S_PRIVILEGED_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-K8S-002",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="critical",
                    title="Privileged container",
                    description=(
                        "The container is running in privileged mode, granting full access "
                        "to the host. This disables most container security mechanisms. "
                        "Remove 'privileged: true' and use specific capabilities if needed."
                    ),
                ))

            # Check host network
            if _HOST_NETWORK_K8S_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-K8S-004",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Pod using host network",
                    description=(
                        "The pod uses 'hostNetwork: true', sharing the host's network namespace. "
                        "This can expose host services and bypass network policies. "
                        "Use Kubernetes Services and Ingress for network access instead."
                    ),
                ))

            # Check host PID
            if _HOST_PID_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-K8S-005",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Pod using host PID namespace",
                    description=(
                        "The pod uses 'hostPID: true', allowing it to see and interact with "
                        "all processes on the host. This can be used for privilege escalation. "
                        "Remove hostPID unless absolutely required."
                    ),
                ))

            # Check host IPC
            if _HOST_IPC_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-K8S-005",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Pod using host IPC namespace",
                    description=(
                        "The pod uses 'hostIPC: true', sharing the host's IPC namespace. "
                        "This allows inter-process communication with host processes and "
                        "can be used for privilege escalation. Remove hostIPC unless required."
                    ),
                ))

            # Check secrets in env values
            if _K8S_ENV_NAME_SECRET_RE.match(stripped):
                last_env_name_is_secret = True
            elif stripped.startswith("value:") or stripped.startswith("- value:"):
                if last_env_name_is_secret and _K8S_ENV_VALUE_RE.match(stripped):
                    findings.append(_make_finding(
                        rule_id="INFRA-K8S-006",
                        file_path=rel,
                        line_start=i,
                        code_snippet=stripped,
                        severity="critical",
                        title="Secret in plain text environment variable",
                        description=(
                            "A secret value appears to be hardcoded in a Kubernetes env variable. "
                            "Use Kubernetes Secrets or an external secrets manager (Vault, AWS "
                            "Secrets Manager) instead of plain text values in manifests."
                        ),
                    ))
                last_env_name_is_secret = False
            elif not stripped.startswith("value"):
                last_env_name_is_secret = False

            # Check latest image tag
            image_match = _K8S_IMAGE_RE.match(stripped)
            if image_match:
                image = image_match.group(1).strip("\"'")
                if ":" not in image or image.endswith(":latest"):
                    findings.append(_make_finding(
                        rule_id="INFRA-K8S-007",
                        file_path=rel,
                        line_start=i,
                        code_snippet=stripped,
                        severity="medium",
                        title="Image using latest tag",
                        description=(
                            f"Image '{image}' uses the 'latest' tag or no tag. "
                            "This makes deployments non-deterministic. Always use a specific "
                            "version tag or image digest for reproducible deployments."
                        ),
                    ))

        # File-level checks
        if not has_security_context:
            findings.append(_make_finding(
                rule_id="INFRA-K8S-001",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="high",
                title="Missing securityContext",
                description=(
                    "No securityContext found in the manifest. Without a security context, "
                    "the container may run as root with full capabilities. Add a securityContext "
                    "with runAsNonRoot: true and drop all capabilities."
                ),
            ))

        if not has_resource_limits:
            findings.append(_make_finding(
                rule_id="INFRA-K8S-003",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="medium",
                title="No resource limits defined",
                description=(
                    "No resource limits found in the manifest. Without limits, a container "
                    "can consume unbounded CPU and memory, leading to node-level denial of "
                    "service. Add resources.limits with CPU and memory constraints."
                ),
            ))

        if not has_readiness_probe or not has_liveness_probe:
            missing = []
            if not has_readiness_probe:
                missing.append("readinessProbe")
            if not has_liveness_probe:
                missing.append("livenessProbe")
            findings.append(_make_finding(
                rule_id="INFRA-K8S-008",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="low",
                title="Missing health probes",
                description=(
                    f"Missing {' and '.join(missing)} in the manifest. "
                    "Health probes allow Kubernetes to detect and restart unhealthy containers "
                    "and route traffic only to ready pods. Add both readiness and liveness probes."
                ),
            ))

    return findings


# ---------------------------------------------------------------------------
# Terraform checks
# ---------------------------------------------------------------------------

_TF_CRED_RE = re.compile(
    r"^\s*(access_key|secret_key|password)\s*=\s*\"[^\"]+\"",
    re.IGNORECASE,
)
_TF_PUBLIC_S3_RE = re.compile(
    r"^\s*acl\s*=\s*\"public-read",
    re.IGNORECASE,
)
_TF_UNENCRYPTED_RE = re.compile(
    r"^\s*encrypted\s*=\s*false",
    re.IGNORECASE,
)
_TF_WIDE_CIDR_RE = re.compile(
    r"^\s*cidr_blocks\s*=\s*\[\"0\.0\.0\.0/0\"\]",
    re.IGNORECASE,
)
_TF_INGRESS_RE = re.compile(r"^\s*ingress\s*\{?\s*$", re.IGNORECASE)
_TF_RESOURCE_S3_RE = re.compile(r"^\s*resource\s+\"aws_s3_bucket\"", re.IGNORECASE)
_TF_RESOURCE_SG_RE = re.compile(r"^\s*resource\s+\"aws_security_group\"", re.IGNORECASE)


def _scan_terraform(workspace: str) -> list[dict]:
    """Scan Terraform files for misconfigurations."""
    findings = []
    ws = Path(workspace)

    tf_files = [
        p for p in ws.rglob("*.tf")
        if p.is_file() and not _should_skip(p)
    ]

    for tf_file in tf_files:
        try:
            content = tf_file.read_text(errors="replace")
        except Exception:
            continue

        lines = content.splitlines()
        rel = _rel_path(str(tf_file), workspace)

        has_encryption = False
        has_logging = False
        in_ingress = False
        in_s3_resource = False
        brace_depth = 0

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            # Track S3 resource blocks
            if _TF_RESOURCE_S3_RE.match(stripped):
                in_s3_resource = True

            # Track ingress blocks
            if _TF_INGRESS_RE.match(stripped):
                in_ingress = True

            # Track encryption presence
            if "encryption" in stripped.lower() or "encrypted = true" in stripped.lower():
                has_encryption = True

            # Track logging presence
            if "logging" in stripped.lower():
                has_logging = True

            # Check hardcoded credentials
            if _TF_CRED_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-TF-001",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="critical",
                    title="Hardcoded credentials in Terraform",
                    description=(
                        "A credential (access_key, secret_key, or password) is hardcoded in "
                        "a Terraform file. Use variables with sensitive = true, environment "
                        "variables, or a secrets manager instead."
                    ),
                ))

            # Check public S3 bucket
            if _TF_PUBLIC_S3_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-TF-002",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Public S3 bucket ACL",
                    description=(
                        "The S3 bucket has a public-read ACL, making its contents publicly "
                        "accessible. Use private ACL and grant access through IAM policies "
                        "or pre-signed URLs instead."
                    ),
                ))

            # Check unencrypted storage
            if _TF_UNENCRYPTED_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-TF-003",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Unencrypted storage",
                    description=(
                        "Storage resource has 'encrypted = false'. Enable encryption at rest "
                        "to protect data. Use AWS KMS or equivalent encryption service."
                    ),
                ))

            # Check wide security group CIDR in ingress
            if _TF_WIDE_CIDR_RE.match(stripped):
                findings.append(_make_finding(
                    rule_id="INFRA-TF-004",
                    file_path=rel,
                    line_start=i,
                    code_snippet=stripped,
                    severity="high",
                    title="Security group open to the world",
                    description=(
                        "The security group allows ingress from 0.0.0.0/0 (all IPs). "
                        "Restrict CIDR blocks to only the IP ranges that need access. "
                        "Use VPC peering or private endpoints for internal communication."
                    ),
                ))

        # File-level check: no logging in S3/CloudTrail configs
        content_lower = content.lower()
        if ("aws_s3_bucket" in content_lower or "aws_cloudtrail" in content_lower) and not has_logging:
            findings.append(_make_finding(
                rule_id="INFRA-TF-005",
                file_path=rel,
                line_start=1,
                code_snippet=lines[0] if lines else "",
                severity="medium",
                title="No logging configured",
                description=(
                    "S3 bucket or CloudTrail resource found without logging configuration. "
                    "Enable access logging for S3 buckets and ensure CloudTrail is configured "
                    "with proper logging to detect unauthorized access."
                ),
            ))

    return findings
