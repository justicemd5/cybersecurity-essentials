# 07 — Container and Kubernetes Security

## Overview

Containers and orchestration platforms like Kubernetes have become the dominant deployment model for modern applications. Their adoption introduces an entirely new attack surface that blends infrastructure, networking, and application layers. This section covers container threat models, image security, runtime protection, Kubernetes RBAC, network policies, pod security, and admission control.

---

## Table of Contents

1. [Container Threat Model](#container-threat-model)
2. [Image Security](#image-security)
3. [Container Runtime Security](#container-runtime-security)
4. [Kubernetes Architecture — Security Perspective](#kubernetes-architecture--security-perspective)
5. [Kubernetes RBAC](#kubernetes-rbac)
6. [Network Policies](#network-policies)
7. [Pod Security Standards](#pod-security-standards)
8. [Admission Controllers](#admission-controllers)
9. [Secrets Management in Kubernetes](#secrets-management-in-kubernetes)
10. [Supply Chain Security](#supply-chain-security)
11. [Examples](#examples)

---

## Container Threat Model

Containers share the host kernel, making the isolation boundary thinner than VMs. An attacker who escapes a container owns the host — and potentially every other container running on it.

### Attack Surface Layers

```mermaid
graph TB
    subgraph "Container Attack Surface"
        A[Container Image] --> A1[Vulnerable base image]
        A --> A2[Embedded secrets]
        A --> A3[Malicious packages]
        
        B[Container Runtime] --> B1[Privileged containers]
        B --> B2[Mounted host paths]
        B --> B3[Kernel exploits]
        
        C[Orchestrator] --> C1[RBAC misconfiguration]
        C --> C2[Exposed API server]
        C --> C3[etcd without encryption]
        
        D[Registry] --> D1[Unsigned images]
        D --> D2[Public registry pulls]
        D --> D3[Tag mutability]
        
        E[Network] --> E1[No network policies]
        E --> E2[Pod-to-pod unrestricted]
        E --> E3[Metadata service access]
    end
    
    style A fill:#e74c3c,color:#fff
    style B fill:#e67e22,color:#fff
    style C fill:#f1c40f,color:#000
    style D fill:#9b59b6,color:#fff
    style E fill:#3498db,color:#fff
```

### Common Container Escape Techniques

| Technique | Description | Mitigation |
|-----------|-------------|------------|
| Privileged mode | Container runs with all host capabilities | Never use `--privileged`; drop all caps then add back only what's needed |
| Host PID/Network namespace | Container shares host PID or network stack | Disable `hostPID`, `hostNetwork` in pod spec |
| Docker socket mount | Container can control Docker daemon | Never mount `/var/run/docker.sock` |
| Kernel exploits | Exploiting shared kernel (e.g., CVE-2022-0185) | Keep host kernel patched; use seccomp/AppArmor profiles |
| Writable hostPath | Container writes to host filesystem | Use `readOnly` mounts; restrict hostPath in admission controller |

---

## Image Security

### Image Hardening Principles

1. **Use minimal base images** — distroless, Alpine, or scratch
2. **Multi-stage builds** — build dependencies don't ship to production
3. **Pin versions** — never use `:latest`; use SHA256 digests
4. **Run as non-root** — always set `USER` in Dockerfile
5. **No secrets in layers** — use build-time secrets or mount secrets at runtime

### Secure Dockerfile Example

```dockerfile
# ---- Build Stage ----
FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/server .

# ---- Production Stage ----
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /app/server /server
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/server"]
```

### Image Scanning Pipeline

```mermaid
flowchart LR
    Dev[Developer pushes code] --> CI[CI Pipeline]
    CI --> Build[Docker Build]
    Build --> Scan[Image Scan<br/>Trivy / Grype]
    Scan -->|Critical CVEs| Block[❌ Block Pipeline]
    Scan -->|No Critical CVEs| Sign[Sign Image<br/>Cosign / Notation]
    Sign --> Push[Push to Registry]
    Push --> Admission[Admission Controller<br/>Verify Signature]
    Admission -->|Valid| Deploy[✅ Deploy to K8s]
    Admission -->|Invalid| Reject[❌ Reject Deployment]
    
    style Block fill:#e74c3c,color:#fff
    style Reject fill:#e74c3c,color:#fff
    style Deploy fill:#27ae60,color:#fff
```

### Scanning Tools Comparison

| Tool | Type | SBOM | License Scan | Secrets Detection | Speed |
|------|------|:----:|:------------:|:-----------------:|:-----:|
| Trivy | Open source | ✅ | ✅ | ✅ | Fast |
| Grype | Open source | ✅ (with Syft) | ❌ | ❌ | Fast |
| Snyk Container | Commercial | ✅ | ✅ | ✅ | Medium |
| Docker Scout | Commercial | ✅ | ✅ | ❌ | Fast |
| Clair | Open source | ❌ | ❌ | ❌ | Medium |

```bash
# Trivy — scan a container image
trivy image --severity CRITICAL,HIGH --exit-code 1 myapp:v1.2.3

# Trivy — generate SBOM
trivy image --format cyclonedx --output sbom.json myapp:v1.2.3

# Grype — scan from SBOM
syft myapp:v1.2.3 -o spdx-json > sbom.json
grype sbom:./sbom.json

# Cosign — sign and verify
cosign sign --key cosign.key registry.example.com/myapp:v1.2.3
cosign verify --key cosign.pub registry.example.com/myapp:v1.2.3
```

---

## Container Runtime Security

### Runtime Protection Layers

```mermaid
graph TB
    subgraph "Runtime Defense in Depth"
        L1[Seccomp Profiles<br/>Restrict syscalls] --> L2[AppArmor / SELinux<br/>Mandatory Access Control]
        L2 --> L3[Read-Only Root Filesystem<br/>Prevent writes]
        L3 --> L4[Resource Limits<br/>CPU/Memory quotas]
        L4 --> L5[Runtime Monitoring<br/>Falco / Sysdig]
    end
    
    style L1 fill:#2c3e50,color:#fff
    style L2 fill:#34495e,color:#fff
    style L3 fill:#7f8c8d,color:#fff
    style L4 fill:#95a5a6,color:#fff
    style L5 fill:#bdc3c7,color:#000
```

### Seccomp Profile Example

```json
{
    "defaultAction": "SCMP_ACT_ERRNO",
    "architectures": ["SCMP_ARCH_X86_64"],
    "syscalls": [
        {
            "names": [
                "accept4", "bind", "clone", "close", "connect",
                "epoll_create1", "epoll_ctl", "epoll_wait",
                "execve", "exit", "exit_group", "fcntl", "fstat",
                "futex", "getpid", "getsockname", "getsockopt",
                "ioctl", "listen", "mmap", "mprotect", "nanosleep",
                "openat", "read", "recvfrom", "rt_sigaction",
                "rt_sigprocmask", "sendto", "setsockopt", "socket",
                "stat", "write"
            ],
            "action": "SCMP_ACT_ALLOW"
        }
    ]
}
```

### Falco — Runtime Threat Detection

Falco monitors system calls in real-time and alerts on suspicious container behavior.

```yaml
# Example Falco rules for container security
- rule: Terminal Shell in Container
  desc: Detect shell execution inside a container (possible attacker activity)
  condition: >
    spawned_process and container and
    proc.name in (bash, sh, zsh, dash, ksh) and
    not proc.pname in (cron, supervisord, entrypoint.sh)
  output: >
    Shell spawned in container
    (user=%user.name container=%container.name image=%container.image.repository
     shell=%proc.name parent=%proc.pname cmdline=%proc.cmdline)
  priority: WARNING
  tags: [container, shell, mitre_execution]

- rule: Read Sensitive File in Container
  desc: Detect reads of sensitive files like /etc/shadow
  condition: >
    open_read and container and
    fd.name in (/etc/shadow, /etc/gshadow, /etc/master.passwd)
  output: >
    Sensitive file read in container
    (user=%user.name file=%fd.name container=%container.name image=%container.image.repository)
  priority: CRITICAL
  tags: [container, filesystem, mitre_credential_access]

- rule: Write Below Binary Dir
  desc: Detect writes to binary directories (e.g., backdoor planting)
  condition: >
    write and container and
    fd.directory in (/usr/bin, /usr/sbin, /bin, /sbin)
  output: >
    File written to binary directory
    (user=%user.name file=%fd.name container=%container.name)
  priority: CRITICAL
  tags: [container, filesystem, mitre_persistence]
```

---

## Kubernetes Architecture — Security Perspective

```mermaid
graph TB
    subgraph "Control Plane"
        API[API Server<br/>AuthN → AuthZ → Admission]
        ETCD[(etcd<br/>Encrypted at rest)]
        SCHED[Scheduler]
        CM[Controller Manager]
    end
    
    subgraph "Worker Node"
        KL[Kubelet<br/>Authenticated]
        KP[Kube-Proxy]
        CR[Container Runtime<br/>containerd / CRI-O]
        
        subgraph "Pod"
            C1[Container 1<br/>Non-root, read-only FS]
            C2[Container 2<br/>seccomp, AppArmor]
        end
    end
    
    User[kubectl / CI-CD] -->|mTLS| API
    API --> ETCD
    API --> SCHED
    API --> CM
    API -->|mTLS| KL
    KL --> CR
    CR --> C1
    CR --> C2
    KP --> C1
    KP --> C2
    
    style API fill:#e74c3c,color:#fff
    style ETCD fill:#f39c12,color:#000
    style C1 fill:#27ae60,color:#fff
    style C2 fill:#27ae60,color:#fff
```

### Control Plane Hardening

| Component | Security Measure |
|-----------|-----------------|
| API Server | Enable RBAC, disable anonymous auth, enable audit logging, restrict to private network |
| etcd | Encrypt at rest (`--encryption-provider-config`), use mTLS for peer/client communication |
| Kubelet | Enable authentication (`--anonymous-auth=false`), authorization (`--authorization-mode=Webhook`) |
| Scheduler | Bind to localhost only |
| Controller Manager | Use unique service account per controller |

```yaml
# etcd encryption configuration
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: <base64-encoded-32-byte-key>
      - identity: {}  # fallback for reading unencrypted secrets
```

---

## Kubernetes RBAC

RBAC in Kubernetes controls **who** (subject) can perform **what** (verb) on **which** (resource) within a given **scope** (namespace/cluster).

### RBAC Model

```mermaid
graph LR
    subgraph "Subjects"
        U[User]
        G[Group]
        SA[ServiceAccount]
    end
    
    subgraph "Bindings"
        RB[RoleBinding<br/>namespace-scoped]
        CRB[ClusterRoleBinding<br/>cluster-scoped]
    end
    
    subgraph "Roles"
        R[Role<br/>namespace-scoped]
        CR[ClusterRole<br/>cluster-scoped]
    end
    
    subgraph "Resources"
        P[Pods]
        S[Services]
        D[Deployments]
        SEC[Secrets]
        N[Nodes]
    end
    
    U --> RB
    G --> CRB
    SA --> RB
    
    RB --> R
    CRB --> CR
    
    R -->|get, list, watch, create, update, delete| P
    R -->|get, list| S
    CR -->|get, list| N
    
    style RB fill:#3498db,color:#fff
    style CRB fill:#2980b9,color:#fff
    style R fill:#e67e22,color:#fff
    style CR fill:#d35400,color:#fff
```

### Least-Privilege RBAC Examples

```yaml
# Role: allow read-only access to pods and logs in a specific namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: production
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list", "watch"]
---
# RoleBinding: bind the role to a specific group
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods-production
  namespace: production
subjects:
  - kind: Group
    name: "developers"
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
---
# ClusterRole: cluster-wide read access for monitoring system
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: monitoring-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "nodes", "services", "endpoints"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "replicasets", "statefulsets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["metrics.k8s.io"]
    resources: ["pods", "nodes"]
    verbs: ["get", "list"]
```

### RBAC Anti-Patterns

| Anti-Pattern | Risk | Remediation |
|-------------|------|-------------|
| `cluster-admin` bound to service accounts | Full cluster compromise | Use namespace-scoped roles with minimal verbs |
| Wildcard `*` in verbs or resources | Unintended privilege escalation | Enumerate exact verbs and resources needed |
| Default service account used by pods | Shared credentials across pods | Create dedicated service accounts per workload |
| `system:anonymous` with cluster role bindings | Unauthenticated access | Audit and remove anonymous bindings |

---

## Network Policies

By default, Kubernetes allows **all pod-to-pod communication**. Network Policies act as firewalls between pods.

### Default Deny + Explicit Allow Pattern

```yaml
# Step 1: Default deny all ingress and egress in the namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}  # matches all pods
  policyTypes:
    - Ingress
    - Egress
---
# Step 2: Allow frontend → backend on port 8080
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
---
# Step 3: Allow backend → database on port 5432
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-backend-to-db
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: database
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: backend
      ports:
        - protocol: TCP
          port: 5432
---
# Step 4: Allow DNS egress for all pods
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

### Network Policy Visualization

```mermaid
graph LR
    subgraph "production namespace"
        FE[Frontend Pods<br/>app=frontend]
        BE[Backend Pods<br/>app=backend]
        DB[(Database Pods<br/>app=database)]
    end
    
    Internet[Internet] -->|Ingress Controller| FE
    FE -->|:8080 ✅| BE
    FE -.->|:5432 ❌| DB
    BE -->|:5432 ✅| BE
    BE -->|:5432 ✅| DB
    DB -.->|any ❌| FE
    
    style FE fill:#3498db,color:#fff
    style BE fill:#e67e22,color:#fff
    style DB fill:#27ae60,color:#fff
```

---

## Pod Security Standards

Kubernetes defines three Pod Security Standards (PSS) enforced via Pod Security Admission (PSA):

| Level | Description | Use Case |
|-------|-------------|----------|
| **Privileged** | No restrictions | System-level workloads (CNI, storage drivers) |
| **Baseline** | Prevents known privilege escalations | General workloads |
| **Restricted** | Hardened best practices | Security-sensitive workloads |

### Restricted Pod Security — What It Enforces

```yaml
# Example: Fully compliant restricted pod
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
  namespace: production
spec:
  # 1. No host namespaces
  hostNetwork: false
  hostPID: false
  hostIPC: false
  
  # 2. Non-root, read-only, minimal capabilities
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  
  containers:
    - name: app
      image: registry.example.com/myapp@sha256:abc123...
      
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
      
      # 3. Resource limits (prevent DoS)
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 500m
          memory: 256Mi
      
      # 4. Writable paths via emptyDir
      volumeMounts:
        - name: tmp
          mountPath: /tmp
        - name: cache
          mountPath: /app/cache
  
  volumes:
    - name: tmp
      emptyDir:
        sizeLimit: 100Mi
    - name: cache
      emptyDir:
        sizeLimit: 200Mi
  
  # 5. Dedicated service account
  serviceAccountName: myapp-sa
  automountServiceAccountToken: false  # Don't mount unless needed
```

### Applying Pod Security Standards

```yaml
# Label namespaces to enforce PSS
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    # Enforce restricted: reject non-compliant pods
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    # Warn on baseline violations (for migration)
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: latest
    # Audit all violations
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: latest
```

---

## Admission Controllers

Admission controllers intercept API requests **after authentication and authorization** but **before persistence**. They can validate or mutate objects.

### Admission Flow

```mermaid
sequenceDiagram
    participant User as kubectl / CI-CD
    participant API as API Server
    participant AuthN as Authentication
    participant AuthZ as Authorization (RBAC)
    participant MWH as Mutating Webhooks
    participant Schema as Schema Validation
    participant VWH as Validating Webhooks
    participant ETCD as etcd
    
    User->>API: Create Pod request
    API->>AuthN: Authenticate (cert/token/OIDC)
    AuthN-->>API: Identity confirmed
    API->>AuthZ: Authorize (RBAC check)
    AuthZ-->>API: Allowed
    API->>MWH: Mutating Admission<br/>(inject sidecars, set defaults)
    MWH-->>API: Modified object
    API->>Schema: Validate schema
    Schema-->>API: Valid
    API->>VWH: Validating Admission<br/>(policy check, image verify)
    VWH-->>API: Approved / Rejected
    API->>ETCD: Persist object
    ETCD-->>API: Stored
    API-->>User: Pod created
```

### Policy Engines

| Engine | Type | Language | Approach |
|--------|------|----------|----------|
| **Kyverno** | K8s-native | YAML | Policy-as-K8s-resources |
| **OPA Gatekeeper** | General-purpose | Rego | Constraint templates |
| **Kubewarden** | Wasm-based | Any → Wasm | Policy as WebAssembly modules |

### Kyverno Policy Example — Enforce Image Registry

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
  annotations:
    policies.kyverno.io/title: Restrict Image Registries
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: validate-registries
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Images must come from approved registries: registry.example.com or gcr.io/my-project"
        pattern:
          spec:
            containers:
              - image: "registry.example.com/* | gcr.io/my-project/*"
            =(initContainers):
              - image: "registry.example.com/* | gcr.io/my-project/*"
    
    - name: verify-image-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "registry.example.com/*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      MFkwEwYH...
                      -----END PUBLIC KEY-----
```

---

## Secrets Management in Kubernetes

Kubernetes Secrets are **base64-encoded, not encrypted** by default. They require additional layers for real security.

### Secrets Hierarchy

| Approach | Security Level | Complexity |
|----------|:--------------:|:----------:|
| K8s Secret (default) | Low — base64 only | Low |
| K8s Secret + etcd encryption | Medium — encrypted at rest | Medium |
| External Secrets Operator (ESO) | High — secrets in Vault/AWS SM | Medium |
| CSI Secret Store Driver | High — mounted from external store | High |
| SOPS + GitOps | High — encrypted in Git | Medium |

```yaml
# External Secrets Operator — pull from AWS Secrets Manager
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app-secrets
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secrets-manager
    kind: ClusterSecretStore
  target:
    name: app-secrets
    creationPolicy: Owner
  data:
    - secretKey: database-url
      remoteRef:
        key: prod/myapp/database
        property: connection_string
    - secretKey: api-key
      remoteRef:
        key: prod/myapp/api-keys
        property: stripe_key
```

---

## Supply Chain Security

### SLSA Framework (Supply-chain Levels for Software Artifacts)

| SLSA Level | Requirements |
|:----------:|-------------|
| 1 | Build process documented |
| 2 | Hosted build service, signed provenance |
| 3 | Hardened build platform, non-falsifiable provenance |
| 4 | Two-person review, hermetic build |

### Container Supply Chain

```mermaid
graph LR
    subgraph "Supply Chain Controls"
        A[Source Code] -->|Signed commits| B[CI Build]
        B -->|Hermetic build| C[Container Image]
        C -->|Trivy/Grype scan| D{Vulnerabilities?}
        D -->|Yes| E[❌ Block]
        D -->|No| F[Sign with Cosign]
        F --> G[Generate SBOM]
        G --> H[Attach Provenance<br/>SLSA / in-toto]
        H --> I[Push to Registry]
        I --> J[Admission Verify<br/>Signature + Policy]
        J --> K[✅ Deploy]
    end
    
    style E fill:#e74c3c,color:#fff
    style K fill:#27ae60,color:#fff
```

---

## Key Takeaways

1. **Container isolation is weaker than VMs** — never run privileged containers in production
2. **Images are your software supply chain** — scan, sign, verify, and generate SBOMs
3. **Default Kubernetes is permissive** — you must apply RBAC, NetworkPolicies, and PSS
4. **Admission controllers are your policy enforcement point** — use Kyverno or OPA Gatekeeper
5. **Kubernetes Secrets are not encrypted by default** — use external secret stores
6. **Runtime monitoring (Falco) detects what static policies miss** — always have a detection layer

---

## Examples

| File | Description |
|------|-------------|
| [k8s-network-policy.yaml](examples/k8s-network-policy.yaml) | Production-grade network policies with microsegmentation |
| [pod-security-baseline.yaml](examples/pod-security-baseline.yaml) | Hardened pod specifications with security contexts |
| [image-scan-report.md](examples/image-scan-report.md) | Sample vulnerability scan report with remediation guidance |
