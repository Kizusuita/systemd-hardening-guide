# systemd Hardening Guide & Ansible Playbook

A practical reference for hardening systemd service units on RHEL-family systems.
Covers the kernel primitives underneath systemd's surface, the hardening directives
that map to them, and an Ansible role that applies them.

Built as a teaching resource and portfolio piece.

---

## Why This Exists

Most systemd hardening guides hand you a list of directives and tell you to copy them.
They don't explain what `CPUWeight=100` actually means to the kernel, why `TasksMax`
prevents fork bombs at a controller level, or what `ProtectSystem=strict` is actually
doing to the mount namespace.

This repo starts one layer below this to fundamentally understand what's actually
happening; mostly because I am insane and have too much time on my hands, but also
because I really enjoy understanding how these things are actually working at the
kernel-level. To be transparent; I worked with Claude on this, but all code itself
is hand-written by me and I have proofread all works such as this one.

---

## The Kernel Layer

### CFS Scheduling and CPUWeight

The Linux kernel schedules CPU time using the **Completely Fair Scheduler (CFS)**.
CFS doesn't allocate fixed time slices —- it tracks how much CPU time each task has
received and always runs the task that has received the least, trying to be "fair"
across competing processes.

**CPUWeight** maps directly to CFS weights via cgroups v2. The default weight is 100.
A service with `CPUWeight=200` gets roughly twice the CPU time of a service at 100
*when both are competing for CPU*. When the system is idle, weights don't matter —
any service can use all available CPU.

This is a **soft limit**. For a hard cap, use `CPUQuota` — e.g. `CPUQuota=50%` limits
a service to half a core regardless of system load.

### cgroups v2

**Control groups (cgroups)** are a kernel feature that organizes processes into a
hierarchy and applies resource accounting and limits to each group. systemd uses
cgroups v2 as its resource management backend, every service unit gets its own
cgroup automatically.

The cgroup hierarchy mirrors the systemd slice hierarchy:

```
-.slice                        (root)
└── system.slice
    ├── sshd.service
    ├── nginx.service
    └── your-service.service
```

Resource limits set on a slice propagate to everything inside it.

### PIDs Controller and TasksMax

The **PIDs cgroup controller** limits the number of tasks (threads + processes) a
cgroup can contain. `TasksMax` in a service unit maps directly to this controller.

This is the correct mitigation for fork bomb attacks. Without it, a compromised
service can call `fork()` in a loop until the system runs out of PIDs and becomes
unresponsive. `TasksMax=64` is a reasonable default for most daemons.

### Memory Controller

- **MemoryHigh** — soft limit. When a service exceeds this, the kernel aggressively
  reclaims memory from it (swapping, page cache eviction). The service keeps running.
- **MemoryMax** — hard limit. Exceeding this triggers the OOM killer against the
  service's processes.

You use these both together: `MemoryHigh` as an early warning boundary, `MemoryMax` as a hard
ceiling.

---

## systemd's Surface Over cgroups

systemd translates unit file directives into cgroup knobs at service start. You never
write to `/sys/fs/cgroup` directly, systemd does it for you based on the unit file.

| Unit Directive | cgroup Mechanism |
|---|---|
| `CPUWeight` | `cpu.weight` |
| `CPUQuota` | `cpu.max` |
| `MemoryHigh` | `memory.high` |
| `MemoryMax` | `memory.max` |
| `TasksMax` | `pids.max` |

---

## Hardening Directives Reference

### Sandboxing

| Directive | What It Does |
|---|---|
| `PrivateTmp=true` | Service gets its own isolated `/tmp` and `/var/tmp` — invisible to other services |
| `ProtectHome=true` | `/home`, `/root`, `/run/user` are inaccessible |
| `ProtectSystem=strict` | `/usr`, `/boot`, `/efi` are read-only; `/etc` is read-only unless overridden |
| `PrivateDevices=true` | Service sees only a minimal set of pseudo-devices, no physical devices |
| `ProtectKernelTunables=true` | `/proc/sys` and similar kernel tunables are read-only |
| `ProtectKernelModules=true` | Blocks `init_module`/`finit_module` — service cannot load kernel modules |
| `ProtectKernelLogs=true` | Blocks access to kernel log ring buffer (`/dev/kmsg`) |
| `ProtectControlGroups=true` | cgroup filesystem is read-only |

### Capability Dropping

Linux capabilities break root's privileges into discrete units. By default a service
running as root has all of them. `CapabilityBoundingSet=` with an empty value drops
all capabilities — the service cannot gain any privilege regardless of what it does.

```ini
CapabilityBoundingSet=
AmbientCapabilities=
```

If the service needs a specific capability (e.g. binding a port below 1024):

```ini
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

### Syscall Filtering

`SystemCallFilter` uses seccomp-BPF to whitelist or blacklist syscalls. systemd ships
predefined sets:

- `@system-service` — a sensible baseline for most daemons
- `@network-io` — syscalls needed for network operations
- `@file-system` — filesystem syscalls

Combine them: `SystemCallFilter=@system-service @network-io`

`SystemCallErrorNumber=EPERM` returns "operation not permitted" to the process when
a blocked syscall is attempted. Use `kill` to terminate the process immediately
instead.

### NoNewPrivileges

```ini
NoNewPrivileges=true
```

Prevents the service from gaining privileges through `setuid` binaries or filesystem
capabilities. Even if a service binary has the setuid bit set, it cannot escalate.

---

## systemd-analyze Security Scoring

```bash
systemd-analyze security your-service.service
```

Outputs a scored breakdown of hardening directives and an overall exposure level:
`OK`, `MEDIUM`, `EXPOSED`, or `UNSAFE`.

**What the score means:** it measures how many hardening directives are applied,
weighted by impact. A low score doesn't mean the service is secure — it means it
uses many of the available directives. A service with `ProtectSystem=strict` but a
misconfigured `ReadWritePaths` can still be exploited.

Use it as a baseline checklist, not a security guarantee! Obviously you still should audit
your own machines and make sure it's actually safe and something didn't fail silently or
configure incorrectly.

---

## Using This Repo

### Variables

All configuration lives in `group_vars/all.yml`. Nothing is hardcoded. Key variables:

| Variable | Default | Description |
|---|---|---|
| `service_cpu_weight` | `100` | CFS scheduling weight |
| `service_tasks_max` | `64` | PIDs controller limit |
| `service_no_new_privileges` | `true` | Block privilege escalation |
| `service_protect_system` | `strict` | Filesystem protection level |
| `service_capability_bounding_set` | `""` | Drop all capabilities |
| `service_syscall_filter` | `@system-service` | Allowed syscall set |

See `group_vars/all.yml` for the full list with descriptions.

### Running the Playbook

```bash
# Dry run
ansible-playbook site.yml --check --diff

# Apply
ansible-playbook site.yml

# Audit only
ansible-playbook site.yml --tags audit
```

### Adapting the Template

The Jinja2 template at `roles/systemd_harden/templates/hardened-service.j2` generates
a complete unit file from variables. Optional directives (CPUQuota, MemoryMax, etc.)
are conditionally included —- if the variable is empty, the directive is omitted.

To harden your own service, override variables at the host or group level:

```yaml
# host_vars/myserver.yml
service_name: my-app
service_exec: /usr/local/bin/my-app
service_memory_max: 512M
service_tasks_max: 32
service_private_network: "true"
```

---

## Target Platform

Rocky Linux 10 / RHEL 10. Requires systemd 248+ for full cgroups v2 support.
Ansible 2.14+.
