1. Why This Exists
2. The Kernel Layer
   - CFS scheduling and what CPUWeight actually maps to
   - cgroups v2: the resource accounting layer
   - PIDs controller and why TasksMax matters
   - Memory controller: MemoryMax vs MemoryHigh
3. systemd's Surface Over cgroups
   - How slices map to cgroup hierarchy
   - How service directives translate to cgroup knobs
4. Hardening Directives Reference
   - Sandboxing: PrivateTmp, ProtectHome, ProtectSystem
   - Capability dropping: NoNewPrivileges, CapabilityBoundingSet
   - Syscall filtering: SystemCallFilter
   - Network exposure: PrivateNetwork, RestrictAddressFamilies
   - Filesystem: ReadOnlyPaths, InaccessiblePaths, BindReadOnlyPaths
5. systemd-analyze Security Scoring
   - What the score means and what it doesn't
   - Using it as a baseline, not a goal
6. Using This Repo
   - Variables reference
   - Running the playbooks
   - Adapting the template to your own services
