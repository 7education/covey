# Kubernetes runner

Run one registered runner per organisation and a dedicated sandbox namespace.
Set COVEY_RUNNER_PROVIDER=kubernetes on the runner and COVEY_BUILTIN_RUNNER=off
on the control plane. The default local provider remains Docker. A single
Recreate replica owns the runner identity. Preserve its registered token and
the organisation's master key separately from PVCs.

The runner requires an in-cluster service account, a pinned COVEY_HELPER_IMAGE
of the same runner build, COVEY_CLUSTER_DNS set to the cluster DNS Service IP,
a list of approved digest references in runner.toml
and COVEY_EGRESS_LISTEN_ADDR=:8495. Add the public control hostname to
COVEY_EGRESS_ALLOW for the daemon WebSocket. The hard boundary is enforced by
cluster network and admission policies. Do not start with general-purpose
same-namespace network access. The deployment contract is currently specific
to OVH Dev (covey-sandboxes, covey-gvisor, csi-cinder-sc-retain, covey-pull
and covey-runner.covey.svc.cluster.local). See the paired infrastructure and
application PRs for complete manifests.

Each agent holds a ReadWriteOncePod claim. Init preparation stages the verified
engine and restores the home before coveyd starts. The sandbox mounts only
its home subdirectory. File and snapshot operations use the existing home
protocol through a helper exec stream. When asleep, a short-lived helper mounts
the same claim. A missing claim never becomes an empty snapshot on sync.
Start a replacement only after fencing the previous writer.

The runner watches Pods and discovers running agents by runner label on restart.
A headless Service and per-agent policies give service Pods short DNS names
without publishing ports. Only approved service mappings are accepted, e.g.
COVEY_SERVICE_POSTGRES_16 for postgres:16. A successful image warm-up records
the image ID for one scheduled Pod. It cannot certify every worker cache.
The runner exposes /metrics on port 9090. Update the image through GitOps.
