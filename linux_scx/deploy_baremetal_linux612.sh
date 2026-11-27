#!/usr/bin/env bash
# deploy_baremetal_linux612.sh — Bare-Metal Linux 6.12+ Intel Xeon / AMD EPYC Deployment Kit
#
# Attaches the FIRM-μ v4 `sched_ext_ops` eBPF scheduler against the live kernel's BTF
# (`vmlinux.h`) and mounts `/sys/fs/resctrl` CLOS classes driven by the `con-ron` TCB daemon.
set -euo pipefail

echo "=== FIRM-μ v4 Bare-Metal Linux 6.12+ Deployment Preflight ==="
KVER=$(uname -r)
echo "Kernel: $KVER"

# 1. Verify kernel >= 6.12 with sched_ext + BTF enabled
if [ ! -f /sys/kernel/btf/vmlinux ]; then
  echo "ERROR: /sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF required)"
  exit 1
fi
if [ ! -d /sys/kernel/sched_ext ]; then
  echo "ERROR: /sys/kernel/sched_ext missing (requires Linux 6.12+ with CONFIG_SCHED_CLASS_EXT=y)"
  exit 1
fi

# 2. Extract exact host vmlinux.h and compile CO-RE sched_ext BPF object
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -DUSE_HOST_VMLINUX_H \
  -Wall -Wextra -Werror -c firm_scx_vmlinux.bpf.c -o firm_scx_live.bpf.o

# 3. Mount Intel RDT/CAT resctrl and initialize 4 constitutional CLOS tiers
if ! mountpoint -q /sys/fs/resctrl; then
  sudo mount -t resctrl resctrl /sys/fs/resctrl
fi
for i in 0 1 2 3; do
  sudo mkdir -p "/sys/fs/resctrl/firm_clos_${i}"
done

# 4. Register struct_ops scheduler & start con-ron-gated Intel CAT daemon
sudo bpftool struct_ops register firm_scx_live.bpf.o /sys/fs/bpf/firm_mu_scx
echo "Active sched_ext ops: $(cat /sys/kernel/sched_ext/root/ops)"
sudo ./firm_rdt_daemon --live-resctrl
