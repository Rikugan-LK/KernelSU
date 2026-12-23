# Prebuilt non-GKI KernelSU modules

These `.ko` files are built out-of-tree from this tree against vendor kernel
sources (non-GKI kernels have no stable KMI, so each one is kernel-specific).
CI copies them into `userspace/ksud/bin/aarch64/` so `ksud late-load` can
load them by KMI name.

## `android11-4.14_kernelsu.ko`

- Device: Samsung Galaxy M21 (SM-M215F, Exynos 9611, `m21nnxx`), Android 11
- Kernel: `4.14.113-21183318` (build `M215FXXU2BUG2`)
- Vendor kernel source: Samsung opensource release for SM-M215F
  (`M215FXXU2BUH6`; config `exynos9610-m21dd_defconfig` matches the device's
  `/proc/config.gz`)
- Kernel config notes: `CONFIG_KPROBES=n`, `CONFIG_MODVERSIONS=y`,
  `CONFIG_MODULE_SIG=n`, `CONFIG_SECURITY_DEFEX=n`, no RKP/KDP
- Vermagic: `4.14.113-21183318 SMP preempt mod_unload modversions aarch64`

Rebuild:

```sh
# 1. configure + build the vendor kernel once (generates Module.symvers)
make ARCH=arm64 exynos9610-m21dd_defconfig
make ARCH=arm64 -j$(nproc)

# 2. build this module as an out-of-tree module against that tree
make -C kernel M=$PWD/kernel ARCH=arm64 CONFIG_KSU=m modules
cp kernel/kernelsu.ko ../prebuilt/android11-4.14_kernelsu.ko
```

On this kernel KernelSU runs in `late-load` mode and keeps SELinux permissive
(the 4.14 SELinux policy internals are not compatible with KernelSU's sepolicy
rewriter); the `[ksu_driver]` fd is installed directly into the `ksud`
late-load process because the reboot-kprobe mechanism needs `CONFIG_KPROBES`.
Hooked syscalls are patched directly in `sys_call_table` (4.14 arm64 has no
`__arm64_sys_*` pt_regs wrappers; see `kernel/include/ksu_legacy.h`).
