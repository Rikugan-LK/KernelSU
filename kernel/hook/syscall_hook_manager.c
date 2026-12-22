#include "linux/printk.h"
#include <linux/spinlock.h>
#include <linux/kprobes.h>
#include <linux/tracepoint.h>
#include <asm/syscall.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <trace/events/syscalls.h>

#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/compat.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/syscall_hook_manager.h"
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#if defined(__riscv)
#include "hook/riscv64/syscall_regs.h"
#endif

#ifdef CONFIG_KRETPROBES

static struct kretprobe *init_kretprobe(const char *name, kretprobe_handler_t handler)
{
    struct kretprobe *rp = kzalloc(sizeof(struct kretprobe), GFP_KERNEL);
    if (!rp)
        return NULL;
    rp->kp.symbol_name = name;
    rp->handler = handler;
    rp->data_size = 0;
    rp->maxactive = 0;

    int ret = register_kretprobe(rp);
    pr_info("hook_manager: register_%s kretprobe: %d\n", name, ret);
    if (ret) {
        kfree(rp);
        return NULL;
    }

    return rp;
}

static void destroy_kretprobe(struct kretprobe **rp_ptr)
{
    struct kretprobe *rp = *rp_ptr;
    if (!rp)
        return;
    unregister_kretprobe(rp);
    synchronize_rcu();
    kfree(rp);
    *rp_ptr = NULL;
}

static int syscall_regfunc_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;
    ksu_tp_marker_lock(&flags);
    if (ksu_tp_marker_reg_count() < 1) {
        // while install our tracepoint, mark our processes
        ksu_mark_running_process_locked();
    } else if (ksu_tp_marker_reg_count() == 1) {
        // while other tracepoint first added, mark all processes
        ksu_mark_all_process();
    }
    ksu_tp_marker_inc_reg_count();
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static int syscall_unregfunc_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;
    ksu_tp_marker_lock(&flags);
    ksu_tp_marker_dec_reg_count();
    if (ksu_tp_marker_reg_count() <= 0) {
        // while no tracepoint left, unmark all processes
        ksu_unmark_all_process();
    } else if (ksu_tp_marker_reg_count() == 1) {
        // while just our tracepoint left, unmark disallowed processes
        ksu_mark_running_process_locked();
    }
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static struct kretprobe *syscall_regfunc_rp = NULL;
static struct kretprobe *syscall_unregfunc_rp = NULL;
#endif

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && !defined(KSU_LEGACY_DIRECT_SYSCALL_HOOKS)
// sys_enter handler: redirect hooked syscalls to the dispatcher
static void ksu_sys_enter_handler(void *data, struct pt_regs *regs, long id)
{
#if defined(__x86_64__)
    if (unlikely(in_compat_syscall()))
#elif defined(__aarch64__) || defined(__riscv)
    if (unlikely(is_compat_task()))
#endif
        return;

    if (ksu_dispatcher_nr < 0)
        return;

    if (ksu_has_syscall_hook(id)) {
        struct pt_regs *current_regs = task_pt_regs(current);

#if defined(__x86_64__)
        // Stash the original syscall number in ax.
        // We use ax because it currently just holds -ENOSYS and is safe to overwrite.
        current_regs->ax = id;
        current_regs->orig_ax = ksu_dispatcher_nr;
#elif defined(__aarch64__)
        PT_REGS_ORIG_SYSCALL(current_regs) = id;
        current_regs->syscallno = ksu_dispatcher_nr;
#elif defined(__riscv)
        /* orig_a0 retains argument zero; a0 is the -ENOSYS return slot. */
        ksu_riscv_redirect_syscall(current_regs, id, ksu_dispatcher_nr);
#endif
    }
}
#endif

#ifdef KSU_LEGACY_DIRECT_SYSCALL_HOOKS
/*
 * 4.14 arm64 has no sys_enter tracepoint in this kernel configuration, so the
 * dispatcher/tracepoint redirection cannot be used. Instead patch the hooked
 * syscalls' entries in sys_call_table directly with small C wrappers that
 * rebuild a pt_regs from the register arguments and reuse the same hook logic.
 */
#define KSU_LEGACY_WRAP(name, nr)                                                                                      \
    static long ksu_legacy_wrap_##name(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3,        \
                                       unsigned long a4, unsigned long a5)                                             \
    {                                                                                                                  \
        struct pt_regs regs;                                                                                           \
        memset(&regs, 0, sizeof(regs));                                                                                \
        regs.regs[0] = a0;                                                                                             \
        regs.regs[1] = a1;                                                                                             \
        regs.regs[2] = a2;                                                                                             \
        regs.regs[3] = a3;                                                                                             \
        regs.regs[4] = a4;                                                                                             \
        regs.regs[5] = a5;                                                                                             \
        regs.syscallno = (nr);                                                                                         \
        regs.regs[8] = (nr); /* PT_REGS_ORIG_SYSCALL */                                                                \
        return ksu_hook_##name((nr), &regs);                                                                           \
    }

KSU_LEGACY_WRAP(setresuid, __NR_setresuid)
KSU_LEGACY_WRAP(execve, __NR_execve)
KSU_LEGACY_WRAP(execveat, __NR_execveat)
KSU_LEGACY_WRAP(newfstatat, __NR_newfstatat)
KSU_LEGACY_WRAP(faccessat, __NR_faccessat)

static void __init ksu_install_legacy_syscall_hooks(void)
{
    ksu_syscall_table_hook(__NR_setresuid, (syscall_fn_t)ksu_legacy_wrap_setresuid, NULL);
    ksu_syscall_table_hook(__NR_execve, (syscall_fn_t)ksu_legacy_wrap_execve, NULL);
    ksu_syscall_table_hook(__NR_execveat, (syscall_fn_t)ksu_legacy_wrap_execveat, NULL);
    ksu_syscall_table_hook(__NR_newfstatat, (syscall_fn_t)ksu_legacy_wrap_newfstatat, NULL);
    ksu_syscall_table_hook(__NR_faccessat, (syscall_fn_t)ksu_legacy_wrap_faccessat, NULL);
}
#endif

void __init ksu_syscall_hook_manager_init(void)
{
    int ret;
    pr_info("hook_manager: ksu_hook_manager_init called\n");

#ifdef CONFIG_KRETPROBES
    syscall_regfunc_rp = init_kretprobe("syscall_regfunc", syscall_regfunc_handler);
    syscall_unregfunc_rp = init_kretprobe("syscall_unregfunc", syscall_unregfunc_handler);
#endif

    // Register syscall hooks via dispatcher
    ksu_register_syscall_hook(__NR_setresuid, ksu_hook_setresuid);
    ksu_register_syscall_hook(__NR_execve, ksu_hook_execve);
    ksu_register_syscall_hook(__NR_execveat, ksu_hook_execveat);
    ksu_register_syscall_hook(__NR_newfstatat, ksu_hook_newfstatat);
    ksu_register_syscall_hook(__NR_faccessat, ksu_hook_faccessat);

#ifdef KSU_LEGACY_DIRECT_SYSCALL_HOOKS
    (void)ret;
    ksu_install_legacy_syscall_hooks();
#elif defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS)
    ret = register_trace_prio_sys_enter(ksu_sys_enter_handler, NULL, INT_MIN);
#ifndef CONFIG_KRETPROBES
    ksu_mark_running_process_locked();
#endif
    if (ret) {
        pr_err("hook_manager: failed to register sys_enter tracepoint: %d\n", ret);
    } else {
        pr_info("hook_manager: sys_enter tracepoint registered\n");
    }
#endif

    ksu_setuid_hook_init();
    ksu_sucompat_init();
}

void __exit ksu_syscall_hook_manager_exit(void)
{
    pr_info("hook_manager: ksu_hook_manager_exit called\n");
#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && !defined(KSU_LEGACY_DIRECT_SYSCALL_HOOKS)
    unregister_trace_sys_enter(ksu_sys_enter_handler, NULL);
    tracepoint_synchronize_unregister();
    pr_info("hook_manager: sys_enter tracepoint unregistered\n");
#endif

#ifdef CONFIG_KRETPROBES
    destroy_kretprobe(&syscall_regfunc_rp);
    destroy_kretprobe(&syscall_unregfunc_rp);
#endif

    ksu_unregister_syscall_hook(__NR_setresuid);
    ksu_unregister_syscall_hook(__NR_execve);
    ksu_unregister_syscall_hook(__NR_execveat);
    ksu_unregister_syscall_hook(__NR_newfstatat);
    ksu_unregister_syscall_hook(__NR_faccessat);

    ksu_syscall_hook_exit();

    ksu_sucompat_exit();
    ksu_setuid_hook_exit();
}
