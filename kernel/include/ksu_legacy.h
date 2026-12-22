#ifndef __KSU_LEGACY_COMPAT_H
#define __KSU_LEGACY_COMPAT_H

#include <linux/version.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
#include <linux/kallsyms.h>
#endif

/*
 * Compatibility shims for non-GKI vendor kernels (Linux 4.14, e.g. Samsung
 * Exynos 9611 / SM-M215F).
 */

/* On >= 5.9 the task_work add flags are an enum (TWA_RESUME); 4.14 takes a
 * bool where true means "return to userspace". Samsung's 4.14 does not export
 * task_work_add() to modules, so resolve it through kallsyms_lookup_name(). */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
static inline int ksu_task_work_add(struct task_struct *task, struct callback_head *work, unsigned int mode)
{
    static int (*fn)(struct task_struct *, struct callback_head *, bool);
    if (unlikely(!fn)) {
        fn = (void *)kallsyms_lookup_name("task_work_add");
        if (!fn)
            return -ENOSYS;
    }
    return fn(task, work, mode != 0);
}
#else
static inline int ksu_task_work_add(struct task_struct *task, struct callback_head *work, unsigned int mode)
{
    return task_work_add(task, work, mode);
}
#endif

/* "fallthrough;" statement attribute was introduced in 5.4. */
#ifndef fallthrough
#define fallthrough ((void)0)
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
/* *_nofault user accessors do not exist on 4.14. In process context (syscall
 * hooks, ioctl handlers) plain user copies are safe. */
static inline long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
    return copy_from_user(dst, src, size) ? -EFAULT : 0;
}
static inline long ksu_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
    return copy_to_user(dst, src, size) ? -EFAULT : 0;
}
static inline long ksu_strncpy_from_user_nofault(char *dst, const void __user *src, long count)
{
    return strncpy_from_user(dst, src, count);
}
#ifndef copy_from_user_nofault
#define copy_from_user_nofault ksu_copy_from_user_nofault
#endif
#ifndef copy_to_user_nofault
#define copy_to_user_nofault ksu_copy_to_user_nofault
#endif
#ifndef strncpy_from_user_nofault
#define strncpy_from_user_nofault ksu_strncpy_from_user_nofault
#endif
#endif

/* strscpy_pad() appeared in 4.19. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0)
static inline ssize_t ksu_strscpy_pad(char *dest, const char *src, size_t count)
{
    ssize_t written = strscpy(dest, src, count);
    if (written >= 0 && (size_t)written < count)
        memset(dest + written, 0, count - (size_t)written);
    return written;
}
#ifndef strscpy_pad
#define strscpy_pad ksu_strscpy_pad
#endif
#endif

#endif /* __KSU_LEGACY_COMPAT_H */
