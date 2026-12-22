#ifndef __KSU_LEGACY_COMPAT_H
#define __KSU_LEGACY_COMPAT_H

#include <linux/version.h>
#include <linux/task_work.h>

/*
 * Compatibility shims for non-GKI vendor kernels (Linux 4.14, e.g. Samsung
 * Exynos 9611 / SM-M215F). On >= 5.9 the task_work add flags are an enum
 * (TWA_RESUME); 4.14 takes a bool where true means "return to userspace".
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#endif

/* "fallthrough;" statement attribute was introduced in 5.4. */
#ifndef fallthrough
#define fallthrough ((void)0)
#endif

#endif /* __KSU_LEGACY_COMPAT_H */
