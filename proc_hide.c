#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <log.h>
#include <ksyms.h>
#include <kbtf.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <kputils.h>
#include <linux/sched.h>
#include <asm/ptrace.h>
#include <asm/current.h>
#ifndef AG_DEBUG
#define AG_DEBUG 0
#endif
#if !AG_DEBUG
#undef pr_info
#define pr_info(...) do { } while (0)
#endif

/* kallsyms syscall-wrapper prefix for the build target arch. */
#if defined(__aarch64__)
#define PH_SYSCALL_PREFIX "__arm64_sys_"
#elif defined(__x86_64__)
#define PH_SYSCALL_PREFIX "__x64_sys_"
#else
#error "proc-hide: unknown arch; add its syscall wrapper prefix"
#endif
#define PH_SYS(name) (PH_SYSCALL_PREFIX #name)

KPM_NAME("proc-hide");
KPM_VERSION("0.0.3");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("ikun8817");
KPM_DESCRIPTION("proc_hide: hide registered processes from /proc and pid probe syscalls");

static hook_err_t (*volatile tfp_hook)(void *, void *, void **) = hook;
static void (*volatile tfp_unhook)(void *) = unhook;
static unsigned long (*volatile tfp_kallsyms_lookup_name_by_suffix)(const char *) = kallsyms_lookup_name_by_suffix;
#define hook tfp_hook
#define unhook tfp_unhook
#define kallsyms_lookup_name_by_suffix tfp_kallsyms_lookup_name_by_suffix
static long (*volatile tfp_compat_strncpy_from_user)(char *, const char *, long) = compat_strncpy_from_user;
#define compat_strncpy_from_user tfp_compat_strncpy_from_user
static int (*volatile tfp_compat_copy_to_user)(void *, const void *, int) = compat_copy_to_user;
#define compat_copy_to_user tfp_compat_copy_to_user
static long (*volatile tfp_kp_btf_member_offset)(const char *, const char *) = kp_btf_member_offset;
#define kp_btf_member_offset tfp_kp_btf_member_offset

static int kp_tgid_offset(void)
{
    const volatile unsigned int *p = (const volatile unsigned int *)(const void *)&task_struct_offset;
    unsigned int w = *p;
    return (int)(short)(w >> 16);
}

static int (*fn_nofault)(void *, const void *, unsigned long);
static void *(*fn_find_get_pid)(int);
static void *(*fn_pid_task)(void *, int);
static void (*fn_put_pid)(void *);
static int (*fn_pid_vnr)(void *);
static int (*fn_getsecid)(void *, unsigned int *);
static int (*fn_send_sig)(int, void *, int);
static int g_ksu_sid;
static int g_comm_off = -1;
#define HID_MAX_PATH 4
static char g_hpath[HID_MAX_PATH][128];
static int g_hpath_n;

static unsigned int g_shm_pid, g_shm_seq;
static unsigned long g_shm_va;
static int g_shm_on;
static int g_st_off = -1;                     /* task_struct.start_boottime offset */
static unsigned long long g_shm_start;        /* start_boottime of registered process */
#define HID_MAX_UID 8
static int g_uid[HID_MAX_UID], g_uid_n;
static int g_cred_off = -1, g_uid_off = -1;   /* task_struct.cred / cred.uid */
static int g_dent_len_off = -1;               /* dentry.d_name.len (BTF) */
static int g_dent_name_off = -1;              /* dentry.d_name.name (BTF) */
static int g_pi_vfs_off = -1;                 /* proc_inode.vfs_inode (BTF) */
static unsigned int g_shm_magic = 0x4b504d21u, g_shm_key = 0x5a3c9e17u;

#define HID_MAX_PID 64
static int g_old_pid[HID_MAX_PID], g_old_n;
static unsigned long long g_old_start[HID_MAX_PID];
static unsigned long long hid_start_of(int pid)
{
    void *p, *t; unsigned long long st = 0;
    if (pid <= 0 || !fn_find_get_pid || !fn_pid_task || g_st_off <= 0) return 0;
    p = fn_find_get_pid(pid);
    if (!p) return 0;
    t = fn_pid_task(p, 0);
    if (t && fn_nofault) fn_nofault(&st, (const void *)((char *)t + g_st_off), 8);
    if (fn_put_pid) fn_put_pid(p);
    return st;
}
static int caller_is_ksu(void)
{
    unsigned int sid = 0;
    if (!g_ksu_sid || !fn_getsecid) return 0;
    fn_getsecid(current, &sid);
    return sid && (int)sid == g_ksu_sid;
}
static int hid_on(void)
{
    if (caller_is_ksu()) return 0;
    return (__atomic_load_n(&g_shm_on, __ATOMIC_RELAXED) && g_shm_pid) || g_uid_n || g_old_n;
}
static int hid_uid_match(int pid)
{
    void *p, *t; int i, rc = 0;
    if (!g_uid_n || !fn_find_get_pid || !fn_pid_task || g_cred_off <= 0 || g_uid_off <= 0) return 0;
    p = fn_find_get_pid(pid);
    if (!p) return 0;
    t = fn_pid_task(p, 0);
    if (t && fn_nofault) {
        unsigned long cred = 0;
        if (!fn_nofault(&cred, (const void *)((char *)t + g_cred_off), 8) && cred) {
            unsigned int u = 0;
            if (!fn_nofault(&u, (const void *)((char *)cred + g_uid_off), 4)) {
                for (i = 0; i < g_uid_n; i++) if (g_uid[i] == (int)u) { rc = 1; break; }
            }
        }
    }
    if (fn_put_pid) fn_put_pid(p);
    return rc;
}
static int hid_pid(int pid)
{
    int i;
    if (pid <= 0 || !hid_on()) return 0;
    if ((unsigned)pid == g_shm_pid) {
        unsigned long long st = hid_start_of(pid);
        if (st && st == g_shm_start) return 1;
    }
    for (i = 0; i < g_old_n; i++) if (g_old_pid[i] == pid) {
        unsigned long long st = hid_start_of(pid);
        if (st && st == g_old_start[i]) return 1;
    }
    if (g_uid_n && hid_uid_match(pid)) return 1;
    return 0;
}
static void hid_remember(int pid)
{
    int i; unsigned long long st;
    if (pid <= 0 || (unsigned)pid == g_shm_pid) return;
    for (i = 0; i < g_old_n; i++) if (g_old_pid[i] == pid) return;
    st = hid_start_of(pid);
    if (!st) return;
    if (g_old_n < HID_MAX_PID) { g_old_pid[g_old_n] = pid; g_old_start[g_old_n] = st; g_old_n++; }
    else { for (i = 1; i < HID_MAX_PID; i++) { g_old_pid[i - 1] = g_old_pid[i]; g_old_start[i - 1] = g_old_start[i]; }
           g_old_pid[HID_MAX_PID - 1] = pid; g_old_start[HID_MAX_PID - 1] = st; }
}
static int hs_len(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int hs_cmp(const char *a, const char *b)
{ int i = 0; for (;; i++) { if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i]; if (!a[i]) return 0; } }
static int hs_ncmp(const char *a, const char *b, int n)
{ int i; for (i = 0; i < n; i++) { if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i]; if (!a[i]) return 0; } return 0; }
static int hs_put(char *b, int p, int cap, const char *s)
{ while (*s && p < cap - 1) b[p++] = *s++; return p; }
static int hs_putu(char *b, int p, int cap, unsigned long long v)
{ char t[24]; int n = 0; if (!v) t[n++] = '0';
  while (v && n < 22) { t[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
  while (n > 0 && p < cap - 1) b[p++] = t[--n]; return p; }
static void hs_comm(int pid, char *out)
{
    out[0] = 0;
    if (fn_find_get_pid && fn_pid_task && fn_nofault && g_comm_off > 0) {
        void *pd = fn_find_get_pid(pid);
        if (pd) { void *t = fn_pid_task(pd, 0);
            if (t) fn_nofault(out, (const void *)((char *)t + g_comm_off), 16);
            if (fn_put_pid) fn_put_pid(pd);
        }
    }
    out[16] = 0;
}
static int hid_list_build(char *b, int cap)
{
    int p = 0, i; char comm[24];
    if (g_shm_pid) {
        hs_comm((int)g_shm_pid, comm);
        p = hs_put(b, p, cap, "pid="); p = hs_putu(b, p, cap, (unsigned long long)g_shm_pid);
        p = hs_put(b, p, cap, " name="); p = hs_put(b, p, cap, comm);
        p = hs_put(b, p, cap, " start="); p = hs_putu(b, p, cap, g_shm_start);
        p = hs_put(b, p, cap, "\n");
    }
    for (i = 0; i < g_old_n; i++) {
        hs_comm(g_old_pid[i], comm);
        p = hs_put(b, p, cap, "pid="); p = hs_putu(b, p, cap, (unsigned long long)g_old_pid[i]);
        p = hs_put(b, p, cap, " name="); p = hs_put(b, p, cap, comm);
        p = hs_put(b, p, cap, " start="); p = hs_putu(b, p, cap, g_old_start[i]);
        p = hs_put(b, p, cap, "\n");
    }
    for (i = 0; i < g_uid_n; i++) {
        p = hs_put(b, p, cap, "uid="); p = hs_putu(b, p, cap, (unsigned long long)g_uid[i]); p = hs_put(b, p, cap, "\n");
    }
    for (i = 0; i < g_hpath_n; i++) {
        p = hs_put(b, p, cap, "path="); p = hs_put(b, p, cap, g_hpath[i]); p = hs_put(b, p, cap, "\n");
    }
    if (!p) p = hs_put(b, p, cap, "none\n");
    return p;
}
static void *hm_execve_p, *hm_execveat_p;
static void hide_if_path(const char *upath)
{
    char b[128]; long n; int i;
    if (!g_hpath_n || !upath || !compat_strncpy_from_user) return;
    n = compat_strncpy_from_user(b, upath, 127);
    if (n <= 0) return;
    b[n] = 0;
    for (i = 0; i < g_hpath_n; i++) {
        const char *p = g_hpath[i]; int pl = hs_len(p), m = 0;
        if (pl <= 0) continue;
        if (p[pl - 1] == '*') m = hs_ncmp(b, p, pl - 1) == 0;
        else if (p[pl - 1] == '/') m = hs_ncmp(b, p, pl) == 0;
        else m = hs_cmp(b, p) == 0;
        if (m) {
            int off = kp_tgid_offset();
            if (off > 0) { int tg = *(int *)((char *)current + off); if (tg > 0) hid_remember(tg); }
            break;
        }
    }
}
static void hh_execve_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (g_hpath_n && r && !caller_is_ksu()) hide_if_path((const char *)r->user_regs.regs[0]);
}
static void hh_execveat_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (g_hpath_n && r && !caller_is_ksu()) hide_if_path((const char *)r->user_regs.regs[1]);
}

static int hid_tg_of(int tid)
{
    void *p, *t; int tg = 0;
    if (tid <= 0 || !hid_on() || !fn_find_get_pid || !fn_pid_task) return 0;
    p = fn_find_get_pid((int)tid);
    if (!p) return 0;
    t = fn_pid_task(p, 0);
    if (t && kp_tgid_offset() > 0)
        tg = *(int *)((char *)t + kp_tgid_offset());
    if (fn_put_pid) fn_put_pid(p);
    return tg;
}
static int hid_tid(int tid) { int tg = hid_tg_of(tid); return tg > 0 && hid_pid(tg); }
static int hid_any(int pid) { return pid > 0 && (hid_pid(pid) || hid_tid(pid)); }

static int hid_path_c(char *b)
{
    char out[80]; int ol = 0, i = 0;
    while (b[i]) {
        while (b[i] == '/') i++;
        int j = i;
        while (b[j] && b[j] != '/') j++;
        int len = j - i;
        if (len <= 0) break;
        if (len == 1 && b[i] == '.') { i = j; continue; }
        if (len == 2 && b[i] == '.' && b[i + 1] == '.') {
            while (ol > 0 && out[ol - 1] != '/') ol--;
            if (ol > 0) ol--;
            i = j; continue;
        }
        if (ol + 1 + len >= (int)sizeof(out) - 1) break;
        out[ol++] = '/';
        for (int k = 0; k < len; k++) out[ol++] = b[i + k];
        i = j;
    }
    out[ol] = 0;
    if (out[0] == '/' && out[1] == 'p' && out[2] == 'r' && out[3] == 'o' && out[4] == 'c' && out[5] == '/') {
        const char *q = out + 6; int v = 0, d = 0;
        while (*q >= '0' && *q <= '9' && d < 7) { v = v * 10 + (*q - '0'); q++; d++; }
        if (d && (*q == 0 || *q == '/') && (hid_pid(v) || hid_tid(v))) return 1;
    }
    { int p; for (p = 1; out[p]; p++) {
        if (out[p] == 'p' && out[p + 1] == 'i' && out[p + 2] == 'd' && out[p + 3] == '_') {
            const char *q = out + p + 4; int v = 0, d = 0;
            while (*q >= '0' && *q <= '9' && d < 7) { v = v * 10 + (*q - '0'); q++; d++; }
            if (d && (*q == 0 || *q == '/') && (hid_pid(v) || hid_tid(v))) return 1;
            p += 4;
        } } }
    return 0;
}

static int hid_path_u(const char __user *up)
{
    char b[80];
    if (!up) return 0;
    if (compat_strncpy_from_user(b, up, 79) <= 0) return 0;
    b[79] = 0;
    if (b[0] != '/') {
        int v = 0, d = 0, i = 0;
        while (b[i] >= '0' && b[i] <= '9' && d < 7) { v = v * 10 + (b[i] - '0'); i++; d++; }
        if (d && (b[i] == 0 || b[i] == '/') && (hid_pid(v) || hid_tid(v))) return 1;
        return 0;
    }
    return hid_path_c(b);
}

static void *hm_fd64_p, *hm_fstat_p, *hm_statx_p, *hm_pidfd_p, *hm_clk_p, *hm_openat_p, *hm_openat2_p, *hm_faccess_p, *hm_readlink_p, *hm_statfs_p, *hm_bt_p;
static void *hm_prctl_p;
#define HH_SKIP(fargs, v) do { (fargs)->skip_origin = 1; (fargs)->ret = (uint64_t)(v); } while (0)

static void hh_fd64_before(hook_fargs6_t *fargs, void *udata)
{
    const char *name = (const char *)fargs->arg1;
    int namlen = (int)fargs->arg2;
    (void)udata;
    if (hid_on() && name && namlen > 0) {
        int pid = 0, ok = 1, i;
        if (namlen <= 7) {
            for (i = 0; i < namlen; i++) { if (name[i] < '0' || name[i] > '9') { ok = 0; break; } pid = pid * 10 + (name[i] - '0'); }
            if (ok && namlen > 0 && (hid_pid(pid) || hid_tid(pid))) { HH_SKIP(fargs, 0); return; }
        }
        if (namlen > 4 && namlen <= 11 && name[0] == 'p' && name[1] == 'i' && name[2] == 'd' && name[3] == '_') {
            int v = 0, d = 0;
            for (i = 4; i < namlen; i++) { if (name[i] < '0' || name[i] > '9') { d = 0; break; } v = v * 10 + (name[i] - '0'); d++; }
            if (d && hid_pid(v)) { HH_SKIP(fargs, 0); return; }
        }
    }
}

static void hh_fstat_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_statx_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_pidfd_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_any((int)r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_clk_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int clk = (int)r->user_regs.regs[0];
        if ((clk & 3) == 2) { int pid = ~(clk >> 3); if (hid_any(pid)) HH_SKIP(fargs, -3); }
    }
}
static void hh_openat_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_openat2_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_faccess_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_readlink_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) HH_SKIP(fargs, -2);
}
static void hh_statfs_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[0])) HH_SKIP(fargs, -2);
}
static void hh_bt_before(hook_fargs5_t *fargs, void *udata)
{
    void *tr = (void *)fargs->arg2;
    int reply = (int)fargs->arg3;
    (void)udata;
    if (!reply && tr) {
        unsigned int *cp = (unsigned int *)((char *)tr + 16);
        if (*cp == 0x6f696665u) *cp = 0;
    }
}

static void hh_prctl_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (!r) return;
    if ((uint32_t)r->user_regs.regs[0] == 0x4b505247) {
        pr_info("proc-hide: prctl register va=%#lx magic=%#x key=%#x tg=%d\n", (unsigned long)r->user_regs.regs[1], (unsigned)r->user_regs.regs[2], (unsigned)r->user_regs.regs[3], kp_tgid_offset());
        unsigned long va = (unsigned long)r->user_regs.regs[1];
        unsigned int magic = (unsigned int)r->user_regs.regs[2];
        unsigned int key = (unsigned int)r->user_regs.regs[3];
        int tg = 0;
        if (kp_tgid_offset() > 0)
            tg = *(int *)((char *)current + kp_tgid_offset());
        if (tg > 0 && va) {
            if (g_shm_pid && (unsigned)g_shm_pid != (unsigned)tg) hid_remember((int)g_shm_pid);
            g_shm_pid = (unsigned)tg; g_shm_va = va; g_shm_seq = 0;
            g_shm_start = hid_start_of(tg);
            g_shm_magic = magic; g_shm_key = key;
            __atomic_store_n(&g_shm_on, 1, __ATOMIC_RELEASE);
            fargs->skip_origin = 1;
            fargs->ret = 0;
            return;
        }
        fargs->skip_origin = 1;
        fargs->ret = (uint64_t)-1;
        return;
    }
}

/* ---- extra proc_hide: VFS lookup / fork inheritance / existence probes ---- */
static void *hm_ppl_p;
static void *hm_wut_p;

/* proc_pid_lookup: hides /proc/<pid> at the VFS lookup layer, so symlinks,
 * relative paths, chdir, /proc/self/root/proc/N and compat syscalls all hit it. */
static void hh_ppl_before(hook_fargs3_t *fargs, void *udata)
{
    void *dentry = (void *)fargs->arg1;
    (void)udata;
    if (hid_on() && dentry && fn_nofault) {
        unsigned int len = 0; unsigned long nm = 0;
        fn_nofault(&len, (const void *)((char *)dentry + g_dent_len_off), 4);   /* dentry.d_name.len */
        if (len > 0 && len <= 7) {
            fn_nofault(&nm, (const void *)((char *)dentry + g_dent_name_off), 8); /* dentry.d_name.name */
            if (nm) {
                int v = 0, ok = 1; unsigned int i;
                for (i = 0; i < len; i++) {
                    unsigned char c = 0;
                    fn_nofault(&c, (const void *)(nm + i), 1);
                    if (c < '0' || c > '9') { ok = 0; break; }
                    v = v * 10 + (c - '0');
                }
                if (ok && v > 0) {
                    int me = 0, tv = 0;
                    if (kp_tgid_offset() > 0) me = *(int *)((char *)current + kp_tgid_offset());
                    tv = hid_tg_of(v);
                    if (v != me && tv != me && (hid_pid(v) || (tv > 0 && hid_pid(tv)))) { HH_SKIP(fargs, -2); return; }
                }
            }
        }
    }
}

static void *hm_ppp_p;

/* proc_pid_permission: covers dcache-positive paths (symlink target, cached
 * /proc/<pid> after target touched /proc/self) that never re-enter lookup. */
static void hh_ppp_before(hook_fargs3_t *fargs, void *udata)
{
    void *inode = (void *)fargs->arg1;
    (void)udata;
    if (hid_on() && inode && fn_nofault && fn_pid_vnr) {
        unsigned long pidp = 0;
        fn_nofault(&pidp, (const void *)((char *)inode - g_pi_vfs_off), 8); /* proc_inode vfs_inode -> proc_inode.pid */
        if (pidp) {
            int v = fn_pid_vnr((void *)pidp);
            if (v > 0) {
                int me = 0, tv = hid_tg_of(v);
                if (kp_tgid_offset() > 0) me = *(int *)((char *)current + kp_tgid_offset());
                if (v != me && tv != me && (hid_pid(v) || (tv > 0 && hid_pid(tv)))) { HH_SKIP(fargs, -2); return; }
            }
        }
    }
}

static void hh_wut_before(hook_fargs1_t *fargs, void *udata)
{
    void *p = (void *)fargs->arg0;
    (void)udata;
    if (hid_on() && p && kp_tgid_offset() > 0) {
        int me = *(int *)((char *)current + kp_tgid_offset());
        if (me > 0 && hid_pid(me)) {
            int cg = 0;
            fn_nofault(&cg, (const void *)((char *)p + kp_tgid_offset()), 4);
            if (cg > 0) hid_remember(cg);
        }
    }
}

static void *hm_kill_p, *hm_tgkill_p, *hm_sga_p, *hm_sgs_p, *hm_sss_p, *hm_gpri_p, *hm_spri_p;
static void *hm_prl_p, *hm_iog_p, *hm_ios_p, *hm_pvr_p, *hm_pvw_p;

static void hh_kill_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int pid = (int)r->user_regs.regs[0];
        if (hid_any(pid)) { HH_SKIP(fargs, -3); return; }
        if (pid < -1 && hid_pid(-pid)) { HH_SKIP(fargs, -3); return; }
    }
}
static void hh_tgkill_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int tg = (int)r->user_regs.regs[0], tid = (int)r->user_regs.regs[1];
        if (tg > 0 && hid_pid(tg)) { HH_SKIP(fargs, -3); return; }
        if (tid > 0 && hid_tid(tid)) { HH_SKIP(fargs, -3); return; }
    }
}
static void hh_sga_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}
static void hh_sgs_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}
static void hh_sss_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}
static void hh_gpri_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1];
        if ((which == 0 && hid_any(who)) || (which == 1 && who > 0 && hid_pid(who))) HH_SKIP(fargs, -3);
    }
}
static void hh_spri_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1];
        if ((which == 0 && hid_any(who)) || (which == 1 && who > 0 && hid_pid(who))) HH_SKIP(fargs, -3);
    }
}
static void hh_prl_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}
static void hh_iog_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1];
        if ((which == 1 && hid_any(who)) || (which == 2 && who > 0 && hid_pid(who))) HH_SKIP(fargs, -3);
    }
}
static void hh_ios_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) {
        int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1];
        if ((which == 1 && hid_any(who)) || (which == 2 && who > 0 && hid_pid(who))) HH_SKIP(fargs, -3);
    }
}
static void hh_pvr_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}
static void hh_pvw_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) HH_SKIP(fargs, -3); }
}


/* ---- remaining pid-existence probes (non-root reachable) ---- */
static int hid_pidarg(unsigned long v)
{
    int pid = (int)v;
    if (pid <= 0) return 0;
    return hid_any(pid);
}

static void *hm_gpgid_p, *hm_gsid_p, *hm_sgparam_p, *hm_ssparam_p, *hm_srrgi_p, *hm_ssa_p;
static void *hm_sgattr_p, *hm_ssattr_p, *hm_grl_p, *hm_kcmp_p, *hm_rtgsi_p, *hm_ptrace_p, *hm_peo_p;

static void hh_gpgid_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_gsid_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_sgparam_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_ssparam_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_srrgi_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_ssa_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_sgattr_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_ssattr_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_grl_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_kcmp_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && (hid_pidarg(r->user_regs.regs[0]) || hid_pidarg(r->user_regs.regs[1]))) HH_SKIP(fargs, -3);
}
static void hh_rtgsi_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && (hid_pidarg(r->user_regs.regs[0]) || hid_pidarg(r->user_regs.regs[1]))) HH_SKIP(fargs, -3);
}
static void hh_ptrace_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[1])) HH_SKIP(fargs, -3);
}
static void hh_peo_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[1])) HH_SKIP(fargs, -3);
}


/* ---- last app-reachable pid probes: tkill / rt_sigqueueinfo / setpgid ---- */
static void *hm_tkill_p, *hm_rtsq_p, *hm_setpgid_p;
static void hh_tkill_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_rtsq_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}
static void hh_setpgid_before(hook_fargs1_t *fargs, void *udata)
{
    struct pt_regs *r = (struct pt_regs *)fargs->arg0;
    (void)udata;
    if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) HH_SKIP(fargs, -3);
}

#define HH_WRAP(p, n, cb) do { if (p) hook_wrap((p), (n), (void *)(cb), NULL, NULL); } while (0)

static void hide_hooks_install(void)
{
    hm_fd64_p = (void *)kallsyms_lookup_name_by_suffix("filldir64");
    hm_fstat_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(newfstatat));
    hm_statx_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(statx));
    hm_pidfd_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(pidfd_open));
    hm_clk_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(clock_gettime));
    hm_openat_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(openat));
    hm_openat2_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(openat2));
    hm_faccess_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(faccessat));
    hm_readlink_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(readlinkat));
    hm_statfs_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(statfs));
    hm_bt_p = (void *)kallsyms_lookup_name_by_suffix("binder_transaction");
    hm_prctl_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(prctl));
    if (hm_prctl_p) { hook_err_t ep = hook_wrap(hm_prctl_p, 1, (void *)hh_prctl_before, NULL, NULL); pr_info("proc-hide: prctl hook p=%px err=%ld\n", hm_prctl_p, (long)ep); }
    hm_ppl_p = (void *)kallsyms_lookup_name_by_suffix("proc_pid_lookup");
    if (hm_ppl_p) HH_WRAP(hm_ppl_p, 3, hh_ppl_before);
    hm_wut_p = (void *)kallsyms_lookup_name_by_suffix("wake_up_new_task");
    if (hm_wut_p) HH_WRAP(hm_wut_p, 1, hh_wut_before);
    hm_ppp_p = (void *)kallsyms_lookup_name_by_suffix("proc_pid_permission");
    if (hm_ppp_p) HH_WRAP(hm_ppp_p, 3, hh_ppp_before);
    hm_kill_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(kill));
    if (hm_kill_p) HH_WRAP(hm_kill_p, 1, hh_kill_before);
    hm_tgkill_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(tgkill));
    if (hm_tgkill_p) HH_WRAP(hm_tgkill_p, 1, hh_tgkill_before);
    hm_sga_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_getaffinity));
    if (hm_sga_p) HH_WRAP(hm_sga_p, 1, hh_sga_before);
    hm_sgs_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_getscheduler));
    if (hm_sgs_p) HH_WRAP(hm_sgs_p, 1, hh_sgs_before);
    hm_sss_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_setscheduler));
    if (hm_sss_p) HH_WRAP(hm_sss_p, 1, hh_sss_before);
    hm_gpri_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(getpriority));
    if (hm_gpri_p) HH_WRAP(hm_gpri_p, 1, hh_gpri_before);
    hm_spri_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(setpriority));
    if (hm_spri_p) HH_WRAP(hm_spri_p, 1, hh_spri_before);
    hm_prl_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(prlimit64));
    if (hm_prl_p) HH_WRAP(hm_prl_p, 1, hh_prl_before);
    hm_iog_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(ioprio_get));
    if (hm_iog_p) HH_WRAP(hm_iog_p, 1, hh_iog_before);
    hm_ios_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(ioprio_set));
    if (hm_ios_p) HH_WRAP(hm_ios_p, 1, hh_ios_before);
    hm_pvr_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(process_vm_readv));
    if (hm_pvr_p) HH_WRAP(hm_pvr_p, 1, hh_pvr_before);
    hm_pvw_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(process_vm_writev));
    if (hm_pvw_p) HH_WRAP(hm_pvw_p, 1, hh_pvw_before);
    hm_gpgid_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(getpgid));
    if (hm_gpgid_p) HH_WRAP(hm_gpgid_p, 1, hh_gpgid_before);
    hm_gsid_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(getsid));
    if (hm_gsid_p) HH_WRAP(hm_gsid_p, 1, hh_gsid_before);
    hm_sgparam_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_getparam));
    if (hm_sgparam_p) HH_WRAP(hm_sgparam_p, 1, hh_sgparam_before);
    hm_ssparam_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_setparam));
    if (hm_ssparam_p) HH_WRAP(hm_ssparam_p, 1, hh_ssparam_before);
    hm_srrgi_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_rr_get_interval));
    if (hm_srrgi_p) HH_WRAP(hm_srrgi_p, 1, hh_srrgi_before);
    hm_ssa_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_setaffinity));
    if (hm_ssa_p) HH_WRAP(hm_ssa_p, 1, hh_ssa_before);
    hm_sgattr_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_getattr));
    if (hm_sgattr_p) HH_WRAP(hm_sgattr_p, 1, hh_sgattr_before);
    hm_ssattr_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(sched_setattr));
    if (hm_ssattr_p) HH_WRAP(hm_ssattr_p, 1, hh_ssattr_before);
    hm_grl_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(get_robust_list));
    if (hm_grl_p) HH_WRAP(hm_grl_p, 1, hh_grl_before);
    hm_kcmp_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(kcmp));
    if (hm_kcmp_p) HH_WRAP(hm_kcmp_p, 1, hh_kcmp_before);
    hm_rtgsi_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(rt_tgsigqueueinfo));
    if (hm_rtgsi_p) HH_WRAP(hm_rtgsi_p, 1, hh_rtgsi_before);
    hm_ptrace_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(ptrace));
    if (hm_ptrace_p) HH_WRAP(hm_ptrace_p, 1, hh_ptrace_before);
    hm_peo_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(perf_event_open));
    if (hm_peo_p) HH_WRAP(hm_peo_p, 1, hh_peo_before);
    hm_tkill_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(tkill));
    if (hm_tkill_p) HH_WRAP(hm_tkill_p, 1, hh_tkill_before);
    hm_rtsq_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(rt_sigqueueinfo));
    if (hm_rtsq_p) HH_WRAP(hm_rtsq_p, 1, hh_rtsq_before);
    hm_setpgid_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(setpgid));
    if (hm_setpgid_p) HH_WRAP(hm_setpgid_p, 1, hh_setpgid_before);
    pr_info("proc-hide: hide2 hooks ppl=%d wut=%d kill=%d tgk=%d sga=%d sgs=%d sss=%d gpri=%d spri=%d prl=%d iog=%d ios=%d pvr=%d pvw=%d\n",
            hm_ppl_p ? 1 : 0, hm_wut_p ? 1 : 0, hm_kill_p ? 1 : 0, hm_tgkill_p ? 1 : 0, hm_sga_p ? 1 : 0, hm_sgs_p ? 1 : 0, hm_sss_p ? 1 : 0,
            hm_gpri_p ? 1 : 0, hm_spri_p ? 1 : 0, hm_prl_p ? 1 : 0, hm_iog_p ? 1 : 0, hm_ios_p ? 1 : 0, hm_pvr_p ? 1 : 0, hm_pvw_p ? 1 : 0);
    if (hm_fd64_p) HH_WRAP(hm_fd64_p, 6, hh_fd64_before);
    if (hm_fstat_p) HH_WRAP(hm_fstat_p, 1, hh_fstat_before);
    if (hm_statx_p) HH_WRAP(hm_statx_p, 1, hh_statx_before);
    if (hm_pidfd_p) HH_WRAP(hm_pidfd_p, 1, hh_pidfd_before);
    if (hm_clk_p) HH_WRAP(hm_clk_p, 1, hh_clk_before);
    if (hm_openat_p) HH_WRAP(hm_openat_p, 1, hh_openat_before);
    if (hm_openat2_p) HH_WRAP(hm_openat2_p, 1, hh_openat2_before);
    if (hm_faccess_p) HH_WRAP(hm_faccess_p, 1, hh_faccess_before);
    if (hm_readlink_p) HH_WRAP(hm_readlink_p, 1, hh_readlink_before);
    if (hm_statfs_p) HH_WRAP(hm_statfs_p, 1, hh_statfs_before);
    if (hm_bt_p) HH_WRAP(hm_bt_p, 5, hh_bt_before);
    hm_execve_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(execve));
    if (hm_execve_p) HH_WRAP(hm_execve_p, 1, hh_execve_before);
    hm_execveat_p = (void *)kallsyms_lookup_name_by_suffix(PH_SYS(execveat));
    if (hm_execveat_p) HH_WRAP(hm_execveat_p, 1, hh_execveat_before);
    pr_info("proc-hide: hide hooks fd=%d fs=%d sx=%d pf=%d clk=%d oa=%d oa2=%d fac=%d rl=%d sf=%d bt=%d\\n",
            hm_fd64_p ? 1 : 0, hm_fstat_p ? 1 : 0, hm_statx_p ? 1 : 0, hm_pidfd_p ? 1 : 0, hm_clk_p ? 1 : 0,
            hm_openat_p ? 1 : 0, hm_openat2_p ? 1 : 0, hm_faccess_p ? 1 : 0, hm_readlink_p ? 1 : 0, hm_statfs_p ? 1 : 0, hm_bt_p ? 1 : 0);
    {
        void **ps[] = { &hm_fd64_p, &hm_fstat_p, &hm_statx_p, &hm_pidfd_p, &hm_clk_p, &hm_openat_p, &hm_openat2_p, &hm_faccess_p, &hm_readlink_p, &hm_statfs_p, &hm_bt_p, &hm_prctl_p,
                        &hm_ppl_p, &hm_wut_p, &hm_ppp_p,
                        &hm_kill_p, &hm_tgkill_p, &hm_sga_p, &hm_sgs_p, &hm_sss_p, &hm_gpri_p, &hm_spri_p,
                        &hm_prl_p, &hm_iog_p, &hm_ios_p, &hm_pvr_p, &hm_pvw_p,
                        &hm_gpgid_p, &hm_gsid_p, &hm_sgparam_p, &hm_ssparam_p, &hm_srrgi_p, &hm_ssa_p, &hm_sgattr_p, &hm_ssattr_p, &hm_grl_p, &hm_kcmp_p, &hm_rtgsi_p, &hm_ptrace_p, &hm_peo_p,
                        &hm_tkill_p, &hm_rtsq_p, &hm_setpgid_p,
                        &hm_execve_p, &hm_execveat_p };
        int i, got = 0, tot = (int)(sizeof ps / sizeof ps[0]);
        for (i = 0; i < tot; i++) if (*ps[i]) got++;
        printk("proc-hide: hooks %d/%d present\n", got, tot);
    }
}

static void hide_hooks_remove(void)
{
    if (hm_fd64_p) hook_unwrap(hm_fd64_p, (void *)hh_fd64_before, NULL);
    if (hm_fstat_p) hook_unwrap(hm_fstat_p, (void *)hh_fstat_before, NULL);
    if (hm_statx_p) hook_unwrap(hm_statx_p, (void *)hh_statx_before, NULL);
    if (hm_pidfd_p) hook_unwrap(hm_pidfd_p, (void *)hh_pidfd_before, NULL);
    if (hm_clk_p) hook_unwrap(hm_clk_p, (void *)hh_clk_before, NULL);
    if (hm_openat_p) hook_unwrap(hm_openat_p, (void *)hh_openat_before, NULL);
    if (hm_openat2_p) hook_unwrap(hm_openat2_p, (void *)hh_openat2_before, NULL);
    if (hm_faccess_p) hook_unwrap(hm_faccess_p, (void *)hh_faccess_before, NULL);
    if (hm_readlink_p) hook_unwrap(hm_readlink_p, (void *)hh_readlink_before, NULL);
    if (hm_statfs_p) hook_unwrap(hm_statfs_p, (void *)hh_statfs_before, NULL);
    if (hm_bt_p) hook_unwrap(hm_bt_p, (void *)hh_bt_before, NULL);
    if (hm_prctl_p) hook_unwrap(hm_prctl_p, (void *)hh_prctl_before, NULL);
    if (hm_ppl_p) hook_unwrap(hm_ppl_p, (void *)hh_ppl_before, NULL);
    if (hm_wut_p) hook_unwrap(hm_wut_p, (void *)hh_wut_before, NULL);
    if (hm_ppp_p) hook_unwrap(hm_ppp_p, (void *)hh_ppp_before, NULL);
    if (hm_kill_p) hook_unwrap(hm_kill_p, (void *)hh_kill_before, NULL);
    if (hm_tgkill_p) hook_unwrap(hm_tgkill_p, (void *)hh_tgkill_before, NULL);
    if (hm_sga_p) hook_unwrap(hm_sga_p, (void *)hh_sga_before, NULL);
    if (hm_sgs_p) hook_unwrap(hm_sgs_p, (void *)hh_sgs_before, NULL);
    if (hm_sss_p) hook_unwrap(hm_sss_p, (void *)hh_sss_before, NULL);
    if (hm_gpri_p) hook_unwrap(hm_gpri_p, (void *)hh_gpri_before, NULL);
    if (hm_spri_p) hook_unwrap(hm_spri_p, (void *)hh_spri_before, NULL);
    if (hm_prl_p) hook_unwrap(hm_prl_p, (void *)hh_prl_before, NULL);
    if (hm_iog_p) hook_unwrap(hm_iog_p, (void *)hh_iog_before, NULL);
    if (hm_ios_p) hook_unwrap(hm_ios_p, (void *)hh_ios_before, NULL);
    if (hm_pvr_p) hook_unwrap(hm_pvr_p, (void *)hh_pvr_before, NULL);
    if (hm_pvw_p) hook_unwrap(hm_pvw_p, (void *)hh_pvw_before, NULL);
    if (hm_gpgid_p) hook_unwrap(hm_gpgid_p, (void *)hh_gpgid_before, NULL);
    if (hm_gsid_p) hook_unwrap(hm_gsid_p, (void *)hh_gsid_before, NULL);
    if (hm_sgparam_p) hook_unwrap(hm_sgparam_p, (void *)hh_sgparam_before, NULL);
    if (hm_ssparam_p) hook_unwrap(hm_ssparam_p, (void *)hh_ssparam_before, NULL);
    if (hm_srrgi_p) hook_unwrap(hm_srrgi_p, (void *)hh_srrgi_before, NULL);
    if (hm_ssa_p) hook_unwrap(hm_ssa_p, (void *)hh_ssa_before, NULL);
    if (hm_sgattr_p) hook_unwrap(hm_sgattr_p, (void *)hh_sgattr_before, NULL);
    if (hm_ssattr_p) hook_unwrap(hm_ssattr_p, (void *)hh_ssattr_before, NULL);
    if (hm_grl_p) hook_unwrap(hm_grl_p, (void *)hh_grl_before, NULL);
    if (hm_kcmp_p) hook_unwrap(hm_kcmp_p, (void *)hh_kcmp_before, NULL);
    if (hm_rtgsi_p) hook_unwrap(hm_rtgsi_p, (void *)hh_rtgsi_before, NULL);
    if (hm_ptrace_p) hook_unwrap(hm_ptrace_p, (void *)hh_ptrace_before, NULL);
    if (hm_peo_p) hook_unwrap(hm_peo_p, (void *)hh_peo_before, NULL);
    if (hm_tkill_p) hook_unwrap(hm_tkill_p, (void *)hh_tkill_before, NULL);
    if (hm_rtsq_p) hook_unwrap(hm_rtsq_p, (void *)hh_rtsq_before, NULL);
    if (hm_setpgid_p) hook_unwrap(hm_setpgid_p, (void *)hh_setpgid_before, NULL);
    if (hm_execve_p) hook_unwrap(hm_execve_p, (void *)hh_execve_before, NULL);
    if (hm_execveat_p) hook_unwrap(hm_execveat_p, (void *)hh_execveat_before, NULL);
}

static void *ph_lookup_any(const char *const *names)
{
    int i;
    for (i = 0; names[i]; i++) {
        void *p = (void *)kallsyms_lookup_name_by_suffix(names[i]);
        if (p) return p;
    }
    return 0;
}

static long proc_hide_init(const char *args, const char *event, void *__user r)
{
    int missing = 0;
    static const char *const nofault_names[] = { "copy_from_kernel_nofault", "probe_kernel_read", 0 };
    static const char *const secid_names[] = { "security_task_getsecid_subj", "security_task_getsecid", 0 };
    (void)args; (void)event; (void)r;
    printk("proc-hide: init enter\n");
    fn_nofault = (int (*)(void *, const void *, unsigned long))ph_lookup_any(nofault_names);
    fn_find_get_pid = (void *(*)(int))kallsyms_lookup_name_by_suffix("find_get_pid");
    fn_pid_task = (void *(*)(void *, int))kallsyms_lookup_name_by_suffix("pid_task");
    fn_put_pid = (void (*)(void *))kallsyms_lookup_name_by_suffix("put_pid");
    fn_pid_vnr = (int (*)(void *))kallsyms_lookup_name_by_suffix("pid_vnr");
    fn_getsecid = (int (*)(void *, unsigned int *))ph_lookup_any(secid_names);
    fn_send_sig = (int (*)(int, void *, int))kallsyms_lookup_name_by_suffix("send_sig");
    g_comm_off = (int)kp_btf_member_offset("task_struct", "comm");
    g_st_off = (int)kp_btf_member_offset("task_struct", "start_boottime");
    g_cred_off = (int)kp_btf_member_offset("task_struct", "cred");
    g_uid_off = (int)kp_btf_member_offset("cred", "uid");
    {
        int dname = (int)kp_btf_member_offset("dentry", "d_name");
        int qlen = (int)kp_btf_member_offset("qstr", "len");
        int qname = (int)kp_btf_member_offset("qstr", "name");
        g_dent_len_off = (dname >= 0 && qlen >= 0) ? dname + qlen : -1;
        g_dent_name_off = (dname >= 0 && qname >= 0) ? dname + qname : -1;
        g_pi_vfs_off = (int)kp_btf_member_offset("proc_inode", "vfs_inode");
    }
    printk("proc-hide: offs comm=%#x start=%#x cred=%#x uid=%#x dlen=%#x dname=%#x pivfs=%#x\n",
           g_comm_off, g_st_off, g_cred_off, g_uid_off, g_dent_len_off, g_dent_name_off, g_pi_vfs_off);
    printk("proc-hide: syms nofault=%px fgp=%px pt=%px pp=%px vnr=%px secid=%px\n",
           fn_nofault, fn_find_get_pid, fn_pid_task, fn_put_pid, fn_pid_vnr, fn_getsecid);
#define PH_NEED(cond, what) do { if (!(cond)) { printk("proc-hide: missing required: %s\n", what); missing++; } } while (0)
    PH_NEED(fn_nofault, "copy_from_kernel_nofault");
    PH_NEED(fn_find_get_pid, "find_get_pid");
    PH_NEED(fn_pid_task, "pid_task");
    PH_NEED(fn_put_pid, "put_pid");
    PH_NEED(fn_pid_vnr, "pid_vnr");
    PH_NEED(g_comm_off > 0, "BTF task_struct.comm");
    PH_NEED(g_st_off > 0, "BTF task_struct.start_boottime");
    PH_NEED(g_cred_off > 0, "BTF task_struct.cred");
    PH_NEED(g_uid_off > 0, "BTF cred.uid");
    PH_NEED(g_dent_len_off > 0, "BTF dentry.d_name.len");
    PH_NEED(g_dent_name_off > 0, "BTF dentry.d_name.name");
    PH_NEED(g_pi_vfs_off > 0, "BTF proc_inode.vfs_inode");
    PH_NEED(kp_tgid_offset() > 0, "task_struct_offset (KP)");
#undef PH_NEED
    if (missing) {
        printk("proc-hide: load refused: %d required items missing\n", missing);
        return -1;
    }
    hide_hooks_install();
    {
        const char *what = 0;
        if (!hm_ppl_p) what = "proc_pid_lookup";
        else if (!hm_ppp_p) what = "proc_pid_permission";
        else if (!hm_wut_p) what = "wake_up_new_task";
        else if (!hm_fd64_p) what = "filldir64";
        if (what) {
            printk("proc-hide: missing required hook: %s\n", what);
            printk("proc-hide: load refused\n");
            hide_hooks_remove();
            return -1;
        }
    }
    printk("proc-hide: hooks installed\n");
    return 0;
}

static long proc_hide_exit(void *r)
{
    (void)r;
    hide_hooks_remove();
    printk("proc-hide: exit\n");
    return 0;
}

static long proc_hide_ctl0(const char *a, char *o, int l)
{
    (void)o; (void)l;
    if (!a) return 0;
    if (a[0] == 'q') {
        int i;
        printk("proc-hide: on=%d pid=%u n=%d uids=%d\n", g_shm_on, g_shm_pid, g_old_n, g_uid_n);
        for (i = 0; i < g_uid_n; i++) printk("proc-hide: uid[%d]=%d\n", i, g_uid[i]);
    } else if (a[0] == 'u') {
        int v = 0, i; const char *p = a + 1;
        while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
        if (v > 0) {
            for (i = 0; i < g_uid_n; i++) if (g_uid[i] == v) return 0;
            if (g_uid_n < HID_MAX_UID) g_uid[g_uid_n++] = v;
            printk("proc-hide: add uid %d n=%d\n", v, g_uid_n);
        }
    } else if (a[0] == 'w') {
        unsigned int sid = 0;
        if (fn_getsecid) fn_getsecid(current, &sid);
        g_ksu_sid = (int)sid;
        printk("proc-hide: ksu sid=%u\n", sid);
    } else if (a[0] == 'W') {
        return caller_is_ksu() ? 1 : 0;
    } else if (a[0] == 'l') {
        char buf[1024]; int n = hid_list_build(buf, (int)sizeof buf);
        if (o && l > 0 && compat_copy_to_user) { int m = n < l ? n : l; compat_copy_to_user(o, buf, m); }
        printk("%s", buf);
        return n;
    } else if (a[0] == 'h') {
        int pid = 0; const char *p = a + 1;
        while (*p >= '0' && *p <= '9') { pid = pid * 10 + (*p - '0'); p++; }
        if (pid > 0) hid_remember(pid);
    } else if (a[0] == 'k' || a[0] == 'K') {
        int pid = 0; const char *p = a + 1;
        while (*p >= '0' && *p <= '9') { pid = pid * 10 + (*p - '0'); p++; }
        if (pid > 0 && fn_find_get_pid && fn_pid_task && fn_send_sig) {
            void *pd = fn_find_get_pid(pid);
            if (pd) { void *t = fn_pid_task(pd, 0);
                if (t) fn_send_sig(a[0] == 'K' ? 9 : 15, t, 1);
                if (fn_put_pid) fn_put_pid(pd);
            }
        }
    } else if (a[0] == 'p') {
        const char *p = a + 1; int i = 0;
        if (g_hpath_n < HID_MAX_PATH && p[0]) {
            char *d = g_hpath[g_hpath_n];
            while (p[i] && i < 127) { d[i] = p[i]; i++; }
            d[i] = 0;
            g_hpath_n++;
        }
    } else if (a[0] == 'P') {
        g_hpath_n = 0;
    }
    return 0;
}

KPM_INIT(proc_hide_init);
KPM_EXIT(proc_hide_exit);
KPM_CTL0(proc_hide_ctl0);
