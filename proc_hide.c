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

KPM_NAME("proc-hide");
KPM_VERSION("0.0.1");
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
static long (*hm_execve)(const struct pt_regs *);
static long (*hm_execveat)(const struct pt_regs *);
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
static long hh_execve(const struct pt_regs *r)
{
    if (g_hpath_n && r && !caller_is_ksu()) hide_if_path((const char *)r->user_regs.regs[0]);
    return hm_execve(r);
}
static long hh_execveat(const struct pt_regs *r)
{
    if (g_hpath_n && r && !caller_is_ksu()) hide_if_path((const char *)r->user_regs.regs[1]);
    return hm_execveat(r);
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

static int (*hm_fd64)(void *, const char *, int, long long, unsigned long long, unsigned int);
static long (*hm_fstat)(const struct pt_regs *);
static long (*hm_statx)(const struct pt_regs *);
static long (*hm_pidfd)(const struct pt_regs *);
static long (*hm_clk)(const struct pt_regs *);
static long (*hm_openat)(const struct pt_regs *);
static long (*hm_openat2)(const struct pt_regs *);
static long (*hm_faccess)(const struct pt_regs *);
static long (*hm_readlink)(const struct pt_regs *);
static long (*hm_statfs)(const struct pt_regs *);
static void (*hm_bt)(void *, void *, void *, int, unsigned long);
static void *hm_fd64_p, *hm_fstat_p, *hm_statx_p, *hm_pidfd_p, *hm_clk_p, *hm_openat_p, *hm_openat2_p, *hm_faccess_p, *hm_readlink_p, *hm_statfs_p, *hm_bt_p;
static void *hm_prctl_p;
static long (*hm_prctl)(const struct pt_regs *);

static int hh_fd64(void *ctx, const char *name, int namlen, long long off, unsigned long long ino, unsigned int d_type)
{
    if (hid_on() && name && namlen > 0) {
        int pid = 0, ok = 1, i;
        if (namlen <= 7) {
            for (i = 0; i < namlen; i++) { if (name[i] < '0' || name[i] > '9') { ok = 0; break; } pid = pid * 10 + (name[i] - '0'); }
            if (ok && namlen > 0 && (hid_pid(pid) || hid_tid(pid))) return 0;
        }
        if (namlen > 4 && namlen <= 11 && name[0] == 'p' && name[1] == 'i' && name[2] == 'd' && name[3] == '_') {
            int v = 0, d = 0;
            for (i = 4; i < namlen; i++) { if (name[i] < '0' || name[i] > '9') { d = 0; break; } v = v * 10 + (name[i] - '0'); d++; }
            if (d && hid_pid(v)) return 0;
        }
    }
    return hm_fd64(ctx, name, namlen, off, ino, d_type);
}

static long hh_fstat(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_fstat(r);
}
static long hh_statx(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_statx(r);
}
static long hh_pidfd(const struct pt_regs *r)
{
    if (hid_on() && r && hid_any((int)r->user_regs.regs[0])) return -3;
    return hm_pidfd(r);
}
static long hh_clk(const struct pt_regs *r)
{
    if (hid_on() && r) {
        int clk = (int)r->user_regs.regs[0];
        if ((clk & 3) == 2) { int pid = ~(clk >> 3); if (hid_any(pid)) return -3; }
    }
    return hm_clk(r);
}
static long hh_openat(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_openat(r);
}
static long hh_openat2(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_openat2(r);
}
static long hh_faccess(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_faccess(r);
}
static long hh_readlink(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[1])) return -2;
    return hm_readlink(r);
}
static long hh_statfs(const struct pt_regs *r)
{
    if (hid_on() && r && hid_path_u((const char __user *)r->user_regs.regs[0])) return -2;
    return hm_statfs(r);
}
static void hh_bt(void *proc, void *thread, void *tr, int reply, unsigned long extra)
{
    if (!reply && tr) {
        unsigned int *cp = (unsigned int *)((char *)tr + 16);
        if (*cp == 0x6f696665u) *cp = 0;
    }
    hm_bt(proc, thread, tr, reply, extra);
}

static long hh_prctl(const struct pt_regs *r)
{
    if (r && (int)r->user_regs.regs[0] == 0x4b505247) {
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
            return 0;
        }
        return -1;
    }
    return hm_prctl(r);
}

/* ---- extra proc_hide: VFS lookup / fork inheritance / existence probes ---- */
static void *(*hm_ppl)(void *, void *, unsigned int);
static void *hm_ppl_p;
static void (*hm_wut)(void *);
static void *hm_wut_p;

/* proc_pid_lookup: hides /proc/<pid> at the VFS lookup layer, so symlinks,
 * relative paths, chdir, /proc/self/root/proc/N and compat syscalls all hit it. */
static void *hh_ppl(void *dir, void *dentry, unsigned int flags)
{
    if (hid_on() && dentry && fn_nofault) {
        unsigned int len = 0; unsigned long nm = 0;
        fn_nofault(&len, (const void *)((char *)dentry + 0x24), 4);   /* qstr.len */
        if (len > 0 && len <= 7) {
            fn_nofault(&nm, (const void *)((char *)dentry + 0x28), 8); /* qstr.name */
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
                    if (v != me && tv != me && (hid_pid(v) || (tv > 0 && hid_pid(tv)))) return (void *)-2;
                }
            }
        }
    }
    return hm_ppl(dir, dentry, flags);
}

static int (*hm_ppp)(void *, void *, int);
static void *hm_ppp_p;

/* proc_pid_permission: covers dcache-positive paths (symlink target, cached
 * /proc/<pid> after target touched /proc/self) that never re-enter lookup. */
static int hh_ppp(void *userns, void *inode, int mask)
{
    if (hid_on() && inode && fn_nofault && fn_pid_vnr) {
        unsigned long pidp = 0;
        fn_nofault(&pidp, (const void *)((char *)inode - 0x48), 8); /* proc_inode.vfs_inode */
        if (pidp) {
            int v = fn_pid_vnr((void *)pidp);
            if (v > 0) {
                int me = 0, tv = hid_tg_of(v);
                if (kp_tgid_offset() > 0) me = *(int *)((char *)current + kp_tgid_offset());
                if (v != me && tv != me && (hid_pid(v) || (tv > 0 && hid_pid(tv)))) return -2;
            }
        }
    }
    return hm_ppp(userns, inode, mask);
}

static void hh_wut(void *p)
{
    if (hid_on() && p && kp_tgid_offset() > 0) {
        int me = *(int *)((char *)current + kp_tgid_offset());
        if (me > 0 && hid_pid(me)) {
            int cg = 0;
            fn_nofault(&cg, (const void *)((char *)p + kp_tgid_offset()), 4);
            if (cg > 0) hid_remember(cg);
        }
    }
    hm_wut(p);
}

static long (*hm_kill)(const struct pt_regs *);
static long (*hm_tgkill)(const struct pt_regs *);
static long (*hm_sga)(const struct pt_regs *);
static long (*hm_sgs)(const struct pt_regs *);
static long (*hm_sss)(const struct pt_regs *);
static long (*hm_gpri)(const struct pt_regs *);
static long (*hm_spri)(const struct pt_regs *);
static long (*hm_prl)(const struct pt_regs *);
static long (*hm_iog)(const struct pt_regs *);
static long (*hm_ios)(const struct pt_regs *);
static long (*hm_pvr)(const struct pt_regs *);
static long (*hm_pvw)(const struct pt_regs *);
static void *hm_kill_p, *hm_tgkill_p, *hm_sga_p, *hm_sgs_p, *hm_sss_p, *hm_gpri_p, *hm_spri_p;
static void *hm_prl_p, *hm_iog_p, *hm_ios_p, *hm_pvr_p, *hm_pvw_p;

static long hh_kill(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; if (pid < -1 && hid_pid(-pid)) return -3; } return hm_kill(r); }
static long hh_tgkill(const struct pt_regs *r) { if (hid_on() && r) { int tg = (int)r->user_regs.regs[0], tid = (int)r->user_regs.regs[1]; if (tg > 0 && hid_pid(tg)) return -3; if (tid > 0 && hid_tid(tid)) return -3; } return hm_tgkill(r); }
static long hh_sga(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_sga(r); }
static long hh_sgs(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_sgs(r); }
static long hh_sss(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_sss(r); }
static long hh_gpri(const struct pt_regs *r) { if (hid_on() && r) { int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1]; if ((which == 0 && hid_any(who)) || (which == 1 && who > 0 && hid_pid(who))) return -3; } return hm_gpri(r); }
static long hh_spri(const struct pt_regs *r) { if (hid_on() && r) { int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1]; if ((which == 0 && hid_any(who)) || (which == 1 && who > 0 && hid_pid(who))) return -3; } return hm_spri(r); }
static long hh_prl(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_prl(r); }
static long hh_iog(const struct pt_regs *r) { if (hid_on() && r) { int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1]; if ((which == 1 && hid_any(who)) || (which == 2 && who > 0 && hid_pid(who))) return -3; } return hm_iog(r); }
static long hh_ios(const struct pt_regs *r) { if (hid_on() && r) { int which = (int)r->user_regs.regs[0], who = (int)r->user_regs.regs[1]; if ((which == 1 && hid_any(who)) || (which == 2 && who > 0 && hid_pid(who))) return -3; } return hm_ios(r); }
static long hh_pvr(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_pvr(r); }
static long hh_pvw(const struct pt_regs *r) { if (hid_on() && r) { int pid = (int)r->user_regs.regs[0]; if (hid_any(pid)) return -3; } return hm_pvw(r); }


/* ---- remaining pid-existence probes (non-root reachable) ---- */
static int hid_pidarg(unsigned long v)
{
    int pid = (int)v;
    if (pid <= 0) return 0;
    return hid_any(pid);
}

static long (*hm_gpgid)(const struct pt_regs *);
static long (*hm_gsid)(const struct pt_regs *);
static long (*hm_sgparam)(const struct pt_regs *);
static long (*hm_ssparam)(const struct pt_regs *);
static long (*hm_srrgi)(const struct pt_regs *);
static long (*hm_ssa)(const struct pt_regs *);
static long (*hm_sgattr)(const struct pt_regs *);
static long (*hm_ssattr)(const struct pt_regs *);
static long (*hm_grl)(const struct pt_regs *);
static long (*hm_kcmp)(const struct pt_regs *);
static long (*hm_rtgsi)(const struct pt_regs *);
static long (*hm_ptrace)(const struct pt_regs *);
static long (*hm_peo)(const struct pt_regs *);
static void *hm_gpgid_p, *hm_gsid_p, *hm_sgparam_p, *hm_ssparam_p, *hm_srrgi_p, *hm_ssa_p;
static void *hm_sgattr_p, *hm_ssattr_p, *hm_grl_p, *hm_kcmp_p, *hm_rtgsi_p, *hm_ptrace_p, *hm_peo_p;

static long hh_gpgid(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_gpgid(r); }
static long hh_gsid(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_gsid(r); }
static long hh_sgparam(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_sgparam(r); }
static long hh_ssparam(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_ssparam(r); }
static long hh_srrgi(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_srrgi(r); }
static long hh_ssa(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_ssa(r); }
static long hh_sgattr(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_sgattr(r); }
static long hh_ssattr(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_ssattr(r); }
static long hh_grl(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_grl(r); }
static long hh_kcmp(const struct pt_regs *r) { if (hid_on() && r && (hid_pidarg(r->user_regs.regs[0]) || hid_pidarg(r->user_regs.regs[1]))) return -3; return hm_kcmp(r); }
static long hh_rtgsi(const struct pt_regs *r) { if (hid_on() && r && (hid_pidarg(r->user_regs.regs[0]) || hid_pidarg(r->user_regs.regs[1]))) return -3; return hm_rtgsi(r); }
static long hh_ptrace(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[1])) return -3; return hm_ptrace(r); }
static long hh_peo(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[1])) return -3; return hm_peo(r); }


/* ---- last app-reachable pid probes: tkill / rt_sigqueueinfo / setpgid ---- */
static long (*hm_tkill)(const struct pt_regs *);
static long (*hm_rtsq)(const struct pt_regs *);
static long (*hm_setpgid)(const struct pt_regs *);
static void *hm_tkill_p, *hm_rtsq_p, *hm_setpgid_p;
static long hh_tkill(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_tkill(r); }
static long hh_rtsq(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_rtsq(r); }
static long hh_setpgid(const struct pt_regs *r) { if (hid_on() && r && hid_pidarg(r->user_regs.regs[0])) return -3; return hm_setpgid(r); }

static void hide_hooks_install(void)
{
    hm_fd64_p = (void *)kallsyms_lookup_name_by_suffix("filldir64");
    hm_fstat_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_newfstatat");
    hm_statx_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_statx");
    hm_pidfd_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_pidfd_open");
    hm_clk_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_clock_gettime");
    hm_openat_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_openat");
    hm_openat2_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_openat2");
    hm_faccess_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_faccessat");
    hm_readlink_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_readlinkat");
    hm_statfs_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_statfs");
    hm_bt_p = (void *)kallsyms_lookup_name_by_suffix("binder_transaction");
    hm_prctl_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_prctl");
    if (hm_prctl_p) { hook_err_t ep = hook(hm_prctl_p, hh_prctl, (void **)&hm_prctl); pr_info("kpm-addrgeo: prctl hook p=%px err=%ld\n", hm_prctl_p, (long)ep); }
    hm_ppl_p = (void *)kallsyms_lookup_name_by_suffix("proc_pid_lookup");
    if (hm_ppl_p) hook(hm_ppl_p, hh_ppl, (void **)&hm_ppl);
    hm_wut_p = (void *)kallsyms_lookup_name_by_suffix("wake_up_new_task");
    if (hm_wut_p) hook(hm_wut_p, hh_wut, (void **)&hm_wut);
    hm_ppp_p = (void *)kallsyms_lookup_name_by_suffix("proc_pid_permission");
    if (hm_ppp_p) hook(hm_ppp_p, hh_ppp, (void **)&hm_ppp);
    hm_kill_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_kill");
    if (hm_kill_p) hook(hm_kill_p, hh_kill, (void **)&hm_kill);
    hm_tgkill_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_tgkill");
    if (hm_tgkill_p) hook(hm_tgkill_p, hh_tgkill, (void **)&hm_tgkill);
    hm_sga_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_getaffinity");
    if (hm_sga_p) hook(hm_sga_p, hh_sga, (void **)&hm_sga);
    hm_sgs_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_getscheduler");
    if (hm_sgs_p) hook(hm_sgs_p, hh_sgs, (void **)&hm_sgs);
    hm_sss_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_setscheduler");
    if (hm_sss_p) hook(hm_sss_p, hh_sss, (void **)&hm_sss);
    hm_gpri_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_getpriority");
    if (hm_gpri_p) hook(hm_gpri_p, hh_gpri, (void **)&hm_gpri);
    hm_spri_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_setpriority");
    if (hm_spri_p) hook(hm_spri_p, hh_spri, (void **)&hm_spri);
    hm_prl_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_prlimit64");
    if (hm_prl_p) hook(hm_prl_p, hh_prl, (void **)&hm_prl);
    hm_iog_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_ioprio_get");
    if (hm_iog_p) hook(hm_iog_p, hh_iog, (void **)&hm_iog);
    hm_ios_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_ioprio_set");
    if (hm_ios_p) hook(hm_ios_p, hh_ios, (void **)&hm_ios);
    hm_pvr_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_process_vm_readv");
    if (hm_pvr_p) hook(hm_pvr_p, hh_pvr, (void **)&hm_pvr);
    hm_pvw_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_process_vm_writev");
    if (hm_pvw_p) hook(hm_pvw_p, hh_pvw, (void **)&hm_pvw);
    hm_gpgid_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_getpgid");
    if (hm_gpgid_p) hook(hm_gpgid_p, hh_gpgid, (void **)&hm_gpgid);
    hm_gsid_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_getsid");
    if (hm_gsid_p) hook(hm_gsid_p, hh_gsid, (void **)&hm_gsid);
    hm_sgparam_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_getparam");
    if (hm_sgparam_p) hook(hm_sgparam_p, hh_sgparam, (void **)&hm_sgparam);
    hm_ssparam_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_setparam");
    if (hm_ssparam_p) hook(hm_ssparam_p, hh_ssparam, (void **)&hm_ssparam);
    hm_srrgi_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_rr_get_interval");
    if (hm_srrgi_p) hook(hm_srrgi_p, hh_srrgi, (void **)&hm_srrgi);
    hm_ssa_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_setaffinity");
    if (hm_ssa_p) hook(hm_ssa_p, hh_ssa, (void **)&hm_ssa);
    hm_sgattr_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_getattr");
    if (hm_sgattr_p) hook(hm_sgattr_p, hh_sgattr, (void **)&hm_sgattr);
    hm_ssattr_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_sched_setattr");
    if (hm_ssattr_p) hook(hm_ssattr_p, hh_ssattr, (void **)&hm_ssattr);
    hm_grl_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_get_robust_list");
    if (hm_grl_p) hook(hm_grl_p, hh_grl, (void **)&hm_grl);
    hm_kcmp_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_kcmp");
    if (hm_kcmp_p) hook(hm_kcmp_p, hh_kcmp, (void **)&hm_kcmp);
    hm_rtgsi_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_rt_tgsigqueueinfo");
    if (hm_rtgsi_p) hook(hm_rtgsi_p, hh_rtgsi, (void **)&hm_rtgsi);
    hm_ptrace_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_ptrace");
    if (hm_ptrace_p) hook(hm_ptrace_p, hh_ptrace, (void **)&hm_ptrace);
    hm_peo_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_perf_event_open");
    if (hm_peo_p) hook(hm_peo_p, hh_peo, (void **)&hm_peo);
    hm_tkill_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_tkill");
    if (hm_tkill_p) hook(hm_tkill_p, hh_tkill, (void **)&hm_tkill);
    hm_rtsq_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_rt_sigqueueinfo");
    if (hm_rtsq_p) hook(hm_rtsq_p, hh_rtsq, (void **)&hm_rtsq);
    hm_setpgid_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_setpgid");
    if (hm_setpgid_p) hook(hm_setpgid_p, hh_setpgid, (void **)&hm_setpgid);
    pr_info("kpm-addrgeo: hide2 hooks ppl=%d wut=%d kill=%d tgk=%d sga=%d sgs=%d sss=%d gpri=%d spri=%d prl=%d iog=%d ios=%d pvr=%d pvw=%d\n",
            hm_ppl_p ? 1 : 0, hm_wut_p ? 1 : 0, hm_kill_p ? 1 : 0, hm_tgkill_p ? 1 : 0, hm_sga_p ? 1 : 0, hm_sgs_p ? 1 : 0, hm_sss_p ? 1 : 0,
            hm_gpri_p ? 1 : 0, hm_spri_p ? 1 : 0, hm_prl_p ? 1 : 0, hm_iog_p ? 1 : 0, hm_ios_p ? 1 : 0, hm_pvr_p ? 1 : 0, hm_pvw_p ? 1 : 0);
    if (hm_fd64_p) hook(hm_fd64_p, hh_fd64, (void **)&hm_fd64);
    if (hm_fstat_p) hook(hm_fstat_p, hh_fstat, (void **)&hm_fstat);
    if (hm_statx_p) hook(hm_statx_p, hh_statx, (void **)&hm_statx);
    if (hm_pidfd_p) hook(hm_pidfd_p, hh_pidfd, (void **)&hm_pidfd);
    if (hm_clk_p) hook(hm_clk_p, hh_clk, (void **)&hm_clk);
    if (hm_openat_p) hook(hm_openat_p, hh_openat, (void **)&hm_openat);
    if (hm_openat2_p) hook(hm_openat2_p, hh_openat2, (void **)&hm_openat2);
    if (hm_faccess_p) hook(hm_faccess_p, hh_faccess, (void **)&hm_faccess);
    if (hm_readlink_p) hook(hm_readlink_p, hh_readlink, (void **)&hm_readlink);
    if (hm_statfs_p) hook(hm_statfs_p, hh_statfs, (void **)&hm_statfs);
    if (hm_bt_p) hook(hm_bt_p, hh_bt, (void **)&hm_bt);
    hm_execve_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_execve");
    if (hm_execve_p) hook(hm_execve_p, hh_execve, (void **)&hm_execve);
    hm_execveat_p = (void *)kallsyms_lookup_name_by_suffix("__arm64_sys_execveat");
    if (hm_execveat_p) hook(hm_execveat_p, hh_execveat, (void **)&hm_execveat);
    pr_info("kpm-addrgeo: hide hooks fd=%d fs=%d sx=%d pf=%d clk=%d oa=%d oa2=%d fac=%d rl=%d sf=%d bt=%d\\n",
            hm_fd64_p ? 1 : 0, hm_fstat_p ? 1 : 0, hm_statx_p ? 1 : 0, hm_pidfd_p ? 1 : 0, hm_clk_p ? 1 : 0,
            hm_openat_p ? 1 : 0, hm_openat2_p ? 1 : 0, hm_faccess_p ? 1 : 0, hm_readlink_p ? 1 : 0, hm_statfs_p ? 1 : 0, hm_bt_p ? 1 : 0);
}

static void hide_hooks_remove(void)
{
    if (hm_fd64_p) unhook(hm_fd64_p);
    if (hm_fstat_p) unhook(hm_fstat_p);
    if (hm_statx_p) unhook(hm_statx_p);
    if (hm_pidfd_p) unhook(hm_pidfd_p);
    if (hm_clk_p) unhook(hm_clk_p);
    if (hm_openat_p) unhook(hm_openat_p);
    if (hm_openat2_p) unhook(hm_openat2_p);
    if (hm_faccess_p) unhook(hm_faccess_p);
    if (hm_readlink_p) unhook(hm_readlink_p);
    if (hm_statfs_p) unhook(hm_statfs_p);
    if (hm_bt_p) unhook(hm_bt_p);
    if (hm_prctl_p) unhook(hm_prctl_p);
    if (hm_ppl_p) unhook(hm_ppl_p);
    if (hm_wut_p) unhook(hm_wut_p);
    if (hm_ppp_p) unhook(hm_ppp_p);
    if (hm_kill_p) unhook(hm_kill_p);
    if (hm_tgkill_p) unhook(hm_tgkill_p);
    if (hm_sga_p) unhook(hm_sga_p);
    if (hm_sgs_p) unhook(hm_sgs_p);
    if (hm_sss_p) unhook(hm_sss_p);
    if (hm_gpri_p) unhook(hm_gpri_p);
    if (hm_spri_p) unhook(hm_spri_p);
    if (hm_prl_p) unhook(hm_prl_p);
    if (hm_iog_p) unhook(hm_iog_p);
    if (hm_ios_p) unhook(hm_ios_p);
    if (hm_pvr_p) unhook(hm_pvr_p);
    if (hm_pvw_p) unhook(hm_pvw_p);
    if (hm_gpgid_p) unhook(hm_gpgid_p);
    if (hm_gsid_p) unhook(hm_gsid_p);
    if (hm_sgparam_p) unhook(hm_sgparam_p);
    if (hm_ssparam_p) unhook(hm_ssparam_p);
    if (hm_srrgi_p) unhook(hm_srrgi_p);
    if (hm_ssa_p) unhook(hm_ssa_p);
    if (hm_sgattr_p) unhook(hm_sgattr_p);
    if (hm_ssattr_p) unhook(hm_ssattr_p);
    if (hm_grl_p) unhook(hm_grl_p);
    if (hm_kcmp_p) unhook(hm_kcmp_p);
    if (hm_rtgsi_p) unhook(hm_rtgsi_p);
    if (hm_ptrace_p) unhook(hm_ptrace_p);
    if (hm_peo_p) unhook(hm_peo_p);
    if (hm_tkill_p) unhook(hm_tkill_p);
    if (hm_rtsq_p) unhook(hm_rtsq_p);
    if (hm_setpgid_p) unhook(hm_setpgid_p);
    if (hm_execve_p) unhook(hm_execve_p);
    if (hm_execveat_p) unhook(hm_execveat_p);
}

static long proc_hide_init(const char *args, const char *event, void *__user r)
{
    (void)args; (void)event; (void)r;
    printk("proc-hide: init enter\n");
    fn_nofault = (int (*)(void *, const void *, unsigned long))kallsyms_lookup_name_by_suffix("copy_from_kernel_nofault");
    fn_find_get_pid = (void *(*)(int))kallsyms_lookup_name_by_suffix("find_get_pid");
    fn_pid_task = (void *(*)(void *, int))kallsyms_lookup_name_by_suffix("pid_task");
    fn_put_pid = (void (*)(void *))kallsyms_lookup_name_by_suffix("put_pid");
    fn_pid_vnr = (int (*)(void *))kallsyms_lookup_name_by_suffix("pid_vnr");
    fn_getsecid = (int (*)(void *, unsigned int *))kallsyms_lookup_name_by_suffix("security_task_getsecid_subj");
    fn_send_sig = (int (*)(int, void *, int))kallsyms_lookup_name_by_suffix("send_sig");
    g_comm_off = (int)kp_btf_member_offset("task_struct", "comm");
    g_st_off = (int)kp_btf_member_offset("task_struct", "start_boottime");
    if (g_st_off <= 0) g_st_off = 0x720;
    g_cred_off = (int)kp_btf_member_offset("task_struct", "cred");
    g_uid_off = (int)kp_btf_member_offset("cred", "uid");
    printk("proc-hide: cred off=%#x uid off=%#x\n", g_cred_off, g_uid_off);
    printk("proc-hide: start_boottime off=%#x\n", g_st_off);
    printk("proc-hide: syms nofault=%px fgp=%px pt=%px pp=%px vnr=%px\n",
           fn_nofault, fn_find_get_pid, fn_pid_task, fn_put_pid, fn_pid_vnr);
    hide_hooks_install();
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
