#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sched.h>

#define PH_LINK "/dev/ph_tlink"

static int tpid, ttid, cpid;

static int vis(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { close(fd); return 1; }
    return 0;
}

static void vfile(const char *name, const char *path)
{
    int r = vis(path);
    printf("%-30s %s  [%s]\n", name, r ? "LEAK(open ok)" : "OK(hidden)", path); sync();
}

static void verrno(const char *name, long rc, int e)
{
    int hidden = (rc == -1 && e == ESRCH);
    printf("%-30s %s rc=%ld errno=%d(%s)\n", name, hidden ? "OK(ESRCH)" : "LEAK", rc, e, strerror(e)); sync();
}

int main(int argc, char **argv)
{
    if (argc < 4) { fprintf(stderr, "usage: %s tpid ttid cpid [pgid]\n", argv[0]); return 2; }
    setvbuf(stdout, NULL, _IONBF, 0);
    tpid = atoi(argv[1]); ttid = atoi(argv[2]); cpid = atoi(argv[3]);
    int tpgid = argc > 4 ? atoi(argv[4]) : 0;
    char p[256];

    unlink(PH_LINK);
    int sl = symlink("/proc/0000", PH_LINK); /* placeholder, replace below */
    if (sl == 0) {
        char tgt[64]; snprintf(tgt, sizeof tgt, "/proc/%d", tpid);
        unlink(PH_LINK);
        symlink(tgt, PH_LINK);
    }
    printf("prep symlink %s: %s\n", PH_LINK, sl == 0 ? "ok" : "failed");

    /* drop to non-root euid 2000, keep readproc gid 3009 (so hidepid alone doesn't hide) */
    gid_t gs[1] = { 3009 };
    if (setgroups(1, gs) != 0) perror("setgroups");
    if (setresgid(3009, 3009, 0) != 0) perror("setresgid");
    if (setresuid(2000, 2000, 0) != 0) perror("setresuid");
    printf("uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(), getgid(), getegid());

    { char q[64]; snprintf(q, sizeof q, "/proc/%d/status", tpid); vfile("open /proc/pid/status", q); }
    { char q[64]; snprintf(q, sizeof q, "/proc/%d", tpid); struct stat st; int r = stat(q, &st); printf("%-30s %s\n", "stat /proc/pid", r == 0 ? "LEAK" : "OK(hidden)"); }
    { char q[64]; snprintf(q, sizeof q, "/proc/%d/status", ttid); vfile("open /proc/tid/status", q); }
    { char q[64]; snprintf(q, sizeof q, "/proc/%d/status", cpid); vfile("open /proc/child/status", q); }
    vfile("open /proc/1/root/proc/pid", "/proc/1/root/proc/0000");
    { char q[128]; snprintf(q, sizeof q, "/proc/1/root/proc/%d/status", tpid); vfile("open magic-root path", q); }
    vfile("open /dev symlink/status", PH_LINK "/status");
    vfile("sanity /proc/1/status", "/proc/1/status");
    { char q[64]; snprintf(q, sizeof q, "/proc/%d/status", tpid); vfile("again direct (check)", q); }

    { /* readdir /proc */
        DIR *d = opendir("/proc"); struct dirent *de;
        int st = 0, sc = 0, s1 = 0, n = 0;
        if (d) { while ((de = readdir(d))) { n++;
            if (!strcmp(de->d_name, "1")) s1 = 1;
            if (atoi(de->d_name) == tpid) st = 1;
            if (atoi(de->d_name) == cpid) sc = 1;
        } closedir(d); }
        printf("%-30s %s (entries=%d,pid=%d,child=%d,pid1=%d)\n", "readdir /proc", (st || sc) ? "LEAK" : "OK(hidden)", n, st, sc, s1);
    }

    { /* relative paths */
        if (chdir("/proc") == 0) {
            char q[64]; snprintf(q, sizeof q, "./%d/status", tpid); vfile("relative ./pid/status", q);
            snprintf(q, sizeof q, "%d/status", tpid); vfile("relative pid/status", q);
            int dfd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) { snprintf(q, sizeof q, "%d/status", tpid);
                int fd = openat(dfd, q, O_RDONLY | O_CLOEXEC);
                printf("%-30s %s\n", "openat(dirfd=/proc,pid/status)", fd >= 0 ? "LEAK" : "OK(hidden)");
                if (fd >= 0) close(fd); close(dfd); }
            chdir("/");
        }
    }
    { /* chdir into /proc/<pid> then relative open */
        char q[64]; snprintf(q, sizeof q, "/proc/%d", tpid);
        if (chdir(q) == 0) { int r = vis("status"); printf("%-30s %s (chdir ok)\n", "chdir+open status", r ? "LEAK" : "OK(hidden)"); chdir("/"); }
        else printf("%-30s OK(hidden) (chdir errno=%d %s)\n", "chdir /proc/pid", errno, strerror(errno));
    }

    errno = 0; int r = kill(tpid, 0); verrno("kill(pid,0)", r, errno);
    errno = 0; r = kill(cpid, 0); verrno("kill(child,0)", r, errno);
    errno = 0; r = (int)syscall(SYS_tgkill, tpid, ttid, 0); verrno("tgkill(pid,tid,0)", r, errno);
    { cpu_set_t cs; errno = 0; r = sched_getaffinity(tpid, sizeof cs, &cs); verrno("sched_getaffinity(pid)", r, errno); }
    { errno = 0; r = getpriority(PRIO_PROCESS, tpid); if (r == -1) verrno("getpriority(pid)", r, errno); else printf("%-30s LEAK rc=%d\n", "getpriority(pid)", r); }
    { struct rlimit rl; errno = 0; r = (int)syscall(SYS_prlimit64, tpid, RLIMIT_NOFILE, NULL, &rl); verrno("prlimit64(pid)", r, errno); }
    { char lb[1], rb[1] = {0}; struct iovec l = { lb, 1 }, rr = { rb, 1 };
      errno = 0; ssize_t sr = syscall(SYS_process_vm_readv, tpid, &l, 1, &rr, 1, 0);
      printf("%-30s %s rc=%zd errno=%d(%s)\n", "process_vm_readv(pid)", (sr < 0 && errno == ESRCH) ? "OK(ESRCH)" : "LEAK/visible", sr, errno, strerror(errno)); }


    errno = 0; r = (int)syscall(SYS_getpgid, tpid); verrno("getpgid(pid)", r, errno);
    errno = 0; r = (int)syscall(SYS_getsid, tpid); verrno("getsid(pid)", r, errno);
    { struct sched_param sp; memset(&sp, 0, sizeof sp); errno = 0; r = sched_getparam(tpid, &sp); verrno("sched_getparam(pid)", r, errno); }
    { struct timespec ts; errno = 0; r = sched_rr_get_interval(tpid, &ts); verrno("sched_rr_get_interval", r, errno); }
    { cpu_set_t cs; CPU_ZERO(&cs); errno = 0; r = (int)sched_setaffinity(tpid, sizeof cs, &cs); verrno("sched_setaffinity(pid)", r, errno); }
    { unsigned char buf[64]; memset(buf, 0, sizeof buf); errno = 0; r = (int)syscall(SYS_sched_getattr, tpid, buf, sizeof buf, 0); verrno("sched_getattr(pid)", r, errno); }
    { unsigned char buf[64]; memset(buf, 0, sizeof buf); errno = 0; r = (int)syscall(SYS_sched_setattr, tpid, buf, 0); verrno("sched_setattr(pid)", r, errno); }
    { unsigned long head = 0, len = 0; errno = 0; r = (int)syscall(SYS_get_robust_list, tpid, &head, &len); verrno("get_robust_list(pid)", r, errno); }
    { errno = 0; r = (int)syscall(SYS_kcmp, tpid, (int)getpid(), 0, 0, 0); verrno("kcmp(pid,self)", r, errno); }
    { siginfo_t si; memset(&si, 0, sizeof si); errno = 0; r = (int)syscall(SYS_rt_tgsigqueueinfo, tpid, ttid, 0, &si); verrno("rt_tgsigqueueinfo", r, errno); }
    { errno = 0; r = (int)syscall(SYS_ptrace, 2 /*PEEKDATA*/, tpid, 0, 0); verrno("ptrace(PEEKDATA,pid)", r, errno); }
    { unsigned char attr[128]; memset(attr, 0, sizeof attr); *(uint32_t *)attr = 1; *(uint32_t *)(attr + 4) = 128;
      errno = 0; r = (int)syscall(SYS_perf_event_open, attr, tpid, -1, -1, 0);
      printf("%-30s %s rc=%ld errno=%d(%s)\n", "perf_event_open(pid)", (r < 0 && errno == ESRCH) ? "OK(ESRCH)" : "LEAK/visible", r, errno, strerror(errno)); }
    errno = 0; r = (int)syscall(SYS_migrate_pages, tpid, 0, NULL, NULL); verrno("migrate_pages(pid)", r, errno);
    errno = 0; r = (int)syscall(SYS_move_pages, tpid, 0, NULL, NULL, NULL, 0); verrno("move_pages(pid)", r, errno);

    errno = 0; r = (int)syscall(SYS_tkill, ttid, 0); verrno("tkill(tid,0)", r, errno);
    { siginfo_t si; memset(&si, 0, sizeof si); errno = 0; r = (int)syscall(SYS_rt_sigqueueinfo, tpid, 0, &si); verrno("rt_sigqueueinfo(pid,0)", r, errno); }
    errno = 0; r = (int)syscall(SYS_setpgid, tpid, tpid); verrno("setpgid(pid)", r, errno);

    /* tid probes (old hooks only checked tgid) */
    errno = 0; r = kill(ttid, 0); verrno("kill(tid,0)", r, errno);
    { cpu_set_t cs; errno = 0; r = sched_getaffinity(ttid, sizeof cs, &cs); verrno("sched_getaffinity(tid)", r, errno); }
    { errno = 0; r = getpriority(PRIO_PROCESS, ttid); if (r == -1) verrno("getpriority(tid)", r, errno); else printf("%-30s LEAK rc=%d\n", "getpriority(tid)", r); }
    { struct rlimit rl; errno = 0; r = (int)syscall(SYS_prlimit64, ttid, RLIMIT_NOFILE, NULL, &rl); verrno("prlimit64(tid)", r, errno); }
    { errno = 0; r = (int)syscall(SYS_ioprio_get, 1, ttid); verrno("ioprio_get(tid)", r, errno); }
    { char lb[1], rb[1] = {0}; struct iovec l = { lb, 1 }, rr = { rb, 1 };
      errno = 0; ssize_t sr = syscall(SYS_process_vm_readv, ttid, &l, 1, &rr, 1, 0);
      printf("%-30s %s rc=%zd errno=%d(%s)\n", "process_vm_readv(tid)", (sr < 0 && errno == ESRCH) ? "OK(ESRCH)" : "LEAK/visible", sr, errno, strerror(errno)); }
    { errno = 0; int fd = (int)syscall(SYS_pidfd_open, ttid, 0); printf("%-30s %s fd=%d errno=%d(%s)\n", "pidfd_open(tid)", (fd < 0 && errno == ESRCH) ? "OK(ESRCH)" : "LEAK", fd, errno, strerror(errno)); if (fd >= 0) close(fd); }
    /* pgrp probes */
    if (tpgid > 0 && tpgid != (int)getpgrp()) {
        errno = 0; r = kill(-tpgid, 0); verrno("kill(-pgid,0)", r, errno);
        errno = 0; r = getpriority(PRIO_PGRP, tpgid); if (r == -1) verrno("getpriority(PRIO_PGRP,pgid)", r, errno); else printf("%-30s LEAK rc=%d\n", "getpriority(PRIO_PGRP,pgid)", r);
        errno = 0; r = (int)syscall(SYS_ioprio_get, 2, tpgid); verrno("ioprio_get(PGRP,pgid)", r, errno);
    }

    if (seteuid(0) == 0) unlink(PH_LINK);
    return 0;
}
