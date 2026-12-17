#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#define SHM_PRCTL 0x4b505247u

static volatile int g_ttid;

static void *thr(void *a)
{
    (void)a;
    g_ttid = (int)syscall(SYS_gettid);
    for (;;) pause();
    return 0;
}

int main(int argc, char **argv)
{
    int uidmode = 0, nuid = 0;
    if (argc >= 3 && !strcmp(argv[1], "uid")) { uidmode = 1; nuid = atoi(argv[2]); }
    if (uidmode) {
        if (setresgid(nuid, nuid, 0) != 0) { perror("setresgid"); return 1; }
        if (setresuid(nuid, nuid, 0) != 0) { perror("setresuid"); return 1; }
    }
    long rr = -1;
    if (!uidmode) {
        void *shm = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (shm == MAP_FAILED) { perror("mmap"); return 1; }
        rr = prctl(SHM_PRCTL, (unsigned long)shm, 0x12345679u, 0x87654321u, 0);
    }
    int pid = (int)getpid();
    int tid = (int)syscall(SYS_gettid);
    pthread_t th;
    if (pthread_create(&th, NULL, thr, NULL) != 0) { perror("pthread_create"); return 1; }
    while (!g_ttid) usleep(1000);
    pid_t c = fork();
    if (c == 0) {
        printf("CHILD pid=%d ppid=%d\n", (int)getpid(), (int)getppid());
        fflush(stdout);
        for (;;) pause();
    }
    printf("TARGET pid=%d tid=%d thread=%d child=%d pgrp=%d uid=%d prctl=%ld\n", pid, tid, g_ttid, (int)c, (int)getpgrp(), (int)getuid(), rr);
    fflush(stdout);
    for (;;) pause();
    return 0;
}
