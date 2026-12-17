# proc-hide

给 KernelSU 用的 KernelPatch (KPM) 模块。隐藏注册进程的 `/proc` 条目、线程和 fork 出的子进程，并让 pid 探活类 syscall 返回 ESRCH。

## 功能

- 隐藏 `/proc/<pid>`、`/proc/<tid>`：readdir、VFS lookup 与权限检查；符号链接、相对路径、`chdir`、`/proc/self/root/proc/N` 均已覆盖
- pid 探活类 syscall 返回 ESRCH：kill/tkill/tgkill、rt_sigqueueinfo、rt_tgsigqueueinfo、sched_*、getpriority/setpriority、prlimit64、ioprio_*、ptrace、perf_event_open、process_vm_*、pidfd_open、getpgid/getsid、setpgid、get_robust_list、kcmp
- 子进程自动继承；条目绑定 `start_boottime`，pid 复用时不会误隐藏
- 支持按 uid 隐藏

## 环境要求

KernelPatch (KernelSU)，内核需开启 BTF。在 5.15.123（SM8550，一加 11）上测试。

## 使用

    ksud kpm load out/proc_hide.kpm

进程内注册：

    prctl(0x4b505247, user_addr, magic, key, 0);

按 uid 隐藏（最多 8 个）：

    ksud kpm control proc-hide u<uid>
    ksud kpm control proc-hide q

卸载：

    ksud kpm unload proc-hide

## 编译

    NDK=/path/to/android-ndk sh build.sh

## 免责声明

仅供学习研究使用，按现状提供，不附带任何担保，使用风险自担。

## License

GPL-2.0-or-later
