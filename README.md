# proc-hide

给 KernelSU 用的 KernelPatch (KPM) 模块。隐藏注册进程的 `/proc` 条目、线程和 fork 出的子进程，并让 pid 探活类 syscall 返回 ESRCH。

## 功能

- 全部入口用链式 `hook_wrap`，与其他模块共用同一入口时加载顺序无关
- 隐藏 `/proc/<pid>`、`/proc/<tid>`：readdir、VFS lookup 与权限检查；符号链接、相对路径、`chdir`、`/proc/self/root/proc/N` 均已覆盖
- pid 探活类 syscall 返回 ESRCH：kill/tkill/tgkill、rt_sigqueueinfo、rt_tgsigqueueinfo、sched_*、getpriority/setpriority、prlimit64、ioprio_*、ptrace、perf_event_open、process_vm_*、pidfd_open、getpgid/getsid、setpgid、get_robust_list、kcmp
- 子进程自动继承；条目绑定 `start_boottime`，pid 复用时不会误隐藏
- 支持按 uid 隐藏
- 拦截 Oplus/ColorOS SurfaceFlinger 的 `0x6f696665` 图层名查询（hook `binder_transaction`，出站事务 code 命中则清零），普通 App 无法借此枚举窗口/悬浮窗名称（gpu-check 的 Oplus 路线失效）

## 环境要求

KernelPatch (KernelSU)，arm64，内核需开启 BTF（CONFIG_DEBUG_INFO_BTF）。结构体偏移运行时从 BTF 取，缺必需符号/偏移时加载会拒绝并打印缺什么。在 5.15.123（SM8550，一加 11）上测试；其他内核未验证。

## 使用

    ksud kpm load out/proc_hide.kpm

进程内注册：

    prctl(0x4b505247, user_addr, magic, key, 0);

按 uid 隐藏（最多 8 个）：

    ksud kpm control proc-hide u<uid>
    ksud kpm control proc-hide q

卸载：

    ksud kpm unload proc-hide

## 控制命令

    ksud kpm control proc-hide w        # 把当前调用者（ksu 域）的 SELinux sid 记为白名单
    ksud kpm control proc-hide W        # 查询调用者在不在白名单（1/0）
    ksud kpm control proc-hide l        # 列出隐藏项：pid / name(comm) / start_boottime，另有 uid= 与 path= 行
    ksud kpm control proc-hide h<pid>   # 指定 pid 隐藏（带 start_boottime 校验，防 pid 复用）
    ksud kpm control proc-hide k<pid>   # 给指定 pid 发 SIGTERM（模块内 send_sig，绕开被 hook 的 kill）
    ksud kpm control proc-hide K<pid>   # 同上，SIGKILL
    ksud kpm control proc-hide p<path>  # 隐藏从该路径 execve 的进程（最多 4 条；末尾 * 前缀、末尾 / 目录前缀、否则精确相等）
    ksud kpm control proc-hide P        # 清空 path 规则
    ksud kpm control proc-hide u<uid>   # 按 uid 隐藏（最多 8 个）
    ksud kpm control proc-hide q        # 把当前状态打印到 dmesg

说明：

- `w` 登记后，ksu 域的调用者（ps、kill 等）不再受隐藏影响；不登记时隐藏对所有人生效（连 root 的 kill 也会拿到 ESRCH）。模块 reload 后需要重新 `w` 一次。
- `l` 的输出同时写 `out_msg`（`compat_copy_to_user`）并 printk 到 dmesg，返回字节数。
- `k`/`K` 的内核函数由 kallsyms 查 `find_get_pid`/`pid_task`/`send_sig`，不走 `__arm64_sys_kill` 钩子。
- hidefrompath 只比对 execve/execveat 的 filename 字符串（不是解析后的真实路径）：相对路径、软链的另一种拼写不匹配；内核 `call_usermodehelper` 不经过 syscall hook，拦不到。

## 编译

    NDK=/path/to/android-ndk sh build.sh

## 免责声明

仅供学习研究使用，按现状提供，不附带任何担保，使用风险自担。

## License

GPL-2.0-or-later
