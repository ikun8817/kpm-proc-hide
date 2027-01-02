# proc-hide

KernelPatch (KPM) module for KernelSU. Hides a registered process — its `/proc` entries, threads and forked children — and makes pid-probing syscalls report ESRCH.

## Features

- all entry hooks are chained via `hook_wrap`, so load order does not matter when other modules hook the same function
- `/proc/<pid>` and `/proc/<tid>` hidden: readdir, VFS lookup and permission checks; symlinks, relative paths, `chdir` and `/proc/self/root/proc/N` are covered
- pid-probe syscalls return ESRCH: kill/tkill/tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo, sched_*, getpriority/setpriority, prlimit64, ioprio_*, ptrace, perf_event_open, process_vm_*, pidfd_open, getpgid/getsid, setpgid, get_robust_list, kcmp
- children inherit automatically; entries are tied to `start_boottime` so a reused pid is not hidden by mistake
- optional hide-by-uid
- blocks Oplus/ColorOS SurfaceFlinger's `0x6f696665` layer-name query (hooks `binder_transaction` and zeroes a matching outgoing transaction code), so ordinary apps cannot enumerate window/overlay names this way (defeats gpu-check's Oplus route)

## Requirements

KernelPatch (KernelSU), arm64, and a kernel with BTF (CONFIG_DEBUG_INFO_BTF). Struct offsets are resolved from BTF at load time; missing required symbols/offsets refuse the load and print what's missing. Tested on 5.15.123 (SM8550, OnePlus 11); other kernels untested.

## Usage

    ksud kpm load out/proc_hide.kpm

Register from inside the process:

    prctl(0x4b505247, user_addr, magic, key, 0);

Hide by uid (up to 8):

    ksud kpm control proc-hide u<uid>
    ksud kpm control proc-hide q

Unload:

    ksud kpm unload proc-hide

## Control commands

    ksud kpm control proc-hide w        # record the caller's (ksu domain) SELinux sid as the whitelist
    ksud kpm control proc-hide W        # query whether the caller is whitelisted (1/0)
    ksud kpm control proc-hide l        # list hidden entries: pid / name(comm) / start_boottime, plus uid= and path= lines
    ksud kpm control proc-hide h<pid>   # hide a pid (validated against start_boottime, no pid-reuse false hits)
    ksud kpm control proc-hide k<pid>   # send SIGTERM to a pid from kernel (send_sig, bypasses the hooked kill syscall)
    ksud kpm control proc-hide K<pid>   # same with SIGKILL
    ksud kpm control proc-hide p<path>  # hide processes executed from this path (max 4; trailing * = prefix, trailing / = dir prefix, else exact)
    ksud kpm control proc-hide P        # clear path rules
    ksud kpm control proc-hide u<uid>   # hide by uid (max 8)
    ksud kpm control proc-hide q        # print current state to dmesg

Notes:

- With `w` registered, callers in the ksu SELinux domain (ps, kill, ...) are no longer affected by hiding. Without it, hiding applies to everyone (even root's kill returns ESRCH). Re-run `w` after reloading the module.
- `l` writes the text to `out_msg` (compat_copy_to_user) and also printk's it to dmesg; the return value is the byte count.
- `k`/`K` resolve find_get_pid/pid_task/send_sig via kallsyms and never go through the hooked `__arm64_sys_kill`.
- hidefrompath only compares the execve/execveat filename string (not the resolved path): relative paths or a different symlink spelling will not match; kernel `call_usermodehelper` does not go through the syscall hook.

## Build

    NDK=/path/to/android-ndk sh build.sh

## Disclaimer

For study and research only. Provided as is, without warranty of any kind; use at your own risk.

## License

GPL-2.0-or-later
