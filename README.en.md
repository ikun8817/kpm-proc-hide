# proc-hide

KernelPatch (KPM) module for KernelSU. Hides a registered process — its `/proc` entries, threads and forked children — and makes pid-probing syscalls report ESRCH.

## Features

- `/proc/<pid>` and `/proc/<tid>` hidden: readdir, VFS lookup and permission checks; symlinks, relative paths, `chdir` and `/proc/self/root/proc/N` are covered
- pid-probe syscalls return ESRCH: kill/tkill/tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo, sched_*, getpriority/setpriority, prlimit64, ioprio_*, ptrace, perf_event_open, process_vm_*, pidfd_open, getpgid/getsid, setpgid, get_robust_list, kcmp
- children inherit automatically; entries are tied to `start_boottime` so a reused pid is not hidden by mistake
- optional hide-by-uid

## Requirements

KernelPatch (KernelSU) and a kernel with BTF. Tested on 5.15.123 (SM8550, OnePlus 11).

## Usage

    ksud kpm load out/proc_hide.kpm

Register from inside the process:

    prctl(0x4b505247, user_addr, magic, key, 0);

Hide by uid (up to 8):

    ksud kpm control proc-hide u<uid>
    ksud kpm control proc-hide q

Unload:

    ksud kpm unload proc-hide

## Build

    NDK=/path/to/android-ndk sh build.sh

## Disclaimer

For study and research only. Provided as is, without warranty of any kind; use at your own risk.

## License

GPL-2.0-or-later
