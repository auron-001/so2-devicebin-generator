#!/usr/bin/env python3
# Caller-aware open_self_maps: fake maps only when the SVC came from libunity's
# load range (anti-cheat inline syscalls); real synthesized maps otherwise so
# bionic threading (clone/stack lookup) keeps working.
import io, sys

F = "/root/qemu-10.1.0/linux-user/syscall.c"
src = io.open(F, "r", encoding="utf-8", errors="surrogateescape").read()

HELPER = r'''static int maps_caller_is_fake(CPUArchState *cpu_env) {
    static unsigned long long lo = 0, hi = 0;
    static int loaded = 0;
    if (!loaded) {
        loaded = 1;
        int rfd = open("/root/cap/fakerange", O_RDONLY);
        if (rfd >= 0) {
            char b[128]; ssize_t n = read(rfd, b, sizeof(b) - 1); close(rfd);
            if (n > 0) {
                b[n] = 0;
                unsigned long long v = 0; int which = 0, any = 0;
                for (char *p = b; *p; p++) {
                    int d = -1; char c = *p;
                    if (c >= '0' && c <= '9') d = c - '0';
                    else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                    if (d >= 0) { v = v * 16 + d; any = 1; }
                    else if (any) { if (which == 0) lo = v; else hi = v; which++; v = 0; any = 0; }
                }
                if (any) { if (which == 0) lo = v; else hi = v; }
            }
        }
    }
    if (!lo || !hi) return 0;
    unsigned long long pc = (unsigned long long)cpu_env->pc;
    return (pc >= lo && pc < hi);
}

static int open_self_maps(CPUArchState *cpu_env, int fd)
{
    if (maps_caller_is_fake(cpu_env) && fill_from_cap(fd, "maps") == 0) return 0;
    return open_self_maps_1(cpu_env, fd, false);
}
'''

OLD = '''static int open_self_maps(CPUArchState *cpu_env, int fd)
{
    if (fill_from_cap(fd, "maps") == 0) return 0;
    return open_self_maps_1(cpu_env, fd, false);
}
'''

if HELPER.strip() in src:
    print("already patched (caller-aware present)")
    sys.exit(0)

n = src.count(OLD)
if n != 1:
    print("ERROR: unconditional open_self_maps found %d times (expected 1)" % n)
    sys.exit(1)

src = src.replace(OLD, HELPER)
io.open(F, "w", encoding="utf-8", errors="surrogateescape").write(src)
print("patched: caller-aware open_self_maps installed")
