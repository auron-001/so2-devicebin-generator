import sys
f = "/root/qemu-9.2.0/linux-user/syscall.c"
s = open(f).read()

helper = r'''
static int fill_from_cap(int fd, const char *name) {
    char p[256]; snprintf(p, sizeof p, "/root/cap/%s", name);
    int src = open(p, O_RDONLY);
    if (src < 0) return -1;
    char buf[65536]; ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        ssize_t w = 0;
        while (w < n) { ssize_t k = write(fd, buf + w, n - w); if (k <= 0) { close(src); return -1; } w += k; }
    }
    close(src); return 0;
}
static int open_self_mounts(CPUArchState *e, int fd) { return fill_from_cap(fd, "mounts"); }
static int open_self_mountinfo(CPUArchState *e, int fd) { return fill_from_cap(fd, "mountinfo"); }

'''

anchor = ("static int open_self_maps(CPUArchState *cpu_env, int fd)\n"
          "{\n"
          "    return open_self_maps_1(cpu_env, fd, false);\n"
          "}")
repl = (helper +
        "static int open_self_maps(CPUArchState *cpu_env, int fd)\n"
        "{\n"
        '    if (fill_from_cap(fd, "maps") == 0) return 0;\n'
        "    return open_self_maps_1(cpu_env, fd, false);\n"
        "}")
assert anchor in s, "anchor maps not found"
s = s.replace(anchor, repl, 1)

tbl = '        { "cmdline", open_self_cmdline, is_proc_myself },'
assert tbl in s, "table anchor not found"
s = s.replace(tbl, tbl +
              '\n        { "mounts", open_self_mounts, is_proc_myself },'
              '\n        { "mountinfo", open_self_mountinfo, is_proc_myself },', 1)

open(f, "w").write(s)
print("патч применён OK")
