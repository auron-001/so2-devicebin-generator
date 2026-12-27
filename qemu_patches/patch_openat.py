#!/usr/bin/env python3
# Clean-device: любой O_DIRECTORY-open, упавший в ENOENT, редиректим на пустую
# директорию /root/cap/emptydir -> все сканы (пакеты/хук-либы/proc) видят ЧИСТО.
import io, sys
F="/root/qemu-10.1.0/linux-user/syscall.c"
s=io.open(F,encoding="utf-8",errors="surrogateescape").read()

OLD='''    if (safe) {
        return safe_openat(dirfd, path(pathname), flags, mode);
    } else {
        return openat(dirfd, path(pathname), flags, mode);
    }
}'''

NEW='''    int __r;
    if (safe) {
        __r = safe_openat(dirfd, path(pathname), flags, mode);
    } else {
        __r = openat(dirfd, path(pathname), flags, mode);
    }
    if (__r < 0 && (flags & O_DIRECTORY)) {
        int __e = errno;
        int __alt = openat(AT_FDCWD, "/root/cap/emptydir", flags, mode);
        if (__alt >= 0) return __alt;
        errno = __e;
    }
    return __r;
}'''

if "/root/cap/emptydir" in s:
    print("already patched"); sys.exit(0)
n=s.count(OLD)
if n!=1:
    print("ERROR: anchor found", n, "times"); sys.exit(1)
s=s.replace(OLD,NEW)
io.open(F,"w",encoding="utf-8",errors="surrogateescape").write(s)
print("patched do_guest_openat (O_DIRECTORY ENOENT -> emptydir)")
