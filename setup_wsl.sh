#!/bin/bash
# Автосборка WSL-окружения генератора: deps + пропатченный qemu + NDK + loader + cap.
# Запуск (в WSL2 Ubuntu, под root), из корня репозитория:  bash setup_wsl.sh
# НЕ делает: sysroot/libunity (нужен эмулятор -> tools/pull_sysroot.sh) и cert-заголовки (tools/make_*).
set -e
REPO="$(cd "$(dirname "$0")" && pwd)"
echo "[*] repo: $REPO"

echo "[1/6] apt-зависимости…"
apt-get update -qq
apt-get install -y build-essential ninja-build meson pkg-config python3 python3-pip \
    libglib2.0-dev flex bison wget unzip git >/dev/null

echo "[2/6] qemu-10.1.0 (download + configure)…"
cd /root
if [ ! -d qemu-10.1.0 ]; then
    wget -q -O qemu.tar.xz https://download.qemu.org/qemu-10.1.0.tar.xz || \
        wget -q -O qemu.tar.gz https://github.com/qemu/qemu/archive/refs/tags/v10.1.0.tar.gz
    tar xf qemu.tar.*
fi
cd /root/qemu-10.1.0
[ -d build ] || ./configure --target-list=aarch64-linux-user --disable-werror
echo "[2/6] первичная сборка qemu…"
ninja -C build qemu-aarch64

echo "[3/6] патчи qemu (porядок: proc -> caller -> openat)…"
python3 "$REPO/qemu_patches/patch_qemu.py"   || echo "  (patch_qemu: уже пропатчен или поправь путь F=)"
python3 "$REPO/qemu_patches/patch_caller.py" || echo "  (patch_caller: уже пропатчен)"
python3 "$REPO/qemu_patches/patch_openat.py" || echo "  (patch_openat: уже пропатчен)"
echo "[3/6] пересборка qemu с патчами…"
ninja -C build qemu-aarch64
echo "    qemu: /root/qemu-10.1.0/build/qemu-aarch64"

echo "[4/6] Android NDK r27c…"
mkdir -p /root/ndk_x && cd /root/ndk_x
if [ ! -d android-ndk-r27c ]; then
    wget -q https://dl.google.com/android/repository/android-ndk-r27c-linux.zip
    unzip -q android-ndk-r27c-linux.zip
fi
echo "    clang: /root/ndk_x/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang"

echo "[5/6] харнесс -> /root, cap/…"
cp "$REPO/wsl_harness/"* /root/
mkdir -p /root/cap/emptydir

echo "[6/6] сборка loader_b…"
if [ -f /root/sysroot/system/lib64/libunity.so ]; then
    bash /root/build_loader.sh
    echo "    loader_b готов."
else
    echo "    ПРОПУСК build_loader: нет /root/sysroot/.../libunity.so"
fi

echo
echo "=== setup_wsl завершён ==="
echo "Осталось (нужен эмулятор с root + adb):"
echo "  1) sysroot+libunity:  bash $REPO/tools/pull_sysroot.sh"
echo "  2) cert APK:          python3 $REPO/tools/make_cert_der.py <base.apk>   (или на Windows)"
echo "  3) собрать loader:    bash /root/build_loader.sh"
echo "  4) проверка:          printf '%s' 'a1b2c3d4e5f60718' > /root/cap/gen_androidid && bash /root/run_warden.sh"
