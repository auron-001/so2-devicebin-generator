#!/bin/bash
# Тянет bionic-sysroot + libunity.so с эмулятора в /root/sysroot (нужен adb + root на эмуляторе).
# adb может быть в WSL или на Windows — укажи через ADB=... если не в PATH.
# Пример: ADB=/mnt/c/Users/auron/adb/adb.exe bash tools/pull_sysroot.sh
set -e
ADB="${ADB:-adb}"
PORT="${PORT:-5555}"
echo "[*] adb: $ADB  порт: $PORT"
"$ADB" connect 127.0.0.1:$PORT || true

mkdir -p /root/sysroot/system/lib64
echo "[*] тяну /system/lib64/arm64 (198 .so + linker64)…"
"$ADB" -s 127.0.0.1:$PORT pull //system/lib64/arm64/. /root/sysroot/system/lib64/ || \
"$ADB" -s 127.0.0.1:$PORT pull /system/lib64/arm64/. /root/sysroot/system/lib64/

# директории, которые сканит gather (пустые = чистый девайс)
mkdir -p /root/sysroot/data/local/tmp \
         /root/sysroot/data/data/com.axlebolt.standoff2 \
         /root/sysroot/data/user/0/com.axlebolt.standoff2 \
         /root/sysroot/data/app \
         /root/sysroot/dev

echo "[*] проверка:"
ls -l /root/sysroot/system/lib64/libunity.so 2>/dev/null && echo "  libunity.so OK" || \
  echo "  !!! libunity.so НЕ найден — проверь путь arm64 на эмуляторе (houdini/ndk translation)"
echo "[*] готово. Собери loader: bash /root/build_loader.sh"
