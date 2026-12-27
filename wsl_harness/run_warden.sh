#!/bin/bash
# Warden compute: reads /root/cap/warden_arg (data4) + warden_nonce (token),
# runs gateway in qemu, writes /root/cap/warden_out. Prints result.
Q=/root/qemu-10.1.0/build/qemu-aarch64
cd /root
rm -f /root/cap/warden_out
timeout 240 "$Q" -L /root/sysroot -E LD_LIBRARY_PATH=/system/lib64 /root/loader_b /system/lib64/libunity.so > /root/warden_run.log 2>&1
echo "QEMU EXIT=$?"
echo "=== warden/env строки лога ==="
grep -aE '\[warden\]|\[run\]|\[env\]|\[jni\] JNI_OnLoad вернул' /root/warden_run.log | head
echo "=== warden_out ==="
if [ -f /root/cap/warden_out ]; then
  echo "len=$(wc -c < /root/cap/warden_out)"
  head -c 120 /root/cap/warden_out; echo
else
  echo "(нет warden_out)"
  tail -5 /root/warden_run.log
fi
