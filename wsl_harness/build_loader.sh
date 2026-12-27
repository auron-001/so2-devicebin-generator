#!/bin/bash
set -e
CL=/root/ndk_x/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
cd /root
"$CL" -O1 loader.c jni.c -o loader_b -ldl
echo "BUILD OK"
ls -la /root/loader_b
