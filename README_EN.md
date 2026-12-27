# Standoff 2 — offline device_bin generator (environment_b64)

Generates a valid `device_bin` (with `environment_b64`) **fully offline** — no capture from a
real device and no BlueStacks instance per bin. Each bin gets its own `device_id` and a random
device profile.

Server-confirmed: the generated env is accepted (login succeeds, ticket is issued).

---

## ⚠️ DO NOT COMMIT TO GITHUB (see `.gitignore`)

- **Proprietary game files:** `libunity.so`, `base.apk`, `*.obb`, `sysroot/`, `global-metadata.dat`
  — these are Axlebolt binaries, not yours. Everyone builds the environment from their own emulator (see SETUP).
- **Accounts & secrets:** `accounts*.txt`, `accounts_cookies/`, `vkprofile_*/`, `*_tickets.txt`,
  `results.*`, `vk_cookies*.json`, `live_*.json` — these are logins/cookies/tokens. **A leak = other people's accounts.**
- **Judgement calls:**
  - `wsl_harness/cert_der.h` — DER of the game's APK signing cert (public, but the game's). Needed to build.
  - `template/bin_new1.json` — contains a REAL captured `environment_b64` of one device.
    If you don't want to expose it, replace it with a stripped/your own template or keep it local.

---

## How it works (architecture)

```
Windows (Python)                         WSL2 Ubuntu (qemu-aarch64 + bionic)
─────────────────                        ──────────────────────────────────
gen_bins.py
  per bin:
   1. random android_id (=device_id)
   2. random device profile         ──>  /root/cap/gen_androidid
                                         /root/cap/gen_profile
   3. run generator                 ──>  bash /root/run_warden.sh
                                           └─ qemu-aarch64 (patched)
                                                /root/loader_b /system/lib64/libunity.so
                                                  ├─ loads libunity.so (mini ELF loader)
                                                  ├─ runs .init_array (skipping crashing ctors)
                                                  ├─ JNI_OnLoad(fake JavaVM from jni.c)
                                                  ├─ il2cpp_init + class resolve
                                                  │    Axlebolt.Merger.Warden.Android.Instance
                                                  │    (via il2cpp_class_from_name)
                                                  └─ _Unwind_GetA(0xa85e5cc): gather+seal
                                                       pulls device data from:
                                                         __system_property_get -> gen_profile
                                                         fake JNI (jni.c) -> android_id, cert,
                                                            keystore cert, paths, packages
                                                       -> environment (f7b49c + AEAD)
                                         <──  /root/cap/getA_env.txt  (inner base64)
   4. bin.environment_b64 = base64(getA_env)
      bin.device.device_id = android_id
      bin.device.device_model / app_snapshot.op_system = profile
   -> device_bins_gen/binN.json
```

The sealing engine (`gateway 0xbf02240` inside libunity) runs under qemu — the same engine used
by Warden (`Instance.Get(nonce,arg)`); here we call `GetFull` via the native `_Unwind_GetA`,
which itself collects the device snapshot and seals it.

---

## Files

**Windows:**
- `gen_bins.py` — orchestrator. `python gen_bins.py <N> [template.json]` -> N bins in `device_bins_gen/`.
  Holds the device-profile list (`PROFILES`) and the bin-build logic.
- `warden_compute.py` — Windows↔WSL bridge (used by vk_batch for Warden; same qemu launch path).
- `template/bin_new1.json` — bin template (app-level fields: apk_hash, content_hash, app_snapshot).

**WSL harness (`wsl_harness/`, copied to `/root` and built):**
- `loader.c` — mini ELF loader for libunity + il2cpp boot + GetFull/_Unwind_GetA call.
  Reads device data via `__system_property_get` -> `/root/cap/gen_profile`.
- `jni.c` — fake JNIEnv/JavaVM. Returns android_id (from `/root/cap/gen_androidid`),
  APK signature (`cert_der.h`), keystore cert (`keystore_cert.h`), paths, packages.
- `cert_der.h` — DER of the APK signature (SHA1 = apk_hash of real bins).
- `keystore_cert.h` — DER of the ECDSA keystore cert (clean_ecdsa).
- `build_loader.sh` — builds loader_b (NDK clang, bionic).
- `run_warden.sh` — runs qemu with loader_b (no warden files -> GetFull path -> getA_env.txt).

**qemu patches (`qemu_patches/`):**
- `patch_caller.py` — caller-aware `/proc/self/maps` (fake to the anti-cheat, real to bionic threads).
- `patch_openat.py` — O_DIRECTORY open with ENOENT -> empty `/root/cap/emptydir` (clean scan).
- `patch_qemu.py` — redirect `/proc/self/{maps,mounts,mountinfo}` to captured files.

---

## Quick start (automation scripts)

```bash
# 1) Python deps (Windows):
pip install -r requirements.txt

# 2) WSL environment in one command (deps + qemu+patches + NDK + loader + cap):
wsl -d Ubuntu -u root
cp -r "/mnt/c/.../bin generator" /root/bin_generator && cd /root/bin_generator
bash setup_wsl.sh

# 3) sysroot + libunity.so from the emulator (needs root on the emulator + adb):
ADB=/mnt/c/Users/auron/adb/adb.exe bash tools/pull_sysroot.sh

# 4) certificates (from your own base.apk):
python3 tools/make_cert_der.py /path/to/base.apk     # -> wsl_harness/cert_der.h (SHA1 = apk_hash)
python3 tools/make_keystore_cert.py                  # -> wsl_harness/keystore_cert.h

# 5) build the loader and test:
cp wsl_harness/* /root/ && bash /root/build_loader.sh
printf '%s' 'a1b2c3d4e5f60718' > /root/cap/gen_androidid && bash /root/run_warden.sh
```

**Scripts:**
- `setup_wsl.sh` — installs deps, downloads/patches/builds qemu, downloads NDK, builds loader, creates cap/.
- `tools/pull_sysroot.sh` — pulls bionic sysroot + libunity.so from the emulator into `/root/sysroot`.
- `tools/make_cert_der.py <base.apk>` — extracts the APK signature into `cert_der.h` (verifies SHA1 = apk_hash).
- `tools/make_keystore_cert.py` — generates `keystore_cert.h` (ECDSA self-signed).
- `requirements.txt` — Python deps.

---

## Manual environment build FROM SCRATCH (if the scripts don't fit)

> Everything below runs in WSL2 Ubuntu as root (`wsl -d Ubuntu -u root`).
> No proprietary game files are in the repo — you get them from your own emulator/APK (see steps 4-5).

### 0. WSL2 Ubuntu (Windows, PowerShell as admin)
```powershell
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
# reboot, then:
wsl --install -d Ubuntu
```

### 1. Dependencies (WSL)
```bash
apt-get update
apt-get install -y build-essential ninja-build meson pkg-config python3 python3-pip \
    libglib2.0-dev flex bison wget unzip git sqlite3
```

### 2. Patched qemu-user (aarch64)
```bash
cd /root
wget -O qemu.tar.xz https://download.qemu.org/qemu-10.1.0.tar.xz || \
  wget -O qemu.tar.gz https://github.com/qemu/qemu/archive/refs/tags/v10.1.0.tar.gz
tar xf qemu*.tar.* && cd qemu-10.1.0
./configure --target-list=aarch64-linux-user --static --disable-werror
ninja -C build qemu-aarch64        # initial build (make sure it compiles)

# apply patches (ORDER MATTERS): /proc redirect first, then caller-aware, then openat
python3 /root/bin_generator/qemu_patches/patch_qemu.py     # fill_from_cap + /proc/self/{maps,mounts,mountinfo}
python3 /root/bin_generator/qemu_patches/patch_caller.py   # caller-aware /proc/self/maps
python3 /root/bin_generator/qemu_patches/patch_openat.py   # O_DIRECTORY ENOENT -> /root/cap/emptydir
ninja -C build qemu-aarch64        # rebuild with patches (incremental)
# final binary: /root/qemu-10.1.0/build/qemu-aarch64
```
(The patch scripts edit `/root/qemu-10.1.0/linux-user/syscall.c`. If paths differ, fix F= in the scripts.)

### 3. Android NDK r27c (to build the loader for bionic)
```bash
cd /root && mkdir -p ndk_x && cd ndk_x
wget https://dl.google.com/android/repository/android-ndk-r27c-linux.zip
unzip -q android-ndk-r27c-linux.zip
# clang: /root/ndk_x/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
```

### 4. bionic sysroot from the emulator (needs root on the emulator + adb)
> An emulator with ARM translation (BlueStacks/LDPlayer) where the game actually runs.
```bash
adb connect 127.0.0.1:5555
adb pull //system/lib64/arm64 /root/sysroot/system/lib64   # 198 ARM64 .so + linker64 (API 28)
adb pull //system/lib64/arm64/libunity.so /root/sysroot/system/lib64/   # game native (NOT in repo!)
# device properties (fallback profile) and dirs the gather scans:
adb pull //dev/__properties__ /root/sysroot/dev/__properties__   # optional
mkdir -p /root/sysroot/data/local/tmp /root/sysroot/data/data/com.axlebolt.standoff2 \
         /root/sysroot/data/user/0/com.axlebolt.standoff2 /root/sysroot/data/app
```
The RVAs in `loader.c`/`jni.c` (gateway 0xbf02240, _Unwind_GetA 0xa85e5cc, il2cpp API, class offset)
are tied to a SPECIFIC libunity.so version (game 1.2.0). On a game update, re-check them against a dump.

### 5. APK signature and keystore cert (headers)
- `cert_der.h` — DER of your base.apk SIGNING cert (v2 sig block). SHA1(cert) must match `apk_hash`
  in the bins. Extracted from `base.apk` (pull it from the emulator: `adb pull //data/app/...standoff2.../base.apk`).
- `keystore_cert.h` — generated by a script (plain ECDSA P-256 self-signed); keep as is or regenerate.

### 6. Build the loader and prepare cap/
```bash
cp /root/bin_generator/wsl_harness/* /root/        # loader.c, jni.c, *.h, *.sh
bash /root/build_loader.sh                         # -> /root/loader_b
mkdir -p /root/cap/emptydir
```

### 7. Test
```bash
printf '%s' 'a1b2c3d4e5f60718' > /root/cap/gen_androidid
bash /root/run_warden.sh      # should print [getA] ... and create /root/cap/getA_env.txt
```

## Running generation

```
python gen_bins.py 10            # 10 bins -> device_bins_gen/bin1..10.json
```
Each bin: its own device_id + a random profile. ~4-10s per bin.

Test one bin in a real login (from the auto-get dir):
```
python vk_batch.py <acc>.txt --warden --device device_bins_gen/bin1.json
```
Or generate on the fly per account:
```
python vk_batch.py accounts.txt --generate --warden
```

---

## What's proven and where the ceilings are

- ✅ env is generated offline, the server ACCEPTS it (login + ticket + warden pass).
- ⚠️ Ceiling #1: **IP rate-limit** — from a single IP an early burst passes (~6-8), then
  APP_HASH intermittently (end result ~10-11 of 48). Fix: per-account proxies.
- ⚠️ Ceiling #2: **retroactive bans** — an account that logged in successfully may get 9999 Cheating
  later. Likely due to repeated logins of the same account with DIFFERENT device_ids (device-hopping);
  in a real one-shot flow (1 account = 1 device = 1 login) this needs separate verification.
- Varying the profile (model/fingerprint) did NOT change the success rate -> the ceiling is IP, not the profile.

---

## Disclaimer

For research and educational purposes. Reverse-engineering / automating a game against its Terms of
Service may violate them and get accounts banned. Use at your own risk and only where you are authorized.
