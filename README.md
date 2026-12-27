# Standoff 2 — оффлайн-генератор device_bin (environment_b64)

Генерирует валидный `device_bin` (с `environment_b64`) **полностью оффлайн**, без захвата
с реального устройства и без BlueStacks-инстанса на каждый бин. На каждый бин — свой
`device_id` и случайный профиль устройства.

Сервером подтверждено: сгенерированный env принимается (вход проходит, тикет выдаётся).

---

## ⚠️ ЧТО НЕ КОММИТИТЬ НА GITHUB (есть `.gitignore`)

- **Проприетарные файлы игры:** `libunity.so`, `base.apk`, `*.obb`, `sysroot/`, `global-metadata.dat`
  — это бинарники Axlebolt, не твои. Каждый поднимает окружение сам со своего эмулятора (см. SETUP).
- **Аккаунты и секреты:** `accounts*.txt`, `accounts_cookies/`, `vkprofile_*/`, `*_tickets.txt`,
  `results.*`, `vk_cookies*.json`, `live_*.json` — это логины/куки/токены. **Утечка = чужие акки.**
- **Спорные (на твоё усмотрение):**
  - `wsl_harness/cert_der.h` — DER сертификата подписи APK игры (публичный, но игры). Нужен для сборки.
  - `template/bin_new1.json` — содержит РЕАЛЬНЫЙ захваченный `environment_b64` одного девайса.
    Если не хочешь светить — замени на обрезанный/свой шаблон или держи локально.

---

## Как это работает (архитектура)

```
Windows (Python)                         WSL2 Ubuntu (qemu-aarch64 + bionic)
─────────────────                        ──────────────────────────────────
gen_bins.py
  на каждый бин:
   1. случайный android_id (=device_id)
   2. случайный профиль устройства  ──>  /root/cap/gen_androidid
                                         /root/cap/gen_profile
   3. запустить генератор           ──>  bash /root/run_warden.sh
                                           └─ qemu-aarch64 (пропатченный)
                                                /root/loader_b /system/lib64/libunity.so
                                                  ├─ грузит libunity.so (мини-ELF-загрузчик)
                                                  ├─ прогоняет .init_array (с пропуском падающих)
                                                  ├─ JNI_OnLoad(фейковый JavaVM из jni.c)
                                                  ├─ il2cpp_init + резолв класса
                                                  │    Axlebolt.Merger.Warden.Android.Instance
                                                  │    (через il2cpp_class_from_name)
                                                  └─ _Unwind_GetA(0xa85e5cc): gather+seal
                                                       берёт device-данные из:
                                                         __system_property_get -> gen_profile
                                                         fake JNI (jni.c) -> android_id, cert,
                                                            keystore-cert, пути, пакеты
                                                       -> environment (f7b49c + AEAD)
                                         <──  /root/cap/getA_env.txt  (inner base64)
   4. bin.environment_b64 = base64(getA_env)
      bin.device.device_id = android_id
      bin.device.device_model / app_snapshot.op_system = профиль
   -> device_bins_gen/binN.json
```

Движок запечатки (`gateway 0xbf02240` в libunity) исполняется в qemu — тот же движок,
что и у Warden (`Instance.Get(nonce,arg)`), только тут вызываем `GetFull` через
нативный `_Unwind_GetA`, который сам собирает снимок устройства и запечатывает его.

---

## Файлы

**Windows:**
- `gen_bins.py` — оркестратор. `python gen_bins.py <N> [шаблон.json]` -> N бинов в `device_bins_gen/`.
  Содержит список профилей устройств (`PROFILES`) и логику сборки бина.
- `warden_compute.py` — мост Windows↔WSL (использует vk_batch для Warden; тот же путь запуска qemu).
- `template/bin_new1.json` — шаблон бина (поля уровня приложения: apk_hash, content_hash, app_snapshot).

**WSL-харнесс (`wsl_harness/`, копируется в `/root` и собирается):**
- `loader.c` — мини-ELF-загрузчик libunity + il2cpp-boot + вызов GetFull/_Unwind_GetA.
  Читает device-данные: `__system_property_get` -> `/root/cap/gen_profile`.
- `jni.c` — фейковый JNIEnv/JavaVM. Возвращает android_id (из `/root/cap/gen_androidid`),
  подпись APK (`cert_der.h`), keystore-сертификат (`keystore_cert.h`), пути, пакеты.
- `cert_der.h` — DER подписи APK (SHA1 = apk_hash настоящих бинов).
- `keystore_cert.h` — DER ECDSA keystore-сертификата (clean_ecdsa).
- `build_loader.sh` — сборка loader_b (NDK clang, bionic).
- `run_warden.sh` — запуск qemu с loader_b (без warden-файлов -> путь GetFull -> getA_env.txt).

**Патчи qemu (`qemu_patches/`):**
- `patch_caller.py` — caller-aware `/proc/self/maps` (фейк анти-читу, реальные bionic-потокам).
- `patch_openat.py` — O_DIRECTORY-open с ENOENT -> пустая `/root/cap/emptydir` (чистый скан).
- `patch_qemu.py` — редирект `/proc/self/{maps,mounts,mountinfo}` на захваченные файлы.

---

## Быстрый старт (скрипты-автоматизаторы)

```bash
# 1) Python-зависимости (Windows):
pip install -r requirements.txt

# 2) WSL-окружение одной командой (deps + qemu+патчи + NDK + loader + cap):
wsl -d Ubuntu -u root
cp -r "/mnt/c/.../bin generator" /root/bin_generator && cd /root/bin_generator
bash setup_wsl.sh

# 3) sysroot + libunity.so с эмулятора (нужен root на эмуляторе + adb):
ADB=/mnt/c/Users/auron/adb/adb.exe bash tools/pull_sysroot.sh

# 4) сертификаты (из своего base.apk):
python3 tools/make_cert_der.py /path/to/base.apk     # -> wsl_harness/cert_der.h (SHA1 = apk_hash)
python3 tools/make_keystore_cert.py                  # -> wsl_harness/keystore_cert.h

# 5) собрать loader и проверить:
cp wsl_harness/* /root/ && bash /root/build_loader.sh
printf '%s' 'a1b2c3d4e5f60718' > /root/cap/gen_androidid && bash /root/run_warden.sh
```

**Скрипты:**
- `setup_wsl.sh` — ставит deps, качает/патчит/собирает qemu, качает NDK, собирает loader, создаёт cap/.
- `tools/pull_sysroot.sh` — тянет bionic-sysroot + libunity.so с эмулятора в `/root/sysroot`.
- `tools/make_cert_der.py <base.apk>` — вытаскивает подпись APK в `cert_der.h` (проверяет SHA1 = apk_hash).
- `tools/make_keystore_cert.py` — генерит `keystore_cert.h` (ECDSA self-signed).
- `requirements.txt` — Python-зависимости.

---

## Ручная сборка окружения С НУЛЯ (если скрипты не подошли)

> Всё ниже выполняется в WSL2 Ubuntu от root (`wsl -d Ubuntu -u root`).
> Проприетарных файлов игры в репозитории НЕТ — их берёшь со своего эмулятора/APK (см. п. 4-5).

### 0. WSL2 Ubuntu (Windows, PowerShell от админа)
```powershell
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
# перезагрузка, затем:
wsl --install -d Ubuntu
```

### 1. Зависимости (WSL)
```bash
apt-get update
apt-get install -y build-essential ninja-build meson pkg-config python3 python3-pip \
    libglib2.0-dev flex bison wget unzip git sqlite3
```

### 2. Пропатченный qemu-user (aarch64)
```bash
cd /root
wget -O qemu.tar.xz https://download.qemu.org/qemu-10.1.0.tar.xz || \
  wget -O qemu.tar.gz https://github.com/qemu/qemu/archive/refs/tags/v10.1.0.tar.gz
tar xf qemu*.tar.* && cd qemu-10.1.0
./configure --target-list=aarch64-linux-user --static --disable-werror
ninja -C build qemu-aarch64        # первичная сборка (убедиться, что собирается)

# применить патчи (ПОРЯДОК ВАЖЕН): сначала /proc-редирект, потом caller-aware, потом openat
python3 /root/bin_generator/qemu_patches/patch_qemu.py     # fill_from_cap + /proc/self/{maps,mounts,mountinfo}
python3 /root/bin_generator/qemu_patches/patch_caller.py   # caller-aware /proc/self/maps
python3 /root/bin_generator/qemu_patches/patch_openat.py   # O_DIRECTORY ENOENT -> /root/cap/emptydir
ninja -C build qemu-aarch64        # пересборка с патчами (инкрементально)
# готовый бинарь: /root/qemu-10.1.0/build/qemu-aarch64
```
(Патч-скрипты редактируют `/root/qemu-10.1.0/linux-user/syscall.c`. Если пути другие — поправь F= в скриптах.)

### 3. Android NDK r27c (для сборки loader под bionic)
```bash
cd /root && mkdir -p ndk_x && cd ndk_x
wget https://dl.google.com/android/repository/android-ndk-r27c-linux.zip
unzip -q android-ndk-r27c-linux.zip
# clang: /root/ndk_x/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
```

### 4. bionic-sysroot из эмулятора (нужен root на эмуляторе + adb)
> Эмулятор с ARM-трансляцией (BlueStacks/LDPlayer), на котором игра реально запускается.
```bash
adb connect 127.0.0.1:5555
adb pull //system/lib64/arm64 /root/sysroot/system/lib64   # 198 ARM64 .so + linker64 (API 28)
adb pull //system/lib64/arm64/libunity.so /root/sysroot/system/lib64/   # нативка игры (НЕ в репо!)
# свойства устройства (для fallback-профиля) и директории, которые сканит gather:
adb pull //dev/__properties__ /root/sysroot/dev/__properties__   # опционально
mkdir -p /root/sysroot/data/local/tmp /root/sysroot/data/data/com.axlebolt.standoff2 \
         /root/sysroot/data/user/0/com.axlebolt.standoff2 /root/sysroot/data/app
```
RVA в `loader.c`/`jni.c` (gateway 0xbf02240, _Unwind_GetA 0xa85e5cc, il2cpp-API, offset класса)
привязаны к КОНКРЕТНОЙ версии libunity.so (игра 1.2.0). При обновлении игры — пересверить по дампу.

### 5. APK-подпись и keystore-cert (заголовки)
- `cert_der.h` — DER сертификата ПОДПИСИ твоего base.apk (v2-sig block). SHA1(cert) должен совпасть
  с `apk_hash` в бинах. Извлекается из `base.apk` (его тянешь с эмулятора: `adb pull //data/app/...standoff2.../base.apk`).
- `keystore_cert.h` — генерится скриптом (обычный ECDSA P-256 self-signed, см. gen_bins историю),
  можно оставить как есть или перегенерить.

### 6. Собрать loader и подготовить cap/
```bash
cp /root/bin_generator/wsl_harness/* /root/        # loader.c, jni.c, *.h, *.sh
bash /root/build_loader.sh                         # -> /root/loader_b
mkdir -p /root/cap/emptydir
```

### 7. Проверка
```bash
printf '%s' 'a1b2c3d4e5f60718' > /root/cap/gen_androidid
bash /root/run_warden.sh      # должно напечатать [getA] ... и создать /root/cap/getA_env.txt
```

## Как запустить генерацию

```
python gen_bins.py 10            # 10 бинов -> device_bins_gen/bin1..10.json
```
Каждый бин: свой device_id + случайный профиль. ~4-10с на бин.

Проверка одного бина в боевом входе (из каталога auto get):
```
python vk_batch.py <акк>.txt --warden --device device_bins_gen/bin1.json
```
Или генерация на лету на каждый акк:
```
python vk_batch.py accounts.txt --generate --warden
```

---

## Что доказано и где потолки

- ✅ env генерируется оффлайн, сервер его ПРИНИМАЕТ (вход + тикет + warden проходят).
- ⚠️ Потолок №1: **IP rate-limit** — с одного IP проходит ~ранний всплеск (6-8), потом
  APP_HASH вперемешку (итог ~10-11 из 48). Решение: прокси per-account.
- ⚠️ Потолок №2: **ретро-баны** — акк, залогиненный успешно, может получить 9999 Cheating
  позже. Вероятно из-за повторных входов одного акка с РАЗНЫМИ device_id (device-hopping);
  в реальном one-shot (1 акк = 1 девайс = 1 вход) надо проверять отдельно.
- Вариация профиля (модель/fingerprint) на долю успеха НЕ повлияла -> потолок именно IP, не профиль.
