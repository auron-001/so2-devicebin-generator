"""Оффлайн-генератор device_bin'ов для Standoff 2.

На каждый бин: новый случайный device_id (= android_id) -> qemu-генератор печёт
environment_b64 -> собирается device_bins_gen/binN.json.
БЕЗ инстансов, без захвата с устройства. Требует поднятого WSL-харнесса
(/root/loader_b, /root/run_warden.sh, пропатченный qemu — см. память warden-data4).

Запуск:  python gen_bins.py <кол-во>  [шаблон.json]
Потом:   python vk_batch.py accounts.txt --warden   (бины из device_bins/ по ротации)
"""
import os, sys, json, base64, subprocess, secrets, uuid, time

WSL = ["wsl.exe", "-d", "Ubuntu", "-u", "root", "--"]
CAP = "/root/cap"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "device_bins_gen")


def wsl(args, timeout=300):
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    return subprocess.run(WSL + args, capture_output=True, env=env, timeout=timeout)


# Реальные профили устройств — на каждый бин случайный (разнообразие против абуз-детекта).
PROFILES = [
    dict(man="samsung", brand="samsung", model="SM-S908E", device="b0q", product="b0qxxx",
         board="taro", hw="qcom", sdk="28", rel="9", bid="TP1A.220624.014", inc="S908EXXS2BWA2",
         fp="samsung/b0qxxx/b0q:9/TP1A.220624.014/S908EXXS2BWA2:user/release-keys"),
    dict(man="samsung", brand="samsung", model="SM-G991B", device="o1s", product="o1sxxx",
         board="exynos2100", hw="exynos2100", sdk="31", rel="12", bid="SP1A.210812.016", inc="G991BXXU3BULF",
         fp="samsung/o1sxxx/o1s:12/SP1A.210812.016/G991BXXU3BULF:user/release-keys"),
    dict(man="Xiaomi", brand="Xiaomi", model="2201123G", device="cupid", product="cupid_global",
         board="taro", hw="qcom", sdk="31", rel="12", bid="SKQ1.211006.001", inc="V13.0.5.0.SLCMIXM",
         fp="Xiaomi/cupid_global/cupid:12/SKQ1.211006.001/V13.0.5.0.SLCMIXM:user/release-keys"),
    dict(man="Google", brand="google", model="Pixel 6", device="oriole", product="oriole",
         board="oriole", hw="oriole", sdk="33", rel="13", bid="TQ3A.230805.001", inc="10316531",
         fp="google/oriole/oriole:13/TQ3A.230805.001/10316531:user/release-keys"),
    dict(man="samsung", brand="samsung", model="SM-A515F", device="a51", product="a51nnxx",
         board="exynos9611", hw="exynos9611", sdk="30", rel="11", bid="RP1A.200720.012", inc="A515FXXU5EUDA",
         fp="samsung/a51nnxx/a51:11/RP1A.200720.012/A515FXXU5EUDA:user/release-keys"),
    dict(man="Xiaomi", brand="Redmi", model="M2101K6G", device="sweet", product="sweet_global",
         board="sweet", hw="qcom", sdk="30", rel="11", bid="RKQ1.200826.002", inc="V12.5.3.0.RKFMIXM",
         fp="Redmi/sweet_global/sweet:11/RKQ1.200826.002/V12.5.3.0.RKFMIXM:user/release-keys"),
    dict(man="OnePlus", brand="OnePlus", model="NE2213", device="OP515BL1", product="NE2213",
         board="taro", hw="qcom", sdk="33", rel="13", bid="TP1A.220905.001", inc="NE2213_11.C.33",
         fp="OnePlus/NE2213/OP515BL1:13/TP1A.220905.001/NE2213_11.C.33:user/release-keys"),
    dict(man="motorola", brand="motorola", model="moto g(60)", device="hanoip", product="hanoip_retail",
         board="bengal", hw="qcom", sdk="30", rel="11", bid="RRI31.Q1-42-50", inc="42",
         fp="motorola/hanoip_retail/hanoip:11/RRI31.Q1-42-50/42:user/release-keys"),
]


def _prop_text(p: dict) -> str:
    kv = {
        "ro.build.version.sdk": p["sdk"], "ro.build.version.release": p["rel"],
        "ro.build.version.incremental": p["inc"], "ro.build.id": p["bid"],
        "ro.build.display.id": p["bid"], "ro.build.type": "user", "ro.build.tags": "release-keys",
        "ro.build.flavor": p["product"] + "-user", "ro.build.host": "builder", "ro.build.user": "dpi",
        "ro.product.model": p["model"], "ro.product.name": p["product"], "ro.product.brand": p["brand"],
        "ro.product.manufacturer": p["man"], "ro.product.device": p["device"], "ro.product.board": p["board"],
        "ro.product.cpu.abi": "arm64-v8a", "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
        "ro.hardware": p["hw"], "ro.board.platform": p["board"], "ro.bootloader": p["inc"],
        "ro.build.fingerprint": p["fp"],
        "ro.build.description": f"{p['product']}-user {p['rel']} {p['bid']} {p['inc']} release-keys",
        "ro.secure": "1", "ro.debuggable": "0", "ro.build.characteristics": "phone",
    }
    return "\n".join(f"{k}={v}" for k, v in kv.items()) + "\n"


def gen_env(android_id: str, profile: dict = None, timeout: float = 300.0) -> str:
    """Прогнать qemu-генератор с заданным android_id + профилем -> inner base64 env."""
    # записать профиль устройства (loader читает /root/cap/gen_profile)
    if profile is not None:
        prof_path = os.path.join(HERE, "device_bins_gen", "_gen_profile.txt")
        os.makedirs(os.path.dirname(prof_path), exist_ok=True)
        with open(prof_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(_prop_text(profile))
        mnt = "/mnt/" + prof_path[0].lower() + prof_path[2:].replace("\\", "/")
        wsl(["bash", "-lc", f"mkdir -p {CAP}; cp '{mnt}' {CAP}/gen_profile"])
    # подготовить входы: android_id, убрать warden-файлы (иначе warden-режим), очистить вывод
    wsl(["bash", "-lc",
         f"mkdir -p {CAP}; rm -f {CAP}/warden_arg {CAP}/warden_nonce {CAP}/getA_env.txt; "
         f"printf '%s' '{android_id}' > {CAP}/gen_androidid"])
    wsl(["bash", "/root/run_warden.sh"], timeout=timeout)   # без warden-файлов -> путь GetFull -> getA_env.txt
    p = wsl(["cat", f"{CAP}/getA_env.txt"])
    inner = (p.stdout or b"").decode("utf-8", "replace").strip()
    if not inner or not inner.startswith("97Sc"):
        raise RuntimeError(f"env не сгенерён (len={len(inner)}): {inner[:40]!r}")
    return inner


def build_bin(template: dict, android_id: str, inner_env: str, profile: dict = None) -> dict:
    b = json.loads(json.dumps(template))          # глубокая копия шаблона
    b["environment_b64"] = base64.b64encode(inner_env.encode()).decode()  # bin env = base64(inner)
    b.setdefault("device", {})
    b["device"]["device_id"] = android_id
    b["device"]["ads_id"] = str(uuid.uuid4())
    if profile is not None:
        b["device"]["device_model"] = f"{profile['man']} {profile['model']}"
        snap = b.setdefault("app_snapshot", {})
        snap["op_system"] = (f"Android OS {profile['rel']} / API-{profile['sdk']} "
                             f"({profile['bid']}/{profile['inc']})")
    return b


MIN_ENV = 3000   # inner env рабочего образца ~3900; тонкий (~1950, гонка сбора) -> ретрай


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    tmpl_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "device_bins_fresh", "bin_new1.json")
    template = json.load(open(tmpl_path, encoding="utf-8"))
    os.makedirs(OUT_DIR, exist_ok=True)
    ok = 0
    for i in range(1, n + 1):
        aid = secrets.token_hex(8)                # 16 hex = android_id/device_id
        prof = secrets.choice(PROFILES)           # случайный профиль устройства
        try:
            t0 = time.time()
            inner = ""
            for attempt in range(4):              # ретрай при тонком env
                inner = gen_env(aid, prof)
                if len(inner) >= MIN_ENV:
                    break
                print(f"    [{i}] тонкий env ({len(inner)}), ретрай {attempt+1}…")
            b = build_bin(template, aid, inner, prof)
            path = os.path.join(OUT_DIR, f"bin{i}.json")
            json.dump(b, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
            ok += 1
            print(f"[{i}/{n}] bin{i}.json {prof['man']} {prof['model']} device_id={aid} "
                  f"env_b64={len(b['environment_b64'])} ({time.time()-t0:.1f}s)")
        except Exception as ex:
            print(f"[{i}/{n}] ОШИБКА device_id={aid}: {type(ex).__name__}: {ex}")
    print(f"\n[ИТОГО] сгенерировано {ok}/{n} бинов -> {OUT_DIR}")
    print("Дальше: скопируй нужные в device_bins/ и запусти "
          "python vk_batch.py accounts.txt --warden")


if __name__ == "__main__":
    main()
