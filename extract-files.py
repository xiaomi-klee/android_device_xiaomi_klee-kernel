#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

import argparse
import io
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

EXTRACT_OTA = "../../../prebuilts/extract-tools/linux-x86/bin/ota_extractor"
UNPACKBOOTIMG = "../../../system/tools/mkbootimg/unpack_bootimg.py"
DEVICE_TREE = Path("../klee")

BLACKLISTED_MODULES = {
    "libarc4.ko",
    "rfkill.ko",
    "simtray.ko",
    "perf_helper.ko",
    "mi_mempool.ko",
    "migt.ko",
    "unfairmem.ko",
    "scene_swappiness.ko",
    "unionpower.ko",
    "binder_prio.ko",
    "sla.ko",
    "miwill.ko",
    "miwill_mode_redudancy.ko",
    "minet.ko",
    "mi_t1_gpio.ko",
    "millet_binder.ko",
    "millet_core.ko",
    "millet_hs.ko",
    "millet_pkg.ko",
    "millet_sig.ko",
    "millet_oem_cgroup.ko",
    "binder_gki.ko",
    "dio_dma_mapper.ko",
    "mi_log.ko",
    "mi_exception_log.ko",
    "mi_mem_epoll.ko",
    "mi_stack.ko",
    "mi_ubt.ko",
    "mi_ubt_test.ko",
    "bootmonitor.ko",
    "crash_module.ko",
    "zsmalloc.ko",
    "zram.ko",
}

SYSTEM_DLKM_KEEP = {"libarc4.ko", "rfkill.ko", "zsmalloc.ko", "zram.ko"}


def run(*args, **kwargs):
    subprocess.run(list(args), check=True, **kwargs)


def sanitize_uapi(content: bytes) -> bytes:
    text = content.decode("utf-8", errors="surrogateescape")
    text = re.sub(r"^[ \t]*#[ \t]*include[ \t]+<linux/compiler(?:_types)?\.h>[ \t]*\n", "", text, flags=re.M)
    text = text.replace("__attribute_const__", "__attribute__((__const__))")
    text = re.sub(r"\b(__user|__force|__iomem|__bitwise|__rcu|__percpu|__must_check)\b[ \t]*", "", text)
    text = re.sub(r"\b__packed\b", "__attribute__((packed))", text)

    stack = []
    out_lines = []
    for line in text.splitlines(keepends=True):
        s = line.strip()
        skipping = any(st in ("SKIP_THEN", "SKIP_ELSE", "SKIP_ALL") for st in stack)
        if re.match(r"^#\s*ifdef\s+__KERNEL__\s*(?:/\*.*\*/\s*)?$", s) or re.match(
            r"^#\s*if\s+defined\s*\(\s*__KERNEL__\s*\)\s*(?:/\*.*\*/\s*)?$", s
        ):
            stack.append("SKIP_ALL" if skipping else "SKIP_THEN")
            continue
        elif re.match(r"^#\s*ifndef\s+__KERNEL__\s*(?:/\*.*\*/\s*)?$", s) or re.match(
            r"^#\s*if\s+!\s*defined\s*\(\s*__KERNEL__\s*\)\s*(?:/\*.*\*/\s*)?$", s
        ):
            stack.append("SKIP_ALL" if skipping else "KEEP_THEN")
            continue
        elif re.match(r"^#\s*if(?:def|ndef|\b)", s):
            stack.append("SKIP_ALL" if skipping else "NORMAL")
            if not skipping:
                out_lines.append(line)
            continue
        elif re.match(r"^#\s*elif\b", s):
            if stack and stack[-1] == "SKIP_THEN":
                stack[-1] = "NORMAL"
                out_lines.append(re.sub(r"^([ \t]*#[ \t]*)elif\b", r"\1if", line, count=1))
            elif stack and stack[-1] == "KEEP_THEN":
                stack[-1] = "SKIP_ELSE"
            elif not skipping:
                out_lines.append(line)
            continue
        elif re.match(r"^#\s*else\b", s):
            if stack and stack[-1] == "SKIP_THEN":
                stack[-1] = "KEEP_ELSE"
            elif stack and stack[-1] == "KEEP_THEN":
                stack[-1] = "SKIP_ELSE"
            elif not skipping:
                out_lines.append(line)
            continue
        elif re.match(r"^#\s*endif\b", s):
            if stack:
                if stack.pop() == "NORMAL":
                    out_lines.append(line)
            else:
                out_lines.append(line)
            continue
        if not skipping:
            out_lines.append(line)
    return "".join(out_lines).encode("utf-8", errors="surrogateescape")


def generate_uapi_headers(kheaders_ko: Path, out_tgz: Path):
    data = kheaders_ko.read_bytes()
    idx = data.find(b"\xfd7zXZ\x00")
    if idx == -1:
        raise RuntimeError(f"Embedded XZ archive not found in {kheaders_ko}")
    dec = lzma.decompress(data[idx:])

    prefixes = [
        ("./include/uapi/", "usr/include/"),
        ("./include/generated/uapi/", "usr/include/"),
        ("./arch/arm64/include/uapi/", "usr/include/"),
        ("./arch/arm64/include/generated/uapi/", "usr/include/"),
    ]
    uapi_files = {}
    with tarfile.open(fileobj=io.BytesIO(dec)) as tf:
        for member in tf.getmembers():
            if not member.isfile() or not member.name.endswith(".h"):
                continue
            for src_p, dst_p in prefixes:
                if member.name.startswith(src_p):
                    rel = dst_p + member.name[len(src_p):]
                    uapi_files[rel] = sanitize_uapi(tf.extractfile(member).read())
                    break

    with tarfile.open(out_tgz, "w:gz", compresslevel=9) as out_tf:
        for rel in sorted(uapi_files):
            buf = uapi_files[rel]
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(buf)
            ti.mode = 0o644
            ti.mtime = 0
            out_tf.addfile(ti, io.BytesIO(buf))


def extract_kernel_from_boot(boot_img: Path, out_path: Path):
    with boot_img.open("rb") as f:
        hdr = f.read(4096)
        if hdr[:8] != b"ANDROID!":
            raise RuntimeError(f"Invalid boot image magic in {boot_img}")
        ksize = struct.unpack_from("<I", hdr, 8)[0]
        f.seek(4096)
        out_path.write_bytes(f.read(ksize))


def extract_dtb_from_vendor_boot(vendor_boot_img: Path, out_path: Path):
    with vendor_boot_img.open("rb") as f:
        hdr = f.read(4096)
        if hdr[:8] != b"VNDRBOOT":
            raise RuntimeError(f"Invalid vendor_boot image magic in {vendor_boot_img}")
        psize = struct.unpack_from("<I", hdr, 12)[0]
        vrsize = struct.unpack_from("<I", hdr, 24)[0]
        dtb_size = struct.unpack_from("<I", hdr, 2100)[0]
        dtb_off = psize + ((vrsize + psize - 1) // psize) * psize
        f.seek(dtb_off)
        out_path.write_bytes(f.read(dtb_size))


def copy_modules_from_dir(src_dir: Path, dst_dir: Path, keep: set = frozenset(), allow_list: set = None):
    to_remove = BLACKLISTED_MODULES - keep
    for ko in sorted(src_dir.rglob("*.ko")):
        if ko.name in to_remove:
            continue
        if allow_list is not None and ko.name not in allow_list:
            continue
        shutil.copy2(ko, dst_dir / ko.name)


def load_module_lists(dt: Path):
    def read_list(name):
        p = dt / name
        if not p.is_file():
            return None
        return {l.strip() for l in p.read_text().splitlines() if l.strip()}

    sys_l = read_list("system_dlkm.modules.load")
    vnd_l = read_list("vendor_dlkm.modules.load")
    if vnd_l is not None:
        vnd_l |= {"gps_pwr.ko", "gps_scp.ko"}
    r1 = read_list("vendor_ramdisk.modules.load")
    r2 = read_list("vendor_ramdisk.modules.load.recovery")
    ram_l = (r1 | r2) if (r1 is not None and r2 is not None) else None
    return sys_l, vnd_l, ram_l


def main():
    parser = argparse.ArgumentParser(description="Extract klee prebuilt kernel and modules.")
    parser.add_argument("source", help="Path to HyperOS OTA zip or extracted dump directory")
    parser.add_argument("--device-tree", default=str(DEVICE_TREE), help="Path to device/xiaomi/klee for modules.load filtering")
    args = parser.parse_args()

    src = Path(args.source)
    if not src.exists():
        sys.exit(f"Source not found: {src}")

    for d in ["modules/system_dlkm", "modules/vendor_dlkm", "modules/vendor_ramdisk", "dtb"]:
        shutil.rmtree(d, ignore_errors=True)
        Path(d).mkdir(parents=True)

    sys_l, vnd_l, ram_l = load_module_lists(Path(args.device_tree))

    if src.is_dir():
        print(f"Extracting from dump directory: {src}")
        extract_kernel_from_boot(src / "boot.img", Path("Image.lz4"))
        extract_dtb_from_vendor_boot(src / "vendor_boot.img", Path("dtb/mt6899.dtb"))
        copy_modules_from_dir(src / "system_dlkm/lib/modules", Path("modules/system_dlkm"), keep=SYSTEM_DLKM_KEEP, allow_list=sys_l)
        copy_modules_from_dir(src / "vendor_dlkm/lib/modules", Path("modules/vendor_dlkm"), allow_list=vnd_l)
        copy_modules_from_dir(src / "vendor_boot/ramdisk/lib/modules", Path("modules/vendor_ramdisk"), allow_list=ram_l)
        kheaders = src / "system_dlkm/lib/modules/kheaders.ko"
        if kheaders.is_file():
            generate_uapi_headers(kheaders, Path("kernel-uapi-headers.tar.gz"))
        print("Extracted files successfully from dump directory.")
        return

    if not Path(EXTRACT_OTA).is_file() or not Path(UNPACKBOOTIMG).is_file():
        sys.exit("Missing ota_extractor or unpack_bootimg.py; run from device/xiaomi/klee-kernel inside AOSP tree.")

    extract_out = Path(tempfile.mkdtemp())
    try:
        run("unzip", str(src), "payload.bin", "-d", str(extract_out))
        run(
            EXTRACT_OTA,
            "-payload", str(extract_out / "payload.bin"),
            "-output_dir", str(extract_out),
            "-partitions", "boot,vendor_boot,vendor_dlkm,system_dlkm",
        )
        extract_kernel_from_boot(extract_out / "boot.img", Path("Image.lz4"))
        extract_dtb_from_vendor_boot(extract_out / "vendor_boot.img", Path("dtb/mt6899.dtb"))

        vb_out = extract_out / "vendor_boot-out"
        vb_out.mkdir()
        run("python3", UNPACKBOOTIMG, "--boot_img", str(extract_out / "vendor_boot.img"), "--out", str(vb_out), "--format", "mkbootimg")
        ramdisk_dir = vb_out / "ramdisk"
        ramdisk_dir.mkdir()
        run("unlz4", str(vb_out / "vendor_ramdisk00"), str(vb_out / "vendor_ramdisk"))
        run("cpio", "-i", "-F", str(vb_out / "vendor_ramdisk"), "-D", str(ramdisk_dir))
        copy_modules_from_dir(ramdisk_dir, Path("modules/vendor_ramdisk"), allow_list=ram_l)

        vdlkm_out = extract_out / "vendor_dlkm"
        run("fsck.erofs", f"--extract={vdlkm_out}", str(extract_out / "vendor_dlkm.img"))
        copy_modules_from_dir(vdlkm_out / "lib", Path("modules/vendor_dlkm"), allow_list=vnd_l)

        sdlkm_out = extract_out / "system_dlkm"
        run("fsck.erofs", f"--extract={sdlkm_out}", str(extract_out / "system_dlkm.img"))
        copy_modules_from_dir(sdlkm_out / "lib", Path("modules/system_dlkm"), keep=SYSTEM_DLKM_KEEP, allow_list=sys_l)

        kheaders = Path("modules/system_dlkm/kheaders.ko")
        if kheaders.is_file():
            generate_uapi_headers(kheaders, Path("kernel-uapi-headers.tar.gz"))
    finally:
        shutil.rmtree(extract_out, ignore_errors=True)

    print("Extracted files successfully from OTA package.")


if __name__ == "__main__":
    main()
