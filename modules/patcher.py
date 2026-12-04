# -*- coding: utf-8 -*-
import json
import hashlib
import os
import platform
import shutil
from datetime import datetime, timedelta

# Constants
ADDONS = [
    "HEXX86", "HEXX64", "HEXARM", "HEXARM64", "HEXMIPS", "HEXMIPS64",
    "HEXPPC", "HEXPPC64", "HEXRV", "HEXRV64", "HEXARC", "HEXARC64",
    "HEXV850", "HEXDALVIK", "HEXTRICORE", "HEXQDSP6"
]
PATCH_ORIGINAL = bytes.fromhex("EDFD425CF978")
PATCHED = bytes.fromhex("EDFD42CBF978")

# IDA 9.5 obfuscated modulus + SHA-256 key-binding mask (128B + 32B in .rdata)
PATCH_95_KEY_ORIGINAL = bytes.fromhex(
    "29f4481f796f9f66f2ff13cc4ab5b54f60845db603ba2c0bac8a9bc4b6cbdefc"
    "5c62bfc2f5ee850ac45ea97ad347e8b56dba5085af8c8aad9cc2ec626ca78a06"
    "8006d658f68651da31a0a77c65a70ed73a40d53b08edd403c095aa0bcffa52f3"
    "13ebcacaaa2ce5024a4e2b9aa70fc6092f38ae094d71e43f7690b5ddd3e9e4f7"
    "ff47838cb779e0aa34af62f47e4259e8118d0d2c417d84f8716a89c9ce678e88"
)
PATCH_95_KEY_PATCHED = bytes.fromhex(
    "29f4481f796f9f66f2ff13cc4ab5b54f60845db603ba2c0bac8a9bc4b6cbdefc"
    "5c62bfc2f5ee850ac45ea97ad347e8b56dba5085af8c8aad9cc2ec626ca78a06"
    "8006d658f68651da31a0a77c65a70ed73a40d53b08edd403c095aa0bcffa52f3"
    "13ebcacaaa2ce5024a4e2b9aa70fc6092f38ae094d71e43f7690b5ddd37ee4f7"
    "94d070dcedef38c963b5b571d748cf8cdd9d954749072826076577b6c4f133c7"
)

# IDA 9.5 key-digest XOR length checks in .text (0x80, 0x20, 0x40, 0x20)
PATCH_95_CHECKS_ORIGINAL = bytes.fromhex(
    "4533e44c89642460"
    "0fb68db30000004881f1fb000000"
    "0fb695b70000004881f2ef000000"
    "0fb69dc30000004881f3c2000000"
    "0fb685bb000000345f3c20"
)
PATCH_95_CHECKS_PATCHED = bytes.fromhex(
    "4533e44c89642460"
    "0fb68db30000004881f1ab000000"
    "0fb695b70000004881f28c000000"
    "0fb69dc30000004881f3a9000000"
    "0fb685bb00000034da3c20"
)

LICENSE_FILENAME = "idapro.hexlic"

# Public and private key values
pub_modulus_patched = int.from_bytes(
    bytes.fromhex(
        "EDFD42CBF978546E8911225884436C57140525650BCF6EBFE80EDBC5FB1DE68F4C66C29CB22EB668788AFCB0ABBB718044584B810F8970CDD"
        "F227385F75D5DDDD91D4F18937A08AA83B28C49D12DC92E7505BB38809E91BD0FBD2F2E6AB1D2E33C0C55D5BDDD478EE8BF845FCEF3C82B9D"
        "2929ECB71F4D1B3DB96E3A8E7AAF93"
    ),
    "little"
)
private_key = int.from_bytes(
    bytes.fromhex(
        "77C86ABBB7F3BB134436797B68FF47BEB1A5457816608DBFB72641814DD464DD640D711D5732D3017A1C4E63D835822F00A4EAB619A2C4791"
        "CF33F9F57F9C2AE4D9EED9981E79AC9B8F8A411F68F25B9F0C05D04D11E22A3A0D8D4672B56A61F1532282FF4E4E74759E832B70E98B9D102"
        "D07E9FB9BA8D15810B144970029874"
    ),
    "little"
)

def create_license_data(product_version: str = "9.5"):
    start_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    end_date = (datetime.now() + timedelta(days=365 * 10)).strftime("%Y-%m-%d %H:%M:%S")
    
    return {
        "header": {"version": 1},
        "payload": {
            "name": "IDAPRO9",
            "email": "idapro9@example.com",
            "licenses": [
                {
                    "id": "48-2137-ACAB-99",
                    "edition_id": "ida-pro",
                    "description": "license",
                    "license_type": "named",
                    "product": "IDA",
                    "product_id": "IDAPRO",
                    "product_version": product_version,
                    "seats": 1,
                    "start_date": start_date,
                    "end_date": end_date,
                    "issued_on": start_date,
                    "owner": "HexRays",
                    "add_ons": [],
                    "features": [],
                }
            ],
        },
    }

def add_all_addons(license_dict):
    start_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    end_date = (datetime.now() + timedelta(days=365 * 10)).strftime("%Y-%m-%d %H:%M:%S")
    
    base = license_dict["payload"]["licenses"][0]
    for idx, code in enumerate(ADDONS, start=1):
        base["add_ons"].append({
            "id": f"48-1337-0000-{idx:02}",
            "code": code,
            "owner": base["id"],
            "start_date": start_date,
            "end_date": end_date,
        })

def json_stringify_sorted(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))

def int_to_le_bytes(i: int, length: int = 128) -> bytes:
    needed = max(length, (i.bit_length() + 7) // 8)
    return i.to_bytes(needed, "little")

def le_bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "little")

def encrypt(data: bytes) -> bytes:
    encrypted = pow(le_bytes_to_int(data[::-1]), private_key, pub_modulus_patched)
    return int_to_le_bytes(encrypted)

def sign_license(payload: dict, pad_len: int = 32) -> str:
    data_str = json_stringify_sorted({"payload": payload})
    buffer = bytearray(128)
    buffer[:pad_len] = b"\x42" * pad_len
    digest = hashlib.sha256(data_str.encode()).digest()
    buffer[pad_len:pad_len + 32] = digest
    encrypted = encrypt(buffer)
    return encrypted.hex().upper()

def patch_binary(file_path: str):
    if not os.path.exists(file_path):
        print(f"Skip: {file_path} - not found")
        return None

    with open(file_path, "rb") as f:
        data = f.read()

    # Check IDA 9.5 obfuscated modulus + key-binding checks
    has_95_key_orig = data.count(PATCH_95_KEY_ORIGINAL) == 1
    has_95_key_pat = data.count(PATCH_95_KEY_PATCHED) == 1
    has_95_chk_orig = data.count(PATCH_95_CHECKS_ORIGINAL) == 1
    has_95_chk_pat = data.count(PATCH_95_CHECKS_PATCHED) == 1

    if (has_95_key_orig or has_95_key_pat) and (has_95_chk_orig or has_95_chk_pat):
        if has_95_key_pat and has_95_chk_pat:
            print(f"Patch: {file_path} - already patched (IDA 9.5) ✅")
            return "9.5"
        if has_95_key_orig:
            data = data.replace(PATCH_95_KEY_ORIGINAL, PATCH_95_KEY_PATCHED, 1)
        if has_95_chk_orig:
            data = data.replace(PATCH_95_CHECKS_ORIGINAL, PATCH_95_CHECKS_PATCHED, 1)
        try:
            with open(file_path, "wb") as f:
                f.write(data)
        except PermissionError:
            print(f"❌ Permission denied writing {file_path} (run as Administrator)")
            return "9.5"
        print(f"Patch: {file_path} - OK (IDA 9.5)")
        return "9.5"

    # Legacy IDA 9.0/9.1 plaintext modulus pattern
    if PATCHED in data:
        print(f"Patch: {file_path} - already patched ✅")
        return "9.1"
    if PATCH_ORIGINAL not in data:
        print(f"Patch: {file_path} - original pattern not found.")
        return None

    data = data.replace(PATCH_ORIGINAL, PATCHED)
    try:
        with open(file_path, "wb") as f:
            f.write(data)
    except PermissionError:
        print(f"❌ Permission denied writing {file_path} (run as Administrator)")
        return "9.1"

    print(f"Patch: {file_path} - OK")
    return "9.1"

def generate_license_file(output: str = LICENSE_FILENAME, product_version: str = "9.5", pad_len: int = 32):
    license_data = create_license_data(product_version=product_version)
    add_all_addons(license_data)
    license_data["signature"] = sign_license(license_data["payload"], pad_len=pad_len)
    with open(output, "w") as f:
        f.write(json_stringify_sorted(license_data))
    print(f"Saved new license to: {output} ✅")

def patch_platform_binaries(ida_path: str):
    os_name = platform.system().lower()
    binaries = {
        "windows": ["ida.dll", "ida32.dll"],
        "linux": ["libida.so", "libida32.so"],
        "darwin": ["libida.dylib", "libida32.dylib"],
    }.get(os_name, [])

    if not binaries:
        print(f"Unsupported OS: {os_name}")
        return None

    detected_version = None
    for binary in binaries:
        ver = patch_binary(os.path.join(ida_path, binary))
        if ver is not None:
            detected_version = ver
    return detected_version

def move_license_file(ida_path: str):
    try:
        dest = os.path.join(ida_path, LICENSE_FILENAME)
        shutil.move(LICENSE_FILENAME, dest)
        print(f"Moved license to: {dest} ✅\n")
    except Exception as e:
        print(f"❌ Failed to move license: {e}\n")
