from modules.patcher import generate_license_file, patch_platform_binaries, move_license_file
from modules.banners import banners
import os

if __name__ == "__main__":
    banners()

    ida_path = input("📁 Enter full IDA installation path: ").strip('"').strip()
    if not os.path.isdir(ida_path):
        print(f"❌ Invalid path: {ida_path}")
    else:
        print()
        detected_version = patch_platform_binaries(ida_path)
        product_version = detected_version or "9.5"
        pad_len = 32 if product_version == "9.5" else 33
        generate_license_file(product_version=product_version, pad_len=pad_len)
        move_license_file(ida_path)
