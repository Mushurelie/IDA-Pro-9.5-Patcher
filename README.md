# IDA Pro 9.5 Patcher & License Generator

![Python](https://img.shields.io/badge/python-3.7+-blue.svg)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey.svg)

A Python utility that automates patching IDA Pro binaries and generating valid 10-year `idapro.hexlic` license files, updated for **IDA Professional 9.5** (with backwards compatibility for IDA Pro 9.1).

> **Note:** Maintained by **Mushurelie** ([github.com/Mushurelie/IDA-Pro-9.5-Patcher](https://github.com/Mushurelie/IDA-Pro-9.5-Patcher)).  
> This project is a **modification of the original software** ([CSharperMantle/ThatNotEasy-IDA-Patcher](https://github.com/CSharperMantle/ThatNotEasy-IDA-Patcher) by ThatNotEasy / Pari Malam).
>
> **Need support for other or all IDA versions?** Please **[create an issue](https://github.com/Mushurelie/IDA-Pro-9.5-Patcher/issues)** with your IDA version and platform!

## Features

- 🛠️ **IDA 9.5 Binary Patching**: Patches the obfuscated 1024-bit RSA modulus in `.rdata`, updates the SHA-256 key-binding mask (`hexrays-local-license-rsa-v1`), and updates the four digest-XORed length checks in `.text` (`ida.dll` / `ida32.dll`), while keeping legacy IDA 9.1 support.
- 🔑 **License Generation**: Creates a valid 10-year `idapro.hexlic` with the 32-byte padding layout expected by IDA 9.5 (or 33-byte for 9.1).
- 📦 **All Add-ons Included**: `HEXX86`, `HEXX64`, `HEXARM`, `HEXARM64`, `HEXMIPS`, `HEXMIPS64`, `HEXPPC`, `HEXPPC64`, `HEXRV`, `HEXRV64`, `HEXARC`, `HEXARC64`, `HEXV850`, `HEXDALVIK`, `HEXTRICORE`, and `HEXQDSP6`.
- ✅ **Idempotent & Safe**: Detects already-patched binaries and reports `PermissionError` if run without Administrator privileges on `Program Files`.

## Supported Versions

- **IDA Professional 9.5** (Windows `ida.dll` & `ida32.dll` verified; Linux/macOS binary names supported if patterns match)
- **IDA Pro 9.1** (legacy plaintext pattern)

## Installation & Usage

```bash
git clone https://github.com/Mushurelie/IDA-Pro-9.5-Patcher.git
cd IDA-Pro-9.5-Patcher
pip install -r requirements.txt
python main.py
```

On Windows, run from an **Administrator** terminal if IDA is installed under `C:\Program Files\...`, then enter your IDA installation path (e.g. `C:\Program Files\IDA Professional 9.5`) when prompted.

## Files

- `main.py` — Interactive entry point that patches the target IDA binaries and generates/moves `idapro.hexlic`.
- `modules/patcher.py` — Binary pattern patching and RSA license signing logic.
- `modules/banners.py` — Terminal banner UI.

## Disclaimer

⚠️ **Important**: This tool is provided for **educational purposes only**. Use it only on software you legally own or have permission to modify.
