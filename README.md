# Decryptor
Decrypt Pecrypt
# pCrypt Decryptor

**By: .k.iv. | izd9**

A tool that decrypts `.pcrypt` files used by MTA (Multi Theft Auto) servers.
It uses `XTEA with 32 rounds`, matching MTA's `teaDecode` implementation, where
the key is the first 16 bytes of the map key. Output is the original decrypted
files (`.dff` / `.txd` / `.col`), ready to use.

The tool decrypts **only files inside its own folder** — this is by design,
not a limitation you can bypass.

---

## Requirements

- Windows (x86/x64)
- **.NET Framework 4.5+** (already installed on Win10/11 in most cases)
- For automatic key extraction from `key.pcrypt`: **MTA Server** must be installed

No admin privileges needed. No network connections.

---

## Quick Start

1. Put the tool in an empty folder.
2. Drop in the map files: `dff.pcrypt`, `txd.pcrypt`, `col.pcrypt`
   (or any `.pcrypt` except `key.pcrypt`).
3. Place `key.pcrypt` alongside them if you have it.
4. Double-click **`PCrypt Decryptor.bat`** — or run `pcrypt.exe` directly.

Output lands in `decrypted\` inside the tool's folder, preserving the
original folder structure.

---

## How It Gets the Key (in order)

The tool tries these sources in order, and uses the first key that
successfully decrypts a probe file:

1. **`--key` argument** — if you pass the key on the command line.
2. **`key.pcrypt` in the tool's folder** — launches MTA Server headless in
   the background with a temp resource that hooks `decodeString` and logs
   the key to `run_log.txt`, which the tool reads. Takes 5–25 seconds.
3. **Scan tool folder files** — searches for key-like strings in any
   `.txt / .ini / .cfg / .json / .xml / .lua / .key ...` file, or any file
   whose name contains `key` / `pass` / `مفتاح`.
4. **Interactive prompt** — if nothing succeeds, asks you to type the key
   (3 attempts).

If a key was cached from a previous `key.pcrypt` (matching sha256), the tool
retrieves it from cache instantly without re-running MTA:
`%LOCALAPPDATA%\pcrypt-decrypt\key_cache.txt`.

---

## Flags

| Flag | Purpose |
|------|---------|
| `-k, --key <string>` | Key as a string — skips all auto-discovery |
| `--ask` | Forces the interactive prompt even if a key was auto-found |
| `-o, --out <dir>` | Output directory (must be inside the tool's folder) |

All flags are optional. No flags = fully automatic mode.

### Examples

```bat
rem automatic — uses key.pcrypt or any key found in the folder
pcrypt.exe

rem force manual key entry
pcrypt.exe --ask

rem provide key directly, skip discovery
pcrypt.exe --key "MySecretKey12345"

rem custom output folder (inside the tool)
pcrypt.exe -o "decrypted_v2"
