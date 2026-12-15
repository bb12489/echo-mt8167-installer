# Echo MT8167 Mini-Linux RAM Recovery & Host Installer (`crumpet` / `doebrite`)

A standalone, **recovery-image-free** and **OEM-binary-free** RAM recovery and cross-platform host installer for Amazon Echo MT8167 raw-NAND devices:

- **Crumpet** (Echo Dot 3rd Gen Refresh, Fire OS `NS6561/4955`–`NS65751/8888`, `0xE600` & `0xD600` TEE2)
- **Doebrite** (Echo Dot 3 with clock, Fire OS `NS6561/4955N` (`0xE600`) and `NS6573/6562`–`NS65751/8888` (`0xD600`))

No BROM access is required, no third-party recovery device tree is used, and **no Amazon firmware binaries are stored in this repository**.

> [!WARNING]
> **Permanent brick risk & no liability:** This software is provided **"as is"** without warranty of any kind. The author takes **no responsibility and accepts no liability** for bricked devices, data loss, hardware damage, or any other issues resulting from using this tool — you use it entirely at your own risk.
>
> Without BROM access, flashing early boot stages can permanently brick the device: on Crumpet, the persistent bootchain patch modifies `brhgptpl_0` (Preloader) and `tee1` (validating `tee2` beforehand); on Doebrite, Preloader, TEE1, TEE2 and both LK copies stay **stock**, but `brhgptpl_0` is still erased/rewritten (so a power loss during that write can also brick a No-BROM unit). Always take the full NAND backup offered by the installer and keep power connected throughout flashing.

## Installer Modes

1. **Bootchain patch + Boot/System images** — flashes custom `boot.img` and `system.img` pairs (e.g. EchoMuse) into the inactive A/B slot with mandatory pre-write snapshots, automatic rollback on failure, optional Wi-Fi/ADB provisioning (`echomuse-install.json`), BCB slot activation, and clean unmount/poweroff. On Doebrite, `boot.img` is wrapped into a Chain-B container and only the physical 15,990,784-byte slot window is snapshotted/written; rollback restores `brhgptpl_0` and the inactive slot.
2. **Bootchain patch only (`--bootchain-only` / `-BootchainOnly`)** — Crumpet: installs or verifies the Preloader/TEE1 bootchain patch (including Action-button LK Fastboot and software dummy MEID `EchoMuseDummyID1`). Doebrite: verifies stock LK, ensures the 64 MiB A/B GPT in `brhgptpl_0` and `Successful=1` BCB, leaving Boot/System slots, active slot and Userdata untouched.
3. **Bootchain patch + FireOS Root-ADB (`--root-adb` / `-RootAdb`)** — enables USB + WLAN (`tcp/5555`) Root-ADB (or USB-only with `--usb-only` / `-UsbOnly`) on stock FireOS by patching `boot` into a RAM overlay with zero installer writes to `system` or `userdata` (FireOS persists the authorized ADB public key into `/data/misc/adb/adb_keys` on first boot), keeping SELinux `Enforcing` and ADB public-key auth enabled. When both slots hold matching stock FireOS, the inactive slot is patched and activated so the prior active slot remains an untouched stock backup.

## Quick Start

### 1. Download the Installer

Download `echo-mt8167-installer.zip` (and optionally `echo-mt8167-installer.zip.sha256` to verify the download) from the [Releases page](https://github.com/Devily0204/echo-mt8167-installer/releases) and extract the archive into a local folder.

No build or manual firmware download is required: the prebuilt mini-Linux RAM recovery is already included in the ZIP, and the verified Amazon OTA components are fetched automatically on first run (and cached locally in `donor-cache/`).

### 2. Enter Fastboot

1. Unplug the Echo Dot from power.
2. Connect the Echo Dot to your PC with a Micro-USB **data** cable (under the rubber base pad).
3. Press and hold the **Action button** (dot button).
4. While holding the Action button, plug in power until `0BB4:0C01` appears (on Windows, bind `0BB4:0C01` to **WinUSB** via Zadig).

### 3. Run the Installer Wizard

**Windows (PowerShell):**
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Crumpet.ps1
```

**Linux / macOS:**
```bash
./install-crumpet.sh
```

## Running Offline Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## Third-Party Notices

See [`NOTICE`](NOTICE) for third-party open-source component notices.
