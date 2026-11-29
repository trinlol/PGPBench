# PGPBench 0.2.2

Bugfix release, delivered in-app: fixes key import and Settings persistence in the desktop app.

## Fixed

- Fixed `import_key` failing with `missing field dry_run` when importing a public or private key block from the Workbench or Keys tab.
- Fixed `save_settings` argument naming in Tauri v2 so theme, clipboard auto-clear, default profile, and update-check preferences persist properly to `settings.json`.

## Install

Click **Update now** in the notification banner, or Settings, then *Check for updates now*. Signature-verified, installed, relaunch automatic.

| File | What |
|---|---|
| `PGPBench_0.2.2_x64-setup.exe` | Installer, per-user, no admin prompt |
| `PGPBench-0.2.2-win64-portable.zip` | Portable build, one exe |

## License

MIT OR Apache-2.0, your choice.
