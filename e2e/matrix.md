# Device Matrix

Record release validation here. Do not infer physical-device integrity from an
emulator or simulator build.

| Profile | Build | Expected observations | Recorded result |
| --- | --- | --- | --- |
| Stock locked Android | release | No high root signals | Pending |
| Unlocked stock Android | release | `android.bootloader.unlocked` may fire | Pending |
| Magisk with Zygisk | release | Mount or mapped-artifact signal when visible | Pending |
| Magisk with DenyList | release | Document visible residual signals only | Pending |
| Hiding stack | release | Document observed signals and false negatives | Pending |
| KernelSU/APatch | release | Mount/root-manager signal when visible | Pending |
| Android emulator | debug | `android.emulator` | Pending |
| Stock iPhone | release | No jailbreak signal | Pending |
| Xcode-attached iPhone | debug | Debugger true, compromised false by default | Pending |
| Jailbroken iPhone (rootless) | release | `ios.jailbreak.rootless`; `ios.jailbreak.bootstrap_packages` → 40 when packages are installed | Pending |
| Jailbroken iPhone (Dopamine) | release | `ios.jailbreak.dopamine` via symlink target or bootstrap marker | Pending |
| Jailbroken iPhone (palera1n rootless) | release | `ios.jailbreak.rootless` + `ios.jailbreak.palera1n` via Zebra markers | Pending |
| Jailbroken iPhone (palera1n rootful) | release | classic artifacts + `ios.jailbreak.palera1n` + `ios.jailbreak.rootfs_writable` | Pending |
| Hidden Dopamine/palera1n (`/var/jb` removed) | release | `ios.jailbreak.preboot_residue` if `/private/preboot` is sandbox-readable | Pending |
| TrollStore sideloaded iPhone | release | `ios.sideload.trollstore` only when this app is TrollStore-installed or a helper is on disk | Pending |
