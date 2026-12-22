# Exit codes of the pqc Windows installer

`pqc-gui-vX.Y.Z-x86_64-windows-setup.exe` is built with [Inno Setup](https://jrsoftware.org/isinfo.php). To install without any window, run:

```
pqc-gui-vX.Y.Z-x86_64-windows-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

The installer never restarts the computer.

## Setup (the installer)

| Code | Meaning |
|-----:|---------|
| 0 | Success. Setup ran to completion (or was only asked for help). |
| 1 | Setup failed to initialize. |
| 2 | The user cancelled before the installation started. |
| 3 | A fatal error while preparing the next phase of the installation (very unusual, for example no memory left). |
| 4 | A fatal error during the installation itself. |
| 5 | The user cancelled during the installation. |
| 6 | Setup was forcibly terminated by the debugger. |
| 7 | The "Preparing to Install" check found that Setup cannot continue. |
| 8 | As 7, and the system needs to be restarted first to fix the problem. |

Any other value is an error code from Windows itself.

## Uninstaller

`unins000.exe` in the installation folder accepts the same switches (`/VERYSILENT /SUPPRESSMSGBOXES`). `0` means success; the other values follow the same pattern and are listed by the maker of Inno Setup:

- Setup: <https://jrsoftware.org/ishelp/topic_setupexitcodes.htm>
- Uninstaller: <https://jrsoftware.org/ishelp/topic_uninstexitcodes.htm>
