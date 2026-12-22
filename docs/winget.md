# Installing with winget, and how the package gets there

## For a person installing it

Once the package has been accepted into the Windows Package Manager community repository:

```powershell
winget install DNetEngine.DNetEngine
```

(`winget install dnet-engine` works too, the short name.) `winget upgrade DNetEngine.DNetEngine` updates it and
`winget uninstall DNetEngine.DNetEngine` removes it. The installer asks for administrator rights itself: the service
runs as the system account.

Until it is accepted, download the installer from the
[Releases page](https://github.com/nikhlgoel/dnet-engine/releases) instead.

## For the publisher: getting a release into winget

The manifests are templates in `installer/winget/`; the release workflow renders them and attaches
`winget-manifests.zip` to every release. To check and submit them:

1. Publish the release (not a draft): the installer's address must answer to anyone.
2. `.\installer\Publish-Winget.ps1 -Version 0.2.2` renders the manifests from the release's own `SHA256SUMS.txt` and runs
   `winget validate`.
3. Optional, to see it install from the manifests (administrator, once: `winget settings --enable LocalManifestFiles`):
   `winget install --manifest target\winget\0.2.2`.
4. `.\installer\Publish-Winget.ps1 -Version 0.2.2 -Submit` opens the pull request to
   [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) with `wingetcreate` (`winget install Microsoft.WingetCreate`).
   The first time, Microsoft's contributor licence bot asks you to sign the CLA on the pull request; only you can.
5. Microsoft's automated checks install the package on their machines and scan it, then a moderator reviews it. An unsigned
   or self-signed installer is allowed, but it can draw a SmartScreen or antivirus question; answer on the pull request.

Each later release is the same four steps with the new version number.
