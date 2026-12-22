# The Microsoft Store package

`AppxManifest.xml.in` and `build-msix.ps1` make the `.msix` that is uploaded to Partner Center. The `store.yml` workflow runs them on a Windows runner.

## Publishing

1. In Partner Center, reserve the name **pqc** and open the app's **Product identity** page. Copy three values:
   - **Package/Identity/Name**
   - **Package/Identity/Publisher** (starts with `CN=`)
   - **Package/Identity/PublisherDisplayName**
2. Save them once as repository variables `MSIX_IDENTITY_NAME`, `MSIX_PUBLISHER` and `MSIX_PUBLISHER_DISPLAY_NAME` (Settings, Secrets and variables, Actions, Variables). They are not secret. Or type them into the "Run workflow" form each time.
3. Actions, **Microsoft Store package**, Run workflow, on the commit or tag to publish.
4. Download the `msix-for-the-store` artifact and upload the `.msix` in the app's submission, under Packages.
5. In the submission, give the privacy policy URL `https://github.com/eljake/pqc/blob/main/PRIVACY.md`, and fill in the listing (description, screenshots, age rating).

The package is **not signed**: the Store signs it. The workflow signs a throwaway copy with a test certificate, installs it, checks the program is in it, and removes it, so a broken package fails the run. A package built with the placeholder identity (no variables set) passes that test but the Store will refuse it.

## Details

- The version is the one in `Cargo.toml` with a fourth number `0` added (the Store keeps the last number for itself), so 0.9.9 becomes 0.9.9.0. Each upload needs a higher version.
- It is a full trust desktop program (`runFullTrust`), for Windows 10 version 1809 and later, x64 only.
- The pictures in `Assets/` are made from `gui/assets/icon.svg` by `make-assets.sh`. The Store listing needs its own, larger pictures (screenshots, and a 300 x 300 logo): upload those in Partner Center.
- **Keys and uninstalling:** Windows gives a packaged app a private copy of `%APPDATA%`, and deletes it when the app is uninstalled. Keys kept in the default key folder are therefore lost on uninstall (a key folder the person chooses elsewhere, such as Documents, is not touched). Say so in the store listing, and consider making the app warn about it before this is published.
