# VaultClient

a lite biometric authentication agent for Bitwarden browser extension

> [!NOTE]
> VaultClient is only working on macOS + browsers which support stdio native messaging (including Chromium-based and Firefox-based browsers, but not Safari). It is only tested on macOS + Chrome + self-hosted Vaultwarden server at the moment.

## How-to

If you are using the official Bitwarden desktop application and the biometric authentication setting has been enabled, run `vaultclient manifest -d && vaultclient manifest` to update the native messaging host path. Otherwise, run `vaultclient manifest && vaultclient login` to generate the native messaging host manifest file and log in to your Bitwarden account. If everything is fine, just restart the browser and VaultClient should be working now.
