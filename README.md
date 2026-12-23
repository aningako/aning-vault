# aning vault

Personal 2FA authenticator for Chrome. Terminal look, encrypted, local only. made by aning.

```
❯ otp --grep vpn
  [V] VPN Portal      pw+        995 439
      aning                       ▮▮▮▮▮▮▮▮▯▯ 26s
```

## screenshots

<p>
  <img src="docs/main.png" width="260" alt="codes">
  <img src="docs/add.png" width="260" alt="add a key: scan this tab, drop a QR, type a key or import">
  <img src="docs/settings.png" width="260" alt="settings">
</p>
<p>
  <img src="docs/amber.png" width="260" alt="amber accent">
  <img src="docs/locked.png" width="260" alt="locked vault">
</p>

## features

- **codes**: TOTP (SHA1 / SHA256 / SHA512, 6-8 digits, any period), HOTP counters, Steam Guard, Battle.net
- **encrypted vault**: PBKDF2-SHA256 600k → AES-256-GCM. The key only lives in memory (`chrome.storage.session`)
- **auto-lock**: after 1 min to 8 h, when the screen locks, optionally after 15 min idle, and on browser restart. Lock button in the title bar
- **add keys**: scan the QR on the current tab, drop/paste (⌘V) a screenshot or pick an image, type the setup key (base32 or hex), or paste an `otpauth://` link
- **import**: Authenticator-extension backup (.json/.txt), Google Authenticator export (`otpauth-migration://`), any list of `otpauth://` links, aning vault backups
- **@here**: keys for the site you're on float to the top. Sites where you used *fill* are remembered (works for IP-address firewalls too)
- **fill**: types the code into the page's 2FA box (also split digit boxes). Per-key **pw+ mode** appends the code to the password box instead, for firewall / VPN portals that want `password + code`
- **keyboard**: open with ⌘⇧Y / Ctrl+Shift+Y, type to search, ↑↓, Enter = copy, Shift+Enter = fill, Esc = clear
- pin, drag to reorder, sort A→Z / recently used, edit, delete, show setup key
- **QR export** of any key to move it to your phone (own QR encoder)
- **hide codes until hover** for screen sharing
- **sync**: optional, carries only the encrypted vault through Chrome sync to your other Chromes. Keys are **merged** one by one: adds, edits and deletes from every machine are kept, the latest edit of a key wins
- **backup**: encrypted export (same passphrase), plain otpauth export (with a warning), restore on a fresh install
- accents: green, amber, cyan, red, violet. Decode animation on new codes, red countdown fuse in the last 5 s
- pop-out window

## install

1. `chrome://extensions` → Developer mode on → **Load unpacked** → pick this folder
2. Pin it. Open with ⌘⇧Y
3. Set a passphrase (8+ chars). There is no recovery without it.

### move from the Authenticator extension

Authenticator → ⚙ → **Backup** → *Download backup file* (if it asks, pick the unencrypted file).
In aning vault: **+ add → import → choose backup file → import**. Then delete that file, since it holds your secrets in plain text.

## notes

- QR scanning uses Chrome's built-in `BarcodeDetector` where it exists (macOS / ChromeOS) and the bundled [jsQR](https://github.com/cozmo/jsQR) 1.4.0 everywhere else (Windows / Linux). jsQR is Apache-2.0, see `lib/vendor/jsQR-LICENSE`.
- No network requests, no analytics. The only permissions are storage, alarms, idle (auto-lock), activeTab + scripting (scan / fill on the tab you opened it on) and clipboardWrite.
- Tests: `node test/run.mjs` (RFC 4226 / 6238 vectors, import formats, crypto).
