# Fillr on Microsoft Edge Add-ons

Edge is Chromium-based, so the existing MV3 extension runs unchanged. The Edge build reuses
`chrome/` as-is and only differs in the generated manifest. **The Chrome build and
`chrome/` are not modified.**

## Build

```bash
./build-edge.sh          # macOS / Linux / Git Bash
.\build-edge.ps1         # Windows PowerShell
```

Outputs `dist/edge/` (unpacked) and `fillr-edge-v<version>.zip` (upload this to Partner Center).
Both are gitignored. The script refuses to build if `chrome/env.js` points to localhost.

Manifest differences (done by `scripts/make-edge-manifest.js`):
- removes `http://localhost:5000/*` from `host_permissions` (dev-only)
- removes `update_url` / `key` if ever present (none today)

## Load in Edge

`edge://extensions` → Developer mode ON → **Load unpacked** → select `dist/edge/`.

## Compatibility findings

| Area | Finding |
|---|---|
| Manifest | MV3, service worker `background.js`, no Chrome-specific keys |
| APIs used | `chrome.storage.local`, `runtime.sendMessage/onMessage`, `tabs.query/sendMessage`, `scripting.executeScript` — all supported in Edge |
| Service worker | `importScripts('env.js')` is supported |
| CSP | `script-src 'self'`, no inline scripts in `popup.html`, no remote code |
| CORS | Edge extension origins are also `chrome-extension://<id>`, already allowed in `server/src/app.js`; background fetches also covered by `host_permissions`. No backend change needed |
| Auth | Raw API key + JWT in `chrome.storage.local`; same flow in Edge |
| Chrome-only APIs | None found (`identity`, `sidePanel`, `offscreen`, etc. unused) |

## Partner Center checklist (per Microsoft's publish guide)

- [ ] Partner Center account registered for Edge program
- [ ] Upload `edge.zip`
- [ ] Availability: Public, markets
- [ ] Properties: category, website (your site, not the store URL), support contact
- [ ] **Single purpose:** "Autofills placement and recruitment application forms (Google Forms and standard HTML forms) using the profile the user saved in their Fillr account."
- [ ] **Permission justifications**
  - `activeTab` — access the current tab only after the user clicks the extension, to scan/fill its form
  - `scripting` — inject the fill script into the active tab on user click (non-Google-Forms pages)
  - `storage` — keep login token, API key, learned field mappings locally
  - Host `https://fillrv2-ba1o.onrender.com/*` — Fillr backend (profile + field config)
  - Host `https://docs.google.com/forms/*` — auto-run the content script on Google Forms
- [ ] **Remote code:** No
- [ ] **Data usage:** declare personal info the extension handles (name, email, phone, address, DOB, gender, academic scores, IDs, links) and authentication info; certify per the checkboxes. Must match the privacy policy.
- [x] **Privacy policy URL:** `https://fillr.kartikpatel.tech/privacy` — updated October 24, 2026 (Version 1.1) to cover Edge/Chromium browsers, extension-isolated authentication storage, profile use, learned mappings, and extension permissions. Confirm the deployed page reflects this source change before submission.
- [ ] Listing: description ≥ 250 chars, logo 300×300 (min 128×128), optional tiles 440×280 / 1400×560, up to 6 screenshots (1280×800 or 640×480)
- [ ] Don't use "Chrome" branding in listing text or screenshots
- [ ] Notes for certification: provide a test account (email + password or API key) and a sample Google Form URL
- [ ] Submit; certification can take up to 7 business days

## Test plan

Run on Edge with `dist/edge/` loaded (also open the service worker console from `edge://extensions` → "service worker"):

1. Popup opens, no console errors
2. Save API key → profile loads
3. Google Form: open form → Scan → Fill → fields correct
4. Non-Google page with a standard form → Scan → Fill
5. Unsupported page (`edge://`, new tab) → friendly error, no crash
6. Logout → token cleared; re-login works
7. Expired/invalid key → clear error state
8. Block network → failed API request shows error
9. Close and reopen Edge → login and learned mappings persist
10. Check `edge://extensions` shows only the listed permissions
11. Regression: Chrome build still loads from `chrome/`

## Known notes

- Chrome's `chrome/manifest.json` still includes `http://localhost:5000/*` in `host_permissions`. Optional cleanup for the Chrome build; left untouched on purpose.
- `build-edge.ps1` was written but not run (no Windows here).
