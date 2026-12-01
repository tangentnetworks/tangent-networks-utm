# Installing the Tangent Networks CA on Client Machines

SSL inspection only works without browser errors if every client trusts the
appliance's Certificate Authority (CA). Without it, HTTPS sites fail with
`SEC_ERROR_UNKNOWN_ISSUER`, and sites that use HSTS (YouTube, Google, GitHub
and many others) show "Software is Preventing Firefox From Safely Connecting"
with no option to add an exception.

Only traffic that is actually inspected needs the CA. A zone that is excluded
from SSL inspection (for example a staff network) does not require it.

The CA is generated during `TN_NET_SET.sh` (Stage 23) and served by the
appliance at:

```
http://<ROUTER_LAN_IP>/certs/tangent-ca.crt
```

For example: `http://10.0.5.1/certs/tangent-ca.crt`

The commands below use `CA_URL` as a variable, so set it once:

```sh
CA_URL="http://10.0.5.1/certs/tangent-ca.crt"   # use your own address
```

The setup summary on the appliance prints the exact download URL. You can also
list the directory on the appliance: `ls /var/www/htdocs/tn/certs/`.

> **Make sure the file is the CA, not the web UI certificate.** The appliance
> also has a server certificate for its own web UI (named after the FQDN, for
> example `tangent.my.domain.crt`). Installing that as a trusted authority will
> not make inspected sites work. The CA is the one whose subject is
> `Tangent Networks CA` and that reports `CA:TRUE`.
>
> Check with OpenSSL 1.1.1 or newer (most Linux and macOS systems with current
> OpenSSL):
>
> ```sh
> openssl x509 -in /tmp/tangent-ca.crt -noout -subject -ext basicConstraints
> ```
>
> On systems whose `openssl` does not support `-ext` (including LibreSSL, as on
> the appliance itself), use:
>
> ```sh
> openssl x509 -in /tmp/tangent-ca.crt -noout -subject -text | grep -A2 "Basic Constraints"
> ```

Browsers and programs keep their own trust stores, so the CA has to be
installed in each place you use: the system store (curl, Python, apt, etc.)
and every browser that has its own store.

## Testing status of this guide

| Platform                        | Status                                         |
| ------------------------------- | ---------------------------------------------- |
| Debian / Devuan, Firefox ESR    | Tested by the project owner                    |
| Android                         | To be tested by the project owner              |
| Windows, macOS, iOS / iPadOS    | Written from vendor documentation, NOT tested  |

Menu names change between OS versions. If a step does not match your device,
search the Settings app for "certificate" and report what you found, so the
guide can be corrected.

## Step 0: Know the fingerprint before you start

On the appliance, print the fingerprints of the CA (both SHA-256 and SHA-1,
because some systems only display SHA-1):

```sh
openssl x509 -noout -fingerprint -sha256 -in /etc/ssl/tn-ca.crt
openssl x509 -noout -fingerprint -sha1   -in /etc/ssl/tn-ca.crt
```

On every client, compare the file you downloaded with these values **before**
you trust it. If they differ, stop (see Troubleshooting).

## Step 1: Install the NSS tools (Linux)

Firefox and Chrome/Chromium on Linux use NSS databases, managed with
`certutil`. Install it first:

| Distribution                 | Package             | Command                                 |
| ---------------------------- | ------------------- | --------------------------------------- |
| Debian, Devuan, Ubuntu, Mint | `libnss3-tools`     | `sudo apt install libnss3-tools`        |
| Fedora, RHEL, Rocky, Alma    | `nss-tools`         | `sudo dnf install nss-tools`            |
| openSUSE                     | `mozilla-nss-tools` | `sudo zypper install mozilla-nss-tools` |
| Arch, Manjaro                | `nss`               | `sudo pacman -S nss`                    |

## Step 2: Download the CA and verify it (Linux)

```sh
curl -o /tmp/tangent-ca.crt "$CA_URL"
openssl x509 -noout -fingerprint -sha256 -in /tmp/tangent-ca.crt
openssl x509 -noout -subject -ext basicConstraints -in /tmp/tangent-ca.crt
```

The subject should be `Tangent Networks CA` with `CA:TRUE`. The file is saved
locally as `/tmp/tangent-ca.crt`, so the later steps are the same for everyone.

Compare the SHA256 fingerprint with the one from Step 0.

**Do not continue if the fingerprints differ.** A mismatch means you have an
old or wrong CA file (see Troubleshooting).

## Step 3: System trust store (Debian, Devuan, Ubuntu)

```sh
sudo mkdir -p /usr/local/share/ca-certificates
sudo cp /tmp/tangent-ca.crt /usr/local/share/ca-certificates/tangent-ca.crt
sudo update-ca-certificates
```

The file must end in `.crt` and live in `/usr/local/share/ca-certificates/`.
Other distributions: Fedora/RHEL use `/etc/pki/ca-trust/source/anchors/` and
`sudo update-ca-trust`; Arch uses `sudo trust anchor /tmp/tangent-ca.crt`.

## Step 4: Firefox (Linux)

Close Firefox completely first. Run these as your **normal user, not root**.
Running `certutil` as root points at root's home directory and fails with
`SEC_ERROR_BAD_DATABASE`, and can leave root-owned files in your profile.

Find your profile directory in Firefox under `about:profiles` ("Root
Directory"), then:

```sh
P="$HOME/.config/mozilla/firefox/xxxxxxxx.default-esr"   # use your own path

certutil -D -n "Tangent Networks CA" -d "sql:$P" 2>/dev/null
certutil -A -n "Tangent Networks CA" -t "C,," -i /tmp/tangent-ca.crt -d "sql:$P"
certutil -L -d "sql:$P"
```

`-D` removes any older copy first, so a previous CA cannot be left behind. The
listing should show `Tangent Networks CA` with `C,,`. Start Firefox again.

Common profile locations:

| Install type                 | Profile directory                                  |
| ---------------------------- | -------------------------------------------------- |
| Distribution package (newer) | `~/.config/mozilla/firefox/`                       |
| Distribution package (older) | `~/.mozilla/firefox/`                              |
| Snap                         | `~/snap/firefox/common/.mozilla/firefox/`          |
| Flatpak                      | `~/.var/app/org.mozilla.firefox/.mozilla/firefox/` |

**Alternative (no certutil):** in Firefox open `about:config`, set
`security.enterprise_roots.enabled` to `true`, and restart. Firefox then uses
the system store from Step 3. This does not work for snap/flatpak builds that
cannot see the host store.

## Step 5: Chrome / Chromium (Linux)

Chrome on Linux uses a per-user NSS database. Create it if it does not exist:

```sh
mkdir -p "$HOME/.pki/nssdb"
[ -f "$HOME/.pki/nssdb/cert9.db" ] || certutil -N -d "sql:$HOME/.pki/nssdb" --empty-password

certutil -D -n "Tangent Networks CA" -d "sql:$HOME/.pki/nssdb" 2>/dev/null
certutil -A -n "Tangent Networks CA" -t "C,," -i /tmp/tangent-ca.crt -d "sql:$HOME/.pki/nssdb"
```

Restart the browser.

## Step 6: Windows 10 and 11

**Status: not tested on hardware.**

Which program uses which store:

| Program                      | Store it uses                                              |
| ---------------------------- | ---------------------------------------------------------- |
| Edge, Chrome, Windows tools  | Windows certificate store                                  |
| Firefox                      | Its own store (or the Windows store, if enabled below)     |
| Java, Python, Node, Git      | Their own stores (see "Developer tools" below)             |

**6.1 Download and check the file.** In PowerShell as a normal user (use
`curl.exe`, because plain `curl` in PowerShell is an alias for another command):

```powershell
curl.exe -o "$env:TEMP\tangent-ca.crt" http://10.0.5.1/certs/tangent-ca.crt   # use your appliance's LAN IP
certutil -dump "$env:TEMP\tangent-ca.crt"
```

In the output check: the subject contains `Tangent Networks CA`, the
extensions show `Subject Type=CA`, and the `Cert Hash(sha1)` (newer builds
also print `Cert Hash(sha256)`) matches the value from Step 0. Windows prints
hashes without colons, so compare the digits only.

**6.2 Install for the whole computer.** Open PowerShell **as Administrator**:

```powershell
certutil -addstore -f Root "$env:TEMP\tangent-ca.crt"
```

`Root` is the "Trusted Root Certification Authorities" store.

Graphical alternative: double-click the file, choose Install Certificate,
choose **Local Machine**, then "Place all certificates in the following
store" and select **Trusted Root Certification Authorities**. Do not leave it
on "Automatically select the certificate store".

Without administrator rights you can install for your own account only:
`certutil -user -addstore Root "$env:TEMP\tangent-ca.crt"`. Windows asks for
confirmation in a security dialog.

**6.3 Firefox.** Open `about:config`, set `security.enterprise_roots.enabled`
to `true`, restart Firefox. Firefox then trusts the Windows store.

**6.4 Verify.**

```powershell
certutil -store Root "Tangent Networks CA"
```

Then open `https://www.youtube.com` in Edge. The padlock certificate should be
issued by `Tangent Networks CA`.

If a command-line test with `curl.exe` fails with `CRYPT_E_NO_REVOCATION_CHECK`,
that is Windows trying to check revocation for an inspected certificate, which
has no revocation information. For a test only, add `--ssl-no-revoke`.

**6.5 Remove.** `certutil -delstore Root "Tangent Networks CA"` (use the
certificate hash instead of the name if you ever have two with the same name).

**6.6 Fleet deployment.** Do not install by hand on many machines. Use Group
Policy: Computer Configuration > Windows Settings > Security Settings > Public
Key Policies > Trusted Root Certification Authorities > Import. With Intune use
a "Trusted certificate" configuration profile. For Firefox, deploy a
`policies.json` with `"Certificates": {"ImportEnterpriseRoots": true}`; check
the exact policy name in Mozilla's policy documentation for your Firefox
version.

## Step 7: macOS

**Status: not tested on hardware.**

Safari, Chrome and most Apple apps use the system keychain. Firefox needs
`security.enterprise_roots.enabled` set to `true` in `about:config`.

**7.1 Download and check the file** (Terminal):

```sh
curl -o ~/Downloads/tangent-ca.crt http://10.0.5.1/certs/tangent-ca.crt   # use your appliance's LAN IP
openssl x509 -noout -subject -fingerprint -sha256 -in ~/Downloads/tangent-ca.crt
```

Compare the fingerprint with Step 0.

**7.2 Install and trust for all users** (needs an administrator account):

```sh
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ~/Downloads/tangent-ca.crt
```

Graphical alternative: open Keychain Access, choose File > Import Items, import
the file into the **System** keychain, double-click the certificate, expand
**Trust**, and set "When using this certificate" to **Always Trust**. Close
the window and authenticate. Merely double-clicking the file adds it without
trust: it then shows a red mark saying it is not trusted, and sites still fail.

Apple documents that on macOS 13 and later a root certificate installed
through a configuration profile is not marked as trusted for TLS by default,
so the **Always Trust** step in Keychain Access may be needed in that case too.

**7.3 Verify:**

```sh
security find-certificate -c "Tangent Networks CA" -Z /Library/Keychains/System.keychain
```

This prints the certificate hashes (SHA-256 and SHA-1); compare with Step 0.
Then open `https://www.youtube.com` in Safari and view the certificate.

**7.4 Remove:**

```sh
sudo security remove-trusted-cert -d ~/Downloads/tangent-ca.crt
sudo security delete-certificate -c "Tangent Networks CA" /Library/Keychains/System.keychain
```

**7.5 Fleet deployment.** Use your MDM (Jamf, Intune, Kandji and similar) with a
Certificate payload containing the CA. Test on one Mac first and confirm the
CA is trusted for TLS afterwards.

## Step 8: iOS and iPadOS

**Status: not tested on hardware.** The trust step below follows Apple's
documentation, "Trust manually installed certificate profiles in iOS, iPadOS
and visionOS".

All browsers and apps on iOS use the system trust, so this one procedure covers
Safari, Chrome and Firefox on the device. You must use **Safari** to download
the file.

1. Open Safari and go to `http://10.0.5.1/certs/tangent-ca.crt` (use your appliance's LAN IP).
2. When asked whether to allow a configuration profile to be downloaded,
   choose **Allow**, then **Close**.
3. Open **Settings > General > VPN & Device Management** (on older iOS versions
   a "Profile Downloaded" entry appears near the top of Settings). Under
   "Downloaded Profile" tap **Tangent Networks CA**.
4. Tap **Install**, enter the device passcode, and confirm. iOS warns that the
   certificate will not be trusted for websites until you enable it in
   Certificate Trust Settings; that is expected.
5. **Enable trust:** go to **Settings > General > About > Certificate Trust
   Settings**. Under "Enable full trust for root certificates", switch on
   **Tangent Networks CA** and confirm.

Step 5 is the one people miss. Per Apple, a manually installed root is **not**
trusted for TLS until you do it. If the "Enable full trust for root
certificates" section does not appear at all, the profile from step 3 and 4 was
not installed.

**Verify:** open Safari and go to `https://www.youtube.com`. There should be no
warning. In the profile's details you can also open the certificate and compare
the SHA-256 fingerprint with Step 0.

**Remove:** Settings > General > VPN & Device Management > the profile > Remove
Profile.

**Managed devices.** Apple states that certificates installed with Apple
Configurator or Mobile Device Management are trusted for SSL automatically, so
for a school fleet push the CA with your MDM instead of asking users to do
steps 1 to 5. On supervised devices the user cannot change the trust setting.

Apps that pin their certificates will still fail; see "Pinned applications".

## Step 9: Android

**Status: to be tested by the project owner on the available device.**

1. A screen lock (PIN, pattern or password) must be set; Android requires one
   before it installs credentials.
2. Open `http://10.0.5.1/certs/tangent-ca.crt` (use your appliance's LAN IP) in Chrome and let it download
   (it is saved in Downloads). On lab devices you can instead copy it with
   `adb push tangent-ca.crt /sdcard/Download/`.
3. Open **Settings** and install it. The path varies by version and vendor:
   - Pixel / recent Android: Settings > Security & privacy > More security &
     privacy > Encryption & credentials > **Install a certificate** > **CA
     certificate**.
   - Samsung: Settings > Security and privacy > More security settings >
     **Install from device storage** > **CA certificate**.
   - If you cannot find it, search Settings for "CA certificate".
4. Android shows a warning that a CA certificate puts your data at risk. Choose
   **Install anyway** and select `tangent-ca.crt` from Downloads.
5. Confirm under Encryption & credentials > **Trusted credentials** > **User**
   that "Tangent Networks CA" is listed. A permanent notification such as
   "Network may be monitored" now appears. That is expected and cannot be
   removed.

**Verify:** open Chrome and go to `https://www.youtube.com`. Tap the padlock
and check that the certificate issuer is `Tangent Networks CA`.

**Important limits on Android:**

- Since Android 7 (Nougat), apps that target API level 24 or higher do **not**
  trust user-installed CAs unless the app explicitly opts in (Android
  Developers Blog, "Changes to Trusted Certificate Authorities in Android
  Nougat"). So Chrome is inspected, but many apps will not trust the CA and
  will fail or refuse to connect. Only the app's developer, or a rooted device,
  can change that.
- Firefox for Android has its own handling of user CAs. Recent versions have a
  setting to use third-party CA certificates in the hidden Secret Settings
  (tap the Firefox logo in Settings > About Firefox five times). Check this on
  your Firefox version.
- Private DNS or DNS-over-HTTPS in Chrome can bypass DNS-level filtering; set
  these to off or automatic on managed devices.

**Remove:** Settings > Encryption & credentials > Trusted credentials > User >
tap the certificate > Remove.

**Fleet deployment.** Use an Android Enterprise MDM to install the CA
silently. For Chromebooks, add it in the Google Admin console under device
certificates.

## Developer tools that keep their own store

| Tool                     | How to trust the CA                                         |
| ------------------------ | ----------------------------------------------------------- |
| Python `requests`, pip   | Set `REQUESTS_CA_BUNDLE` / `PIP_CERT` to a bundle that includes the CA |
| Node.js                  | Set `NODE_EXTRA_CA_CERTS=/path/to/tangent-ca.crt`           |
| Java                     | Import into the JDK `cacerts` with `keytool -importcert`    |
| Git                      | `git config --global http.sslCAInfo /path/to/bundle.pem`    |

## Pinned applications

Some banking apps, updaters, and mobile apps pin their certificates. They
reject any inspected connection whatever you install. The only fix is to
exclude those destinations from SSL inspection on the appliance.

## Verify (Linux)

```sh
curl -sI https://www.youtube.com | head -1
openssl s_client -connect www.youtube.com:443 -servername www.youtube.com \
  </dev/null 2>/dev/null | grep -E "issuer|Verify return"
```

The issuer should be `Tangent Networks CA`. In a browser, open the padlock >
Connection > More information > View Certificate and check the issuer there.

## Troubleshooting

| Symptom                                                               | Cause and fix                                                                                                                                                                                                           |
| --------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SEC_ERROR_UNKNOWN_ISSUER`, or an HSTS error with no exception button | The CA is not trusted by that browser. Repeat the step for that browser or OS, and restart the browser fully.                                                                                                           |
| Fingerprint differs from the appliance                                | The client has an old or wrong file. Download it again, remove the old entry and import the new one.                                                                                                                    |
| The downloaded file has the wrong subject or is not a CA              | You downloaded the web UI server certificate (named after the FQDN) instead of `tangent-ca.crt`. Use the CA URL above.                                                                                                  |
| `certutil: SEC_ERROR_BAD_DATABASE`                                    | Wrong profile path, or `certutil` was run as root. Run as your normal user with the path from `about:profiles`.                                                                                                         |
| `certutil: command not found`                                         | Install the NSS tools (Step 1).                                                                                                                                                                                         |
| `SSL_ERROR_BAD_CERT_DOMAIN`                                           | Not a CA problem. The client may be using ECH or no SNI. Check that QUIC (UDP 443) is blocked so browsers fall back to TCP.                                                                                             |
| macOS shows the certificate with a red "not trusted" mark             | It was imported but not trusted. Set **Always Trust** (Step 7.2).                                                                                                                                                       |
| iOS: no "Enable full trust for root certificates" section             | The profile was not installed. Repeat steps 1 to 4 in Step 8.                                                                                                                                                           |
| Every site fails, including ones that worked                          | Check the device date and time. A wrong clock makes certificates look expired or not yet valid.                                                                                                                         |
| Banking apps, updaters and some mobile apps still fail                | They pin their certificates or ignore user-installed CAs (Android). Exclude those destinations from SSL inspection on the appliance.                                                                                    |

If the appliance's CA is ever regenerated, **every client must repeat these**
**steps** with the new file.
