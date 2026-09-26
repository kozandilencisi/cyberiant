# Setup & Configuration

This reference covers installing, launching, and configuring Burp Suite for use as an intercepting proxy and web vulnerability scanner against a login / registration / account-management web application.

> **Authorized-use note.** Everything in this document assumes you are testing a target you own or have explicit, written permission to test, and that your activity stays strictly within the agreed scope, rate limits, and testing window. Burp actively sends attack traffic (Intruder, Scanner/Audit, Repeater). Configure scope *before* you start any automated activity so you never send a single request to an out-of-scope host. Keep your engagement authorization (scope document, rules of engagement) on hand throughout.

Official references used throughout:

- Burp Suite documentation: <https://portswigger.net/burp/documentation>
- Getting started: <https://portswigger.net/burp/documentation/desktop/getting-started>
- Web Security Academy (free labs & learning): <https://portswigger.net/web-security>
- Releases / downloads (and per-release notes, including the required Java version): <https://portswigger.net/burp/releases> and <https://portswigger.net/burp/communitydownload>

---

## Editions Compared

Burp Suite ships in three editions. Choosing the right one matters because the automated scanner, Intruder throttling, and project persistence differ sharply between them.

### Feature matrix

| Capability | Community (free) | Professional | Enterprise / DAST |
|---|---|---|---|
| Intercepting Proxy, Repeater, Decoder, Comparer, Sequencer | Yes | Yes | N/A (server-driven, no manual desktop tools in the same sense) |
| Automated vulnerability scanner (Crawl & Audit) | **No** | **Yes** | **Yes** (continuous / scheduled, CI/CD-oriented) |
| Intruder | Yes, but **heavily rate-throttled** (artificial delay, demo-only) | **Full speed**, all attack types | N/A |
| Save/restore project to disk (project files) | **No** (temporary, in-memory only) | **Yes** (disk-based project files) | Managed centrally |
| Burp built-in browser | Yes | Yes | N/A |
| BApp Store extensions | Yes (subset) | Yes (all) | Limited |
| Montoya API / extensions | Yes | Yes | Limited |
| REST API for automation | **No** | **Yes** (local REST API) | **Yes** (full enterprise API, scheduling, integrations) |
| CI/CD integration | No | Limited (via REST API + CLI patterns) | **Yes** (native, designed for pipelines) |
| DOM Invader | Yes | Yes | N/A |
| Live scanning / continuous DAST | No | Manual scans | **Yes** |
| Collaborator (out-of-band testing) | Public server only | Public + private server support | Yes |
| Licensing | Free, no account features gated by license | Annual per-user license | Annual subscription (per-site / per-scan-scaling) |

### Practical guidance

- **Community** is fine for learning and for purely manual proxy/Repeater work, but the Intruder throttle makes real fuzzing impractical, and you cannot save your work between sessions. It has no scanner.
- **Professional** is the standard tool for hands-on authorized penetration testing: full scanner (Crawl & Audit), full-speed Intruder, disk-based projects, and the local REST API.
- **Enterprise / DAST** (marketed as *Burp Suite DAST*) is the server product for scheduled, continuous scanning integrated into CI/CD and vulnerability-management workflows. It is not a desktop tool.

Product/pricing pages:

- <https://portswigger.net/burp/pro>
- <https://portswigger.net/burp/enterprise> (Burp Suite DAST)
- <https://portswigger.net/burp/vulnerability-scanner>

---

## Installation

Burp Suite is a Java application. Modern installers bundle a private Java runtime (JRE), so you normally do **not** need a system Java. A standalone `.jar` is also provided for environments where you want to run under your own JVM (for example, headless CI or fine-grained memory control).

Download only from the official PortSwigger site to avoid tampered builds. The download and release-notes page also states the exact Java version each build needs — always confirm there rather than assuming: <https://portswigger.net/burp/releases>

### Windows

1. Download the `.exe` installer (64-bit) from PortSwigger.
2. Run it; it installs a bundled JRE and creates Start Menu / desktop shortcuts.
3. Launch from the shortcut.

### macOS

1. Download the `.dmg` (there are separate builds for Apple Silicon / `arm64` and Intel / `x86_64` — pick the one matching your Mac).
2. Open the `.dmg` and drag Burp Suite to Applications.
3. First launch may require approving it in **System Settings → Privacy & Security** if Gatekeeper flags it.

### Linux

The `.sh` installer bundles a JRE:

```bash
# Make the installer executable and run it
chmod +x burpsuite_pro_linux_v2025_X_X.sh
./burpsuite_pro_linux_v2025_X_X.sh
```

Follow the graphical prompts (or run with `-q` for an unattended install). The installer places a launcher, typically under `/opt/BurpSuitePro` or a user directory, and adds a menu entry.

### Standalone JAR (any OS)

Run under a system JVM. Current Burp builds are built for and ship with **Java 21** (this has moved upward over time — earlier builds used Java 17), so install a matching JDK/JRE and confirm the exact requirement in the release notes for the build you downloaded (<https://portswigger.net/burp/releases>):

```bash
java -jar burpsuite_pro.jar
```

Use the standalone jar when you need to control the JVM explicitly, run without the bundled runtime, or script launches.

### Bundled JRE vs system Java

| Aspect | Bundled JRE (installer) | Standalone JAR + system Java |
|---|---|---|
| Setup | Simplest, no Java needed | Requires a compatible JDK/JRE installed (Java 21 for current builds) |
| JVM tuning | Edit the installer's `.vmoptions` file | Pass flags directly on the command line |
| Best for | Desktop testers | Headless, CI, custom memory/GC tuning |

### JVM memory allocation (`-Xmx`) and when to raise it

Burp holds request/response history, scan data, and site-map state in memory. Large scopes, long engagements, big scan queues, and heavy Intruder attacks can exhaust the default heap and cause slowdowns or out-of-memory errors.

**Raise `-Xmx` when you see:** sluggish UI, "out of memory" warnings, very large site maps, or long-running audits.

Rule of thumb: allocate up to about half of physical RAM, leaving headroom for the OS and browser. Common values: `-Xmx4g`, `-Xmx8g`, `-Xmx16g`.

Standalone jar:

```bash
# Allocate 8 GB max heap
java -jar -Xmx8g burpsuite_pro.jar
```

Installed build — edit the `.vmoptions` file next to the Burp executable (for example `BurpSuitePro.vmoptions` on Windows, or the equivalent in the install directory on Linux/macOS):

```text
-Xmx8g
-Dawt.useSystemAAFontSettings=on
```

> **Tip.** For very large disk-based projects, also ensure plenty of free disk space — Burp streams project data to the project file, so heap pressure is reduced when you use a disk-based project (Professional).

---

## First Launch

### Choosing a project type

On startup Burp shows the project chooser:

| Option | Availability | Use when |
|---|---|---|
| **Temporary project** | All editions | Quick, throwaway testing; nothing is saved to disk. |
| **New project on disk** | Professional only | Real engagements — work is persisted and survives restarts/crashes. |
| **Open existing project** | Professional only | Resume prior work. |

For any authorized engagement on Professional, choose **New project on disk** and store it somewhere backed up but access-controlled (project files can contain credentials and sensitive response data).

### Choosing a configuration

The second step of startup lets you pick configuration:

- **Use Burp defaults** — clean slate.
- **Use options saved with project** — reuse the project's own settings.
- **Load from configuration file** — apply a saved JSON configuration (a *configuration library* entry). This is how you standardize scope, scan settings, and proxy setup across engagements.

### Project options vs user options

Burp separates settings into two scopes (in current versions both live under the unified **Settings** dialog, filterable by scope):

| Setting scope | Travels with | Examples |
|---|---|---|
| **Project settings** | The individual project | Target scope, session handling rules, project-specific scan config, proxy match/replace tied to the target |
| **User settings** | Your Burp installation / user, across all projects | Display/theme, hotkeys, connection defaults, TLS/upstream defaults, BApp/extension settings, REST API |

Understanding this split avoids surprises: scope you set is per-project; your global preferences are user-level.

### Configuration library

A **configuration library** is a set of reusable named configurations you can apply to scans and tasks (for example a tuned "Audit checks - light" or a custom crawl profile). Manage scan configurations under **Settings → (search) scan / audit** and via the scan launch dialog, where you can save and reuse configs.

### Importing / exporting configuration as JSON

Export your current configuration to share or version-control it:

**UI path:** `Burp` (top menu) `→ Settings` — within the Settings dialog use **Export** / **Import** to write or read a JSON configuration file. You can export *all* settings or a selected subset.

Older/alternate path in some builds: `Project → Project options` and `User options` menus have their own **Save/Load** buttons.

Typical workflow:

```text
1. Configure scope, proxy listeners, scan config, session handling.
2. Burp → Settings → Export → choose "Project options" (or a subset) → save engagement-scope.json
3. On the next engagement: startup → "Load from configuration file" → engagement-scope.json
```

This makes your setup reproducible and reviewable.

Reference: <https://portswigger.net/burp/documentation/desktop/settings>

---

## Proxy Listener Setup

The Proxy is the core of Burp: your browser sends traffic through it so you can view, intercept, and modify HTTP(S).

### Default listener

Burp runs a proxy listener on **`127.0.0.1:8080`** by default.

**UI path:** `Proxy → Proxy settings` (or `Settings → Tools → Proxy`) → **Proxy listeners** section. Here you can add, edit, enable/disable listeners.

### Verifying / editing the listener

In **Proxy listeners**:

- **Bind to port** — default `8080`. Change if `8080` is in use.
- **Bind to address:**
  - **Loopback only (`127.0.0.1`)** — default and safest; only this machine can use the proxy.
  - **All interfaces (`0.0.0.0`)** — needed when a *separate* device (a phone, a VM, another host) must route through this Burp instance. **Only do this on a trusted network** and lock it down; an open proxy on all interfaces is a security risk.
  - **Specific address** — bind to one chosen interface.

### Invisible proxying

Use **invisible proxying** when a client cannot be configured to use an explicit proxy (many thick clients, some mobile apps, or tools that send non-proxy-style requests). In invisible mode Burp accepts requests that are addressed to the destination server directly rather than to the proxy.

**UI path:** Edit the listener → **Request handling** tab → check **Support invisible proxying**. Typically combined with DNS/hosts redirection (see custom hostname resolution below) so the client's traffic reaches Burp, plus a **redirect to host** rule so Burp forwards it onward.

Reference: <https://portswigger.net/burp/documentation/desktop/tools/proxy/proxy-settings>

---

## Browser Configuration

You need a browser whose HTTP(S) traffic flows through Burp's proxy. There are two clean options.

### Option A: Burp's built-in browser (recommended)

Burp bundles a preconfigured Chromium browser that already trusts Burp's CA and routes through the proxy — no manual proxy or certificate setup.

**UI path:** `Proxy → Intercept` tab → **Open browser**. Traffic from that browser appears in Proxy history immediately.

This is the fastest way to start and avoids polluting your everyday browser's settings.

> **Recorded logins.** For authenticated scanning of a login/registration app, prefer Burp's **built-in recorded login sequence** recorder, which drives the built-in browser to capture a login flow that the scanner can replay. In current builds this largely supersedes the separate *Burp Suite Navigation Recorder* Chrome extension referenced in `02` — you generally no longer need the external extension. The recorded-login workflow and how the scanner consumes it are covered in the authenticated-scanning / session material.

### Option B: External browser via proxy

Point a normal browser at `127.0.0.1:8080`.

- **FoxyProxy (Firefox/Chrome extension)** — create a proxy profile:
  - Type: HTTP
  - Host: `127.0.0.1`
  - Port: `8080`
  - Toggle it on when testing, off otherwise. FoxyProxy makes switching quick and lets you scope which URLs use the proxy.
- **System / OS proxy settings** — set the HTTP and HTTPS proxy to `127.0.0.1:8080` in the OS network settings (affects all apps using system proxy).
- **Firefox built-in** — `Settings → Network Settings → Manual proxy configuration → HTTP Proxy 127.0.0.1 Port 8080`, and check "Also use this proxy for HTTPS". Firefox has its own certificate store (see below).

After configuring, you must still install Burp's CA certificate (next section) or HTTPS sites will show certificate errors.

Reference: <https://portswigger.net/burp/documentation/desktop/getting-started/proxy-setup>

---

## Installing the Burp CA Certificate

### Why it is needed

For HTTPS, Burp acts as a man-in-the-middle: it terminates TLS from the browser and makes its own TLS connection to the server. To do this transparently, Burp generates a per-host leaf certificate signed by **Burp's own CA**. Your browser/OS will reject those certificates as untrusted until you install Burp's CA certificate into the relevant trust store. This is expected and only affects traffic you deliberately route through your Burp instance.

> The Burp built-in browser already trusts this CA, so you can skip this entirely if you use it.

### Exporting the CA certificate

1. Ensure Burp's proxy is running.
2. With a browser proxied through Burp, visit **`http://burp`** (or `http://burpsuite`).
3. Click **CA Certificate** to download `cacert.der`.

Alternatively: `Proxy → Proxy settings → Import / export CA certificate → Export → Certificate in DER format`.

### Install into Firefox (its own store)

`Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import` → select the exported certificate → check **"Trust this CA to identify websites"**.

### Install into the OS / system trust store (Chrome, Edge, Safari, most tools use this)

Convert DER to PEM if the platform needs it:

```bash
openssl x509 -inform DER -in cacert.der -out burp_ca.pem
```

**Windows:** double-click the `.der` → *Install Certificate* → **Local Machine** → *Place all certificates in the following store* → **Trusted Root Certification Authorities**. (Or `certmgr.msc`.)

**macOS:** open the certificate in **Keychain Access**, add to the **System** keychain, then set it to **Always Trust**.

**Linux (Debian/Ubuntu):**

```bash
sudo cp burp_ca.pem /usr/local/share/ca-certificates/burp_ca.crt
sudo update-ca-certificates
```

**Linux (RHEL/Fedora):**

```bash
sudo cp burp_ca.pem /etc/pki/ca-trust/source/anchors/burp_ca.crt
sudo update-ca-trust
```

### Mobile testing (Android / iOS)

For testing a mobile app or mobile browser, route the device through Burp and install the CA on the device.

**Prerequisites:**
- Bind the Burp listener to **all interfaces** (or a LAN interface) so the phone can reach it.
- On the device Wi‑Fi settings, set a **manual proxy** = your test machine's LAN IP and Burp's port (e.g. `192.168.1.50:8080`).
- Both device and machine on the same trusted network.

**Android:**
1. Browse to `http://burp` on the device, download `cacert.der`.
2. Convert to PEM and install as a **system** CA where possible. Modern Android (7+) does **not** trust user-added CAs for app traffic unless the app opts in. For system-level trust you generally need a **rooted device / emulator**, where you push the cert (Android hashes the filename) into `/system/etc/security/cacerts/`. For a standard device you can install it as a *user* certificate (`Settings → Security → Encryption & credentials → Install a certificate → CA certificate`) but many apps will still reject it due to network security config / certificate pinning.
3. Certificate pinning may require additional bypass tooling (e.g. Frida/Objection) — only on apps you are authorized to test.

**iOS:**
1. Browse to `http://burp` in Safari, download and let it install the profile.
2. `Settings → General → VPN & Device Management` → install the downloaded profile.
3. **Crucially:** `Settings → General → About → Certificate Trust Settings` → enable **full trust** for the Burp root CA (iOS does not trust it for HTTPS until you flip this toggle).

References:
- <https://portswigger.net/burp/documentation/desktop/settings/network/tls/burps-ca-certificate>
- <https://portswigger.net/burp/documentation/desktop/mobile>

---

## Upstream Proxies, SOCKS, Chaining, and Hostname Resolution

These settings live under **user settings → Network** (`Burp → Settings → Network`).

### Upstream proxy servers

When your environment requires all outbound traffic to go through a corporate/egress proxy, tell Burp to forward there after processing.

**UI path:** `Settings → Network → Connections → Upstream proxy servers`. Add a rule:

- **Destination host** — pattern (e.g. `*` for all, or `*.example.com` to scope the upstream to specific targets).
- **Proxy host / port** — the upstream proxy.
- **Authentication** — None / Basic / NTLM / Digest as required.

Multiple rules let you send some destinations through an upstream and others direct.

### SOCKS proxy

**UI path:** `Settings → Network → Connections → SOCKS proxy`. Configure a SOCKS host/port (SOCKS4/5). This is the standard way to route Burp through an SSH tunnel or a pivot into an internal network you are authorized to reach:

```bash
# Create a local SOCKS proxy over SSH, then point Burp's SOCKS settings at 127.0.0.1:1080
ssh -D 1080 -N user@jump-host.example.com
```

Then in Burp: SOCKS proxy host `127.0.0.1`, port `1080`, and enable **"Use SOCKS proxy for DNS lookups"** if the internal names must resolve on the far side of the tunnel.

### Proxy chaining

Combine the above to chain: Browser → Burp → (SOCKS tunnel and/or upstream HTTP proxy) → target. Order and scoping are controlled by the rule patterns; keep chaining scoped so you never tunnel out-of-scope hosts through a client's infrastructure.

### Custom hostname resolution

Override DNS *inside Burp only*, without touching the OS hosts file.

**UI path:** `Settings → Network → Connections → Hostname resolution`. Add entries mapping a hostname to a specific IP. Useful for:
- Hitting a specific staging/back-end server behind a load balancer.
- Testing a vhost by name while pointing it at a chosen IP.
- Working around split-horizon DNS.

### Host file overrides (OS level)

Alternatively edit the operating system hosts file (`/etc/hosts` on Linux/macOS, `C:\Windows\System32\drivers\etc\hosts` on Windows). Burp's own **Hostname resolution** table is usually preferable because it is scoped to Burp and does not affect the rest of the system.

Reference: <https://portswigger.net/burp/documentation/desktop/settings/network/connections>

---

## Task and Resource Management

Burp Professional runs work (crawls, audits, live tasks) through a **task engine** whose concurrency and rate you control via **resource pools**.

### Task engine and resource pools

A **resource pool** governs how many concurrent requests a set of tasks may use and how fast. By default tasks share a single pool; create dedicated pools to isolate and tune specific scans.

**UI path:** `Dashboard` → open a task's settings, or `Settings → (search) resource pool`. Create a pool and set:

| Setting | Effect |
|---|---|
| **Maximum concurrent requests** | Caps parallelism against the target — critical for staying within authorized rate limits and not overwhelming a fragile app. |
| **Delay between requests (fixed / with jitter)** | Throttles to a polite/authorized pace; jitter avoids lockstep patterns. |
| **Auto-throttle on errors** | Backs off when the target starts erroring. |

For a login/registration/account app, keep concurrency modest and add a delay: account systems often have rate limiting, lockout, and CAPTCHA that both distort results and can lock out real users. Assign your crawl/audit tasks to a conservative pool.

### Performance tuning checklist

- Raise `-Xmx` for large scopes (see JVM section).
- Use a **disk-based project** (Pro) to reduce heap pressure.
- Give heavy scans their own **resource pool**; cap concurrency and add delay to respect authorized rate limits.
- Tighten **target scope** so the crawler/auditor never wanders off-target — this is both a performance and an authorization safeguard.
- Choose a lean **audit configuration** (e.g. "light" / targeted checks) when a full audit is unnecessary.
- Disable unused live tasks and extensions that generate background traffic.

References:
- <https://portswigger.net/burp/documentation/desktop/automated-scanning>
- <https://portswigger.net/burp/documentation/desktop/automated-scanning/resource-pools>

---

## Terminology Note (Modern vs Deprecated)

Use current terminology when reasoning about Burp:

| Modern term | Deprecated / legacy term |
|---|---|
| **Crawl** and **Audit** (the two phases of automated scanning) | Spider (crawling), Scanner (as a standalone tab) |
| **Montoya API** (current extension API) | Legacy Extender API |
| **Extensions** managed under the Extensions tab / BApp Store | "Extender" |
| **Settings** (unified dialog) | Separate "User options" / "Project options" tabs |

---

## Quick Start Checklist (Authorized Engagement)

1. Confirm written authorization and scope; note allowed hosts, rate limits, and window.
2. Launch Burp Professional → **New project on disk** → **Load from configuration file** (your saved engagement config) or Burp defaults.
3. Set **Target → Scope** to exactly the in-scope hosts/paths *before* any active testing.
4. Verify the **proxy listener** (`127.0.0.1:8080`).
5. Open the **built-in browser** (or configure FoxyProxy + install the CA cert).
6. Configure **upstream/SOCKS** if the environment requires it; add **hostname resolution** overrides if needed.
7. Create a conservative **resource pool** (limited concurrency + delay) that respects the authorized rate limits.
8. Raise `-Xmx` if the scope is large.
9. Export your configuration as JSON for reproducibility.
10. Begin testing — strictly in-scope.
