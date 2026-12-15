<p align="center">
  <img src="docs/assets/logo-full.png" alt="DáUmBlock Logo" width="320" />
</p>

<h1 align="center">DáUmBlock — Whole-Home DNS AdBlocker on ESP32</h1>

**Linux / ARMv7:** A native Linux DNS service with the DáUmBlock dashboard is available in [`linux/`](linux/README.md), including builds for RK322x TV boxes. The ESP32 firmware and installer remain independent.

<p align="center">
  <strong>Turn any ESP32 board (ESP32, ESP32-C3, ESP32-S2, ESP32-S3, ESP32-C6 with Wi-Fi &amp; 4 MB+ Flash) into a 24/7 whole-home AdBlocker, Encrypted DoH DNS Server &amp; Parental Control appliance — no Raspberry Pi, no coding required.</strong>
</p>

<p align="center">
  <a href="https://celobytes.github.io/DaUmBlock/"><strong>Open 1-Click Web Installer</strong></a> &bull;
  <a href="#hardware-compatibility">Compatibility</a> &bull;
  <a href="#4-step-guided-setup-no-coding-required">4-Step Setup</a> &bull;
  <a href="#troubleshooting">Troubleshooting</a> &bull;
  <a href="#features">Features</a>
</p>

---

## One-Click Web Installer (Computer + Phone)

- **Steps 1–3 (Computer):** Flash the firmware directly from **Google Chrome** or **Microsoft Edge** at **https://celobytes.github.io/DaUmBlock/** — no Arduino IDE, no Python, and no programming needed.
- **Step 4 (Phone or PC):** Configure your home Wi-Fi in seconds right from your smartphone.

---

## Hardware Compatibility

DáUmBlock supports **any ESP32 family board with Wi-Fi and at least 4 MB of Flash** (4 MB, 8 MB, or 16 MB). The [1-Click Web Installer](https://celobytes.github.io/DaUmBlock/) automatically detects your chip and flashes the right firmware:

| Chip Family | Example Boards | BOOT Button (Factory Reset 5s) | Default Status LED |
| :--- | :--- | :--- | :--- |
| **ESP32 (Classic)** | ESP32 DevKit v1, WROOM-32, NodeMCU-32S | `GPIO 0` | `GPIO 2` (Active HIGH) |
| **ESP32-C3** | ESP32-C3 Super Mini, ESP32-C3 DevKitM | `GPIO 9` | `GPIO 8` (Active LOW) |
| **ESP32-S2** | ESP32-S2 Mini, ESP32-S2 DevKit | `GPIO 0` | `LED_BUILTIN` / `GPIO 15` |
| **ESP32-S3** | ESP32-S3 DevKitC, Super Mini, Zero | `GPIO 0` | `LED_BUILTIN` (RGB) |
| **ESP32-C6** | ESP32-C6 DevKitC (Wi-Fi 6 2.4 GHz) | `GPIO 9` | `LED_BUILTIN` (RGB) |

> **Not compatible:** ESP8266, ESP32-H2 (no Wi-Fi), or modules with only 2 MB Flash.

Example board reference (**ESP32-C3 Super Mini**):

<p align="center">
  <img src="docs/assets/esp32-c3-board.svg" alt="ESP32-C3 Super Mini Example Diagram" width="420" />
</p>

1. **USB-C / Micro-USB port** (connects to your PC with a USB **data** cable)
2. **2.4 GHz Wi-Fi antenna**
3. **BOOT button** (hold 5s while powered on for Factory Reset)
4. **RST / EN button** (reboots the board)
5. **ESP32 / C3 / S2 / S3 / C6 chip (4 MB+ Flash)**
6. **Status LED** (blinks on setup/sync/blocked queries)

---

## 4-Step Guided Setup (No Coding Required)

### Step 1 — Connect the Board (PC)
Plug your **ESP32** board into your computer using a **USB data cable** *(thin charge-only cables will not show a serial port)*.

### Step 2 — Select the Serial Port
Open **https://celobytes.github.io/DaUmBlock/** in Chrome or Edge, click **Install DáUmBlock now**, and select the port that appears when you plug in the board — usually **`USB JTAG/serial debug unit`** (ESP32-C3/S3/C6) or **`CP210x` / `CH340`** (classic ESP32 DevKit):

<p align="center">
  <img src="docs/assets/port-picker-win.svg" alt="Selecting the ESP32-C3 COM Port in Browser" width="420" />
</p>

- **Not sure which port to pick?** Unplug the ESP32, click Install to see existing ports, close it, plug the ESP32 back in, and pick the **new port** that appeared (or check Windows *Device Manager → Ports (COM & LPT)*).
- **Port failed to open?** Close Arduino IDE or any Serial Monitor, try a different USB data cable, and check Device Manager.

### Step 3 — Flash the Firmware
Click **Connect** → **Install DáUmBlock** and wait about **15 seconds** until installation finishes.

### Step 4 — Configure Wi-Fi from Your Phone (or PC)

<p align="center">
  <img src="docs/assets/setup-phone-flow.svg" alt="Phone Wi-Fi Setup Flow" width="600" />
</p>

1. Once flashing completes, power your ESP32 (you can even plug it into a regular USB charger). Its status LED blinks slowly.
2. On your **phone** (or PC), join the temporary Wi-Fi network named **`DáUmBlock-Setup`** *(no initial password)*.
3. Open Chrome/Safari and type **`http://192.168.4.1`** *(uses standard HTTP port **80** — just type `http://192.168.4.1` cleanly without `https`)*.
4. **Account:** Create your admin username and password.
5. **Home Wi-Fi + Static IP:** Pick your **2.4 GHz** home Wi-Fi network *(ESP32 does not support 5 GHz)*, enter your router password, and **enable Static IP** (e.g., `192.168.1.53`).
6. **Whole-Home Protection (DNS Port 53):** Note DáUmBlock's IP and set it as **Primary DNS (Port 53)** in your home router's DHCP settings (or directly on your phone, PC, or Smart TV Wi-Fi).

> ### Why is enabling Static IP so important?
> If you leave DHCP (automatic IP) enabled, a power outage or router reboot can give the ESP32 a different IP address — causing devices in your home to lose DNS until you reconfigure them. Enabling **Static IP** keeps DáUmBlock at the exact same address forever (e.g. `192.168.1.53`) for reliable 24/7 ad blocking.

---

## Step 5 — How to Configure DNS (Router, Windows, Android, iPhone & Smart TV)

> Tip: You can also use the **interactive IP generator** inside the [Web Installer page](https://celobytes.github.io/DaUmBlock/#dns-guide-section).

Replace `192.168.1.53` below with the IP address assigned to your DáUmBlock (**DNS Port 53**):

### Option A: Router (Protects the Entire Home — Recommended)
1. Open your router admin page in a browser (usually `http://192.168.1.1` or `http://192.168.0.1` — check the sticker under your router).
2. Go to **Network / LAN → DHCP Server** *(sometimes called LAN Settings or DHCP)*.
3. Set **Primary DNS** to `192.168.1.53`. **Leave Secondary DNS blank** (or repeat `192.168.1.53`) so devices do not bypass ad blocking via `8.8.8.8`.
4. Save and reconnect Wi-Fi on your devices (or reboot the router).

> Some ISP-provided routers lock DHCP DNS settings. If yours does, configure DNS directly on your devices below:

<details>
<summary><strong>Windows 10 / 11</strong></summary>

1. Open **Settings → Network & internet → Wi-Fi** (or **Ethernet**) → click your network **Properties**.
2. Next to **DNS server assignment**, click **Edit**, switch to **Manual**, and turn on **IPv4**.
3. Set **Preferred DNS** to `192.168.1.53` (leave Alternate DNS blank) and click **Save**.
4. In Chrome/Edge (*Settings → Privacy & security → Security*), keep **Use secure DNS** set to your OS default or off so the browser does not bypass DáUmBlock.

</details>

<details>
<summary><strong>Android</strong></summary>

1. Open **Settings → Wi-Fi**, tap the gear icon next to your Wi-Fi → **Edit (pencil)**.
2. Tap **Advanced options** and change **IP settings** from *DHCP* to **Static**.
3. Set **DNS 1** to `192.168.1.53`, clear **DNS 2** (or repeat `192.168.1.53`), and tap **Save**.
4. **Important:** Open **Settings → Network & internet → Private DNS** and set it to **Off** (or Automatic), otherwise Android bypasses local DNS.

</details>

<details>
<summary><strong>iPhone / iPad (iOS)</strong></summary>

1. Open **Settings → Wi-Fi** and tap the blue **(i)** next to your network.
2. Scroll to **Configure DNS** and choose **Manual**.
3. Tap the red **−** to delete existing servers, tap **Add Server**, type `192.168.1.53`, and tap **Save**.

</details>

<details>
<summary><strong>Smart TV (Samsung / LG / Android TV)</strong></summary>

1. Open **Settings → General → Network → Network Status → IP Settings**.
2. Change **DNS Setting** to **Enter manually**.
3. Type `192.168.1.53` and confirm **OK / Save**.

</details>

---

## Troubleshooting

- **Browser says "Failed to open serial port" or board won't connect:**
  1. Close **Arduino IDE** or any other **Serial Monitor** holding the COM port.
  2. Switch to a verified **USB data cable** (some cables only deliver power).
  3. Open **Windows Device Manager** (*Win + X → Device Manager → Ports (COM & LPT)*) and verify your board appears (`USB JTAG/serial debug unit`, `CP210x`, or `CH340`).
  4. **BOOT / RST Recovery Mode:** With the board plugged in, hold **BOOT**, tap **RST** (or **EN**) once, release **RST**, then release **BOOT**, and click Install again.
- **Cannot open `http://192.168.4.1` on phone:**
  Temporarily turn off mobile data (4G/5G) while connected to **`DáUmBlock-Setup`**, and make sure the URL starts with `http://` (not `https://`).
- **Forgot password, mistyped Static IP, or changed router (Factory Reset):**
  While the ESP32 is powered on, hold the physical **BOOT** button (`GPIO 0` on ESP32/S2/S3, `GPIO 9` on C3/C6) for **5 seconds** until the LED blinks rapidly. It resets cleanly back to **`DáUmBlock-Setup`**.

---

## Features

- **64-bit Hash Engine + 16 KB Bloom Filter**
  - Converts massive blocklists (Hosts, AdGuard `||domain^`, and domain lists) into compact 8-byte sorted hashes on LittleFS flash — saving ~70% storage and fitting **up to 96,000 unique blocked domains** on a 4 MB ESP32-C3 with room for incremental updates.
  - Sub-millisecond DNS lookups using an in-RAM 16 KB Bloom Filter + 32-bucket binary search with automatic incremental per-list background sync.
- **Official AdGuard Home Filter Catalog**
  - Preloaded with **AdGuard DNS Filter** and **URLHaus Malware** enabled by default, plus a built-in browser for **60+ official AdGuard Home lists** (1-click add!).
- **Encrypted DNS-over-HTTPS (DoH) Upstream**
  - Encrypts all upstream DNS queries over HTTPS (RFC 8484) using AdGuard DNS DoH & Quad9 DoH out of the box, or enter any custom DoH URL (Cloudflare, Google, NextDNS, ControlD, etc.).
- **Parental Controls (Whole-Home)**
  - **YouTube Restricted Mode** (Moderate or Strict) forced at the DNS level across phones, tablets, PCs, and Smart TVs.
  - **Forced SafeSearch** on Google and Bing.
  - **Bedtime / Study Schedule** to automatically pause YouTube, Social Media, and Games during chosen hours.
  - **Content Categories** (Adult/Pornography, Gambling, Dating, Social Media) and **20 1-Click Apps & Games** (TikTok, Instagram, Roblox, Fortnite, Minecraft, Free Fire, etc.).
- **Native OS Tracker Blocking**
  - Built-in instant protection + official **HaGeZi** feeds for Xiaomi, Samsung, Apple, Windows/Office, Smart TVs (LG/Roku), Android, and Huawei/Oppo/Vivo.
- **Home Device Discovery & Custom Names**
  - Automatically discovers device names on your LAN via NetBIOS, Router Reverse PTR, and mDNS — plus easy custom names and device icons (*Phone, PC, Smart TV, Console, Tablet*).
- **Security & 24/7 Stability**
  - Salted SHA-256 admin login with brute-force rate limiting, CSRF protection, security headers, SSRF URL checks, and LAN-only port 53 access.
  - Anti-neighbor AP security (AP automatically turns off once connected to your router; optional WPA2 password, hidden SSID, or disabled recovery AP).
  - Non-blocking DNS proxy with 32-entry RAM LRU cache, hardware watchdog (30s), Wi-Fi auto-reconnect, and flash-friendly 30-minute stat persistence.

---

## Building from Source (Arduino IDE)

Zero external libraries are required — only the official **esp32 by Espressif Systems** board package.

1. Open `AdBlock.ino` in **Arduino IDE** *(make sure the sketch folder is named `AdBlock` if opening directly in Arduino IDE)*.
2. Under **Tools**, select:
   - **Board**: Your target (`ESP32 Dev Module`, `ESP32C3 Dev Module`, `ESP32S2 Dev Module`, `ESP32S3 Dev Module`, or `ESP32C6 Dev Module`)
   - **USB CDC On Boot**: `Enabled` *(for native-USB chips: C3 / S2 / S3 / C6)*
   - **Flash Mode**: `DIO` *(recommended for broadest board compatibility)*
   - **Flash Size**: `4MB (32Mb)` *(or larger)*
   - **Partition Scheme**: **`No OTA (2MB APP/2MB SPIFFS)`** *(Required)*
3. Click **Upload**.

To rebuild all 5 chip binaries for GitHub Pages after modifying code, simply run `build-web-installer.bat` on Windows.
