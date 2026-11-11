# 🛡️ PiCallFirewall: Raspberry Pi USB Phone Modem Spam Call Blocker

A production-ready, open-source landline call firewall for **Raspberry Pi** that uses an inexpensive **USB 56K Voice/Fax Modem** to automatically detect Caller ID and terminate telemarketers, robocalls, and spoofed scam calls before they disturb your home.

Includes a **real-time dark-mode Web Dashboard**, an interactive **Modem AT Serial Console**, **Server-Sent Events (SSE)** for live incoming call alerts, **VIP Phonebook**, **Telegram/Home Assistant Webhook alerts**, and a **Call Simulator Lab** for testing rules without a physical telephone line.

---

## 📋 Table of Contents

- [How It Works](#-how-it-works)
- [Hardware Requirements](#-hardware-requirements)
- [Telephone Line Wiring](#-telephone-line-wiring)
- [Features](#-features)
- [Quick Start on Raspberry Pi](#-quick-start-on-raspberry-pi)
- [Web Dashboard Guide](#-web-dashboard-guide)
- [CLI Reference](#-cli-reference)
- [Firewall Decision Logic & Heuristics](#-firewall-decision-logic--heuristics)
- [Modem AT Commands & Compatibility](#-modem-at-commands--compatibility)
- [Systemd Auto-Start Service](#-systemd-auto-start-service)
- [Testing & Virtual Simulation](#-testing--virtual-simulation)
- [Troubleshooting](#-troubleshooting)

---

## ⚡ How It Works

1. **Detection (Bellcore FSK)**:
   In North American and international landline standards, the telephone central office sends Caller ID data (Date, Time, Number, Name) as Bellcore FSK audio between the **1st and 2nd ring**.
2. **Modem Monitoring**:
   The Raspberry Pi listens to the USB modem over serial (`/dev/ttyACM0` or `/dev/ttyUSB0`) with Caller ID reporting enabled (`AT+VCID=1`).
3. **Instant Rule Evaluation**:
   Within milliseconds of receiving the Caller ID packet:
   - If the caller is in your **VIP Phonebook** or **Whitelist** → Allowed to ring through.
   - If the caller matches the **Blacklist**, a **Spam Keyword** (e.g. `SPAM`, `ROBOCALL`, `SURVEY`), an **Anonymous/Private** flag, or a **Spoofed Area Code** (e.g. `000-000-0000`, invalid NANP) → **BLOCKED**.
4. **Instant Line Drop ("Pick up and Hang up")**:
   When spam is detected, the modem immediately sends `ATH1` (takes the line off-hook), waits `0.8s` (signaling the central office to cancel the ringing voltage), and drops the line with `ATH0`.
   - **Result**: The scammer hears a click and disconnect tone, and your home phones **stop ringing after the very first ring**!

```
[ Telephone Wall Jack ]
          │
    [ RJ11 Splitter ]
     ├───> [ Home Phone / Cordless Base ]  (Rings once, then silenced if spam)
     └───> [ USB Phone Modem ]
                 │ (USB)
           [ Raspberry Pi ]
             ├── PiCallFirewall Daemon
             ├── SQLite Database
             └── Web Dashboard (Port 8080)
```

---

## 🔌 Hardware Requirements

1. **Raspberry Pi**: Any model with USB ports (Raspberry Pi 2, 3, 4, 5, Pi 400, or Pi Zero 2W with OTG adapter) running Raspberry Pi OS (32-bit or 64-bit).
2. **USB 56K Voice/Fax/Data Modem**:
   Look for modems with the **Conexant CX93001** chipset or **US Robotics**. Examples:
   - **Dell NW147 / RD02D0** (very popular, widely available used on eBay/Amazon for $8-$15)
   - **StarTech USB56KEMH2**
   - **USRobotics USR5637**
   - **Trendnet TFM-561U**
   - **Zoom 3095**
   > **Note**: Verify that the modem supports **Caller ID** (`+VCID=1` or `#CID=1`). The Conexant CX93001 chipset is standard and works out-of-the-box on Linux kernel without extra drivers (`cdc_acm` driver).
3. **Standard RJ11 Phone Splitter & Cord**: A simple 1-to-2 telephone line splitter.

---

## 📞 Telephone Line Wiring

### Option 1: Parallel Tap (Recommended & Easiest)
Plug a 2-way RJ11 phone splitter into your wall telephone jack (or VoIP ATA box like Ooma, MagicJack, or ObiHai):
- Connect Port 1 to your **USB Phone Modem**.
- Connect Port 2 to your **House Phone / Cordless Base Station**.

When a spam call arrives, PiCallFirewall picks up the line for 0.8 seconds and drops it. The telco exchange tears down the ring cycle, silencing your house phones.

### Option 2: Inline Wiring (Dual-Jack Modems)
If your USB modem has two RJ11 jacks labeled **LINE** and **PHONE**:
- Connect **LINE** to the telephone wall jack.
- Connect **PHONE** to your household telephone.

---

## ✨ Features

- 🛑 **Automatic Spam Termination**: Instant off-hook + hangup stops robocalls after 1 ring.
- 🎨 **Modern Dark Glassmorphic Web Dashboard**:
  - Live animated incoming call alert banner with simulated telephone ring waves and audio chime.
  - One-click `+ Block` and `+ VIP` buttons directly on any call log entry.
  - Interactive rule manager (Exact numbers, Wildcards `800*`, Regex, Name keywords).
  - Statistics counters (Total calls, Blocked %, Allowed, Today's Spams).
- 📟 **Built-In Modem Serial Console**: Send AT commands (`ATI`, `AT+VCID=?`, `ATH1`, `ATH0`) directly from the browser with live stream logs.
- 🧪 **Call Simulator Lab**: Test firewall rules, keywords, and live notifications without needing a real telephone line.
- 📱 **Remote Notifications**: Send instant Telegram bot messages or HTTP Webhooks (Home Assistant, Node-RED) when a robocaller is blocked.
- ⚡ **Zero Bloatware**: Built with Python standard library HTTP server + Server-Sent Events (SSE). Only **1 lightweight dependency** (`pyserial`).
- 🔄 **Auto-Reconnect & Crash Recovery**: Reconnects automatically if USB modem is unplugged and plugged back in.

---

## 🚀 Quick Start on Raspberry Pi

### Automated 1-Command Installation

Log into your Raspberry Pi terminal via SSH and run:

```bash
git clone https://github.com/davidstilwell/call-firewall.git
cd call-firewall
chmod +x scripts/install.sh
./scripts/install.sh
```

The script will automatically:
1. Add your user to the `dialout` group (so you can access serial ports without sudo).
2. Set up Python virtual environment and install dependencies.
3. Install Udev rules for USB phone modems.
4. Install and enable the `call-firewall.service` systemd service.

### Accessing the Web Dashboard
Open your web browser and navigate to:
```
http://<your-raspberry-pi-ip>:8080
```
*(Or `http://localhost:8080` if browsing from the Pi desktop).*

---

## 🖥️ Web Dashboard Guide

### 1. Live Incoming Call Monitor
When a call arrives, an animated banner pops down in real-time showing:
- Caller Name & Caller ID Number
- Ring counter (`RING 1`, `RING 2`)
- Instant Firewall Decision (`🛑 BLOCKED & DROPPED` or `📞 ALLOWED`)
- Reason (e.g. `Blacklist Rule #3`, `Heuristic: Spoofed NANP`)
- Quick action buttons: **Block Forever** or **Allow VIP**

### 2. Call History Logs
View all previous calls with filter tabs (`All`, `Blocked`, `Allowed`). Search by number or name, and quickly blacklist or whitelist any number with a single click.

### 3. Firewall Rules
Manage custom blocking and allowing rules:
- **Rule Types**: `BLACKLIST` (Block) or `WHITELIST` (Allow).
- **Pattern Types**:
  - `EXACT`: Match specific number (e.g., `8005551212`).
  - `PREFIX`: Match prefix (e.g., `800` or `888` blocks all toll-free).
  - `NAME_CONTAINS`: Match spam keywords in caller ID name (e.g., `SPAM`, `SURVEY`, `POLITICAL`, `DONATION`, `FRAUD`).
  - `REGEX`: Custom regular expressions for advanced matching.

### 4. VIP Phonebook
Family, friends, doctors, and trusted contacts stored here **always bypass all spam heuristics** and ring immediately.

### 5. Modem Serial Console
Direct serial terminal to communicate with your USB modem. Click quick-command buttons (`ATI`, `AT+VCID=?`, `ATZ`, `ATH1`, `ATH0`) or type custom AT commands to inspect hardware status.

---

## 💻 CLI Reference

PiCallFirewall includes a full command-line interface:

```bash
# 1. Start daemon and web dashboard
python3 -m call_firewall run

# 2. Run in Virtual Simulation Mode (no hardware needed)
python3 -m call_firewall run --mock

# 3. Scan system and probe USB modems for Caller ID support
python3 -m call_firewall probe

# 4. Add a number to Blacklist
python3 -m call_firewall block 8005551234 --notes "Robocall scammer"

# 5. Add a prefix (wildcard) to Blacklist
python3 -m call_firewall block "877*" --notes "Block 877 toll free"

# 6. Add a number to Whitelist
python3 -m call_firewall allow 2125551234 --notes "Doctor's Office"

# 7. View recent call history in terminal
python3 -m call_firewall logs --limit 20

# 8. Simulate an incoming test call to a running instance
python3 -m call_firewall test-call 8005559876 "CAR WARRANTY ROBOCALL"

# 9. Query spam verification websites for phone reputation & direct links
python3 -m call_firewall lookup 8005550199
```

---

## 🔍 Online Spam Verification & Reputation Lookup

PiCallFirewall integrates with public spam reporting databases to identify robocallers before they reach your house phones:
- **Direct Portal Links**: Instant one-click links to read user comments and complaints on **800notes**, **Should I Answer?**, **WhoCallsMe**, **Tellows**, **PhoneBlock**, and **Truecaller**.
- **Real-Time Automated Screening**: During incoming calls, queries online reputation score in parallel (with strict 1.8s timeout). If the spam score meets or exceeds your threshold (default: &ge; 7/10), the call is immediately dropped!
- **Local SQLite Cache**: Results are automatically cached in SQLite with a 7-day TTL so repeat callers return reputation data instantaneously (&lt; 1ms) without hitting network rate limits.
- **Configurable Providers**: Works with open community public lookups out of the box, or accepts Tellows API keys and custom internal spam verification microservice webhooks.

---

## 🧠 Firewall Decision Logic & Heuristics

Incoming calls are evaluated in this strict order of priority:

```mermaid
graph TD
    Start[Incoming Caller ID] --> VIP{In VIP Contacts?}
    VIP -- Yes --> Allow1[ALLOWED: VIP Contact]
    VIP -- No --> WL{Matches Whitelist Rule?}
    WL -- Yes --> Allow2[ALLOWED: Whitelist Rule]
    WL -- No --> Strict{Strict Whitelist Mode?}
    Strict -- Yes --> Block1[BLOCKED: Not in Whitelist]
    Strict -- No --> BL{Matches Blacklist Rule?}
    BL -- Yes --> Block2[BLOCKED: Blacklist Rule]
    BL -- No --> Anon{Anonymous / Private Number?}
    Anon -- Yes & BlockAnon --> Block3[BLOCKED: Heuristic Anonymous]
    Anon -- No --> Spoof{Invalid / Spoofed NANP?}
    Spoof -- Yes & BlockSpoof --> Block4[BLOCKED: Heuristic Spoofed NANP]
    Spoof -- No --> Neighbor{Neighbor Spoofing Match?}
    Neighbor -- Yes & BlockNeighbor --> Block5[BLOCKED: Neighbor Spoof]
    Neighbor -- No --> Allow3[ALLOWED: Default Pass]
```

### Heuristics Breakdown:
1. **Anonymous / Private Numbers**: Callers with `P`, `PRIVATE`, `RESTRICTED`, `WITHHELD`, `O` (Out of area), or blank numbers.
2. **Invalid NANP Spoofs**: Under North American Numbering Plan rules:
   - Area code (1st digit) **cannot be 0 or 1**.
   - Exchange code (1st digit of middle 3) **cannot be 0 or 1**.
   - Repetitive numbers like `000-000-0000` or `111-111-1111` are impossible and 100% spoofed.
3. **Neighbor Spoofing**: Scammers frequently spoof the first 6 digits of your landline (area code + exchange) so caller ID looks like a neighbor down the street. Enter your prefix in Settings to block these automatically.
4. **Strict Mode (Optional)**: Whitelist-only mode. Blocks all numbers not explicitly added to Whitelist or Contacts. Ideal for protecting elderly family members from aggressive scammers.

---

## 📟 Modem AT Commands & Compatibility

PiCallFirewall automatically initializes the modem with:
```
ATZ         Reset modem to factory settings
ATE0        Turn off command echo
AT+VCID=1   Enable formatted Caller ID reporting (DATE, TIME, NMBR, NAME)
```

Common Caller ID AT commands:
| Chipset / Vendor | Formatted Command | Unformatted Command |
|---|---|---|
| **Conexant CX93001** (Recommended) | `AT+VCID=1` | `AT+VCID=2` |
| **Rockwell** | `AT+VCID=1` | `AT#CID=1` |
| **US Robotics (USR5637)** | `AT#CID=1` or `AT+VCID=1` | `AT#CID=2` |
| **Cirrus Logic** | `AT#CID=1` | `AT#CID=2` |

To test your modem's Caller ID command manually, use the **Modem Console** tab or CLI:
```bash
python3 -m call_firewall probe
```

---

## ⚙️ Systemd Auto-Start Service

To manage PiCallFirewall as a background service:

```bash
# Check service status
sudo systemctl status call-firewall

# View live log output
journalctl -u call-firewall -f

# Restart service
sudo systemctl restart call-firewall

# Stop service
sudo systemctl stop call-firewall
```

---

## 🧪 Testing & Virtual Simulation

You can test every feature without plugging into a phone line!

### 1. Launch in Simulation Mode:
```bash
python3 -m call_firewall run --mock
```

### 2. Run the Automated E2E Test Suite:
```bash
./venv/bin/python3 scripts/test_sim.py
```

### 3. Run Unit Tests:
```bash
./venv/bin/python3 -m unittest discover tests
```

---

## ❓ Troubleshooting

### 1. Permission Denied on `/dev/ttyACM0`
- **Cause**: User lacks serial port access.
- **Fix**: Run `sudo usermod -a -G dialout $USER`, then log out and log back in.

### 2. Modem Does Not Detect Caller ID
- Verify that your telephone line subscription includes **Caller ID** service from your telco provider.
- Test whether your modem supports `AT+VCID=1` or `AT#CID=1` using `python3 -m call_firewall probe`.
- Ensure the phone line is plugged into the **LINE** port on the modem, not the PHONE port.

### 3. Phones Keep Ringing After Block
- Increase the **Hangup Delay** in the Settings tab (e.g. from `0.8s` to `1.2s`). Some telephone exchanges require a slightly longer off-hook duration to acknowledge line seizure.

---

## 📄 License
MIT License. Created by David Stilwell.
