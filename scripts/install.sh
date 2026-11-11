#!/usr/bin/env bash
# ==============================================================================
# PiCallFirewall - Automated Installer for Raspberry Pi
# ==============================================================================
set -e

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}======================================================${NC}"
echo -e "${GREEN}   🛡️  PiCallFirewall Installer for Raspberry Pi     ${NC}"
echo -e "${BLUE}======================================================${NC}"

CURRENT_USER=$(whoami)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo -e "\n${BLUE}[1/5] Checking user permissions...${NC}"
if [ "$CURRENT_USER" = "root" ]; then
    echo -e "${YELLOW}Warning: Running installer as root. It is recommended to install for a normal user (e.g., 'pi').${NC}"
    TARGET_USER="${SUDO_USER:-pi}"
else
    TARGET_USER="$CURRENT_USER"
fi
echo "Target system user: $TARGET_USER"

# Add target user to dialout group for serial port access (/dev/ttyACM* / /dev/ttyUSB*)
if id -nG "$TARGET_USER" | grep -qw "dialout"; then
    echo "✅ User $TARGET_USER is already in the 'dialout' group."
else
    echo "Adding $TARGET_USER to 'dialout' group..."
    sudo usermod -a -G dialout "$TARGET_USER"
    echo "✅ Added $TARGET_USER to dialout group."
fi

echo -e "\n${BLUE}[2/5] Installing system packages (python3, pip, venv)...${NC}"
if command -v apt-get &> /dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq python3 python3-pip python3-venv libatlas-base-dev
else
    echo "Non-Debian system detected. Assuming Python 3 is already installed."
fi

echo -e "\n${BLUE}[3/5] Setting up Python virtual environment...${NC}"
VENV_DIR="$SCRIPT_DIR/venv"
if [ ! -d "$VENV_DIR" ]; then
    echo "Creating virtual environment at: $VENV_DIR"
    python3 -m venv "$VENV_DIR"
fi

echo "Installing required Python dependencies..."
"$VENV_DIR/bin/pip" install --upgrade pip -q
"$VENV_DIR/bin/pip" install -r "$SCRIPT_DIR/requirements.txt" -q
echo "✅ Dependencies installed successfully."

echo -e "\n${BLUE}[4/5] Installing Udev Rule for USB Phone Modem...${NC}"
# Udev rule gives rw permissions to all dialout users for ACM / USB devices
UDEV_RULE_PATH="/etc/udev/rules.d/99-usb-phone-modem.rules"
echo 'SUBSYSTEM=="tty", ATTRS{idVendor}=="0572", GROUP="dialout", MODE="0660", SYMLINK+="phone-modem"' | sudo tee "$UDEV_RULE_PATH" > /dev/null
echo 'KERNEL=="ttyACM[0-9]*", GROUP="dialout", MODE="0660"' | sudo tee -a "$UDEV_RULE_PATH" > /dev/null
echo 'KERNEL=="ttyUSB[0-9]*", GROUP="dialout", MODE="0660"' | sudo tee -a "$UDEV_RULE_PATH" > /dev/null
sudo udevadm control --reload-rules || true
sudo udevadm trigger || true
echo "✅ Udev rules created."

echo -e "\n${BLUE}[5/5] Configuring and starting Systemd Service...${NC}"
SERVICE_FILE="/etc/systemd/system/call-firewall.service"
sudo tee "$SERVICE_FILE" > /dev/null <<EOF
[Unit]
Description=PiCallFirewall - USB Phone Modem Spam Call Blocker
After=network.target sound.target

[Service]
Type=simple
User=$TARGET_USER
WorkingDirectory=$SCRIPT_DIR
ExecStart=$VENV_DIR/bin/python3 -m call_firewall run --port AUTO --baud 115200 --web-port 8080
Restart=always
RestartSec=5s

SupplementaryGroups=dialout
StandardOutput=journal
StandardError=journal
SyslogIdentifier=call-firewall

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable call-firewall.service
sudo systemctl restart call-firewall.service

echo -e "\n${GREEN}======================================================${NC}"
echo -e "${GREEN}   🎉 Installation Complete!                          ${NC}"
echo -e "${GREEN}======================================================${NC}"
echo -e "Web Dashboard:  ${BLUE}http://$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'localhost'):8080${NC}"
echo -e "Service Status: ${YELLOW}sudo systemctl status call-firewall${NC}"
echo -e "View Live Logs: ${YELLOW}journalctl -u call-firewall -f${NC}"
echo -e "Probe Modem:    ${YELLOW}$VENV_DIR/bin/python3 -m call_firewall probe${NC}"
echo -e "======================================================\n"
