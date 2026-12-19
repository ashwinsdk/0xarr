#!/usr/bin/env bash
set -euo pipefail

# Automated setup and hardening script for Ubuntu headless lab (from setup-guide.md and isolation-guide.md)

echo "[1/7] Updating Ubuntu and installing base + security tools..."
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y \
  curl wget git tmux jq unzip build-essential ca-certificates gnupg lsb-release net-tools \
  ufw podman podman-compose \
  nmap nikto gobuster sqlmap whatweb whois dnsutils \
  python3-pip python3-venv pipx golang-go \
  macchanger tor proxychains4 obfs4proxy

echo "[2/7] Masking sleep/suspend targets..."
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target || true

echo "[3/7] Installing Go web scanners (nuclei, ffuf, httpx, subfinder)..."
export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"
if ! grep -q 'go/bin' "$HOME/.bashrc"; then
  echo 'export PATH=$PATH:~/go/bin:~/.local/bin' >> "$HOME/.bashrc"
fi
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
nuclei -update-templates || true

echo "[4/7] Downloading SecLists wordlists..."
mkdir -p "$HOME/wordlists"
if [ ! -d "$HOME/wordlists/SecLists" ]; then
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$HOME/wordlists/SecLists"
fi

echo "[5/7] Configuring UTC timezone and disabling IPv6..."
sudo timedatectl set-timezone UTC
sudo timedatectl set-local-rtc 0
sudo timedatectl set-ntp true

sudo tee /etc/sysctl.d/99-disable-ipv6.conf > /dev/null << 'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
sudo sysctl --system

echo "[6/7] Configuring Tor and proxychains4..."
if ! grep -q "TransPort 127.0.0.1:9040" /etc/tor/torrc; then
sudo tee -a /etc/tor/torrc > /dev/null << 'EOF'
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
TransPort 127.0.0.1:9040
DNSPort 127.0.0.1:5353
SocksPort 127.0.0.1:9050
EOF
fi
sudo systemctl enable --now tor

sudo sed -i 's/^strict_chain/#strict_chain/' /etc/proxychains4.conf
sudo sed -i 's/^#dynamic_chain/dynamic_chain/' /etc/proxychains4.conf
sudo sed -i 's/^#proxy_dns$/proxy_dns/' /etc/proxychains4.conf
sudo sed -i 's/^socks4/#socks4/' /etc/proxychains4.conf
if ! grep -q "socks5 127.0.0.1 9050" /etc/proxychains4.conf; then
  echo "socks5 127.0.0.1 9050" | sudo tee -a /etc/proxychains4.conf > /dev/null
fi

echo "[7/7] Configuring UFW LAN isolation..."
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow in on tailscale0 || true
sudo ufw allow out to 192.168.1.1
sudo ufw allow out on tailscale0 || true
sudo ufw deny out to 192.168.1.0/24
sudo ufw --force enable

echo "Setup complete. Add obfs4 bridges to /etc/tor/torrc if needed, then run: 0xarr"
