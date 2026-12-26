# CertAegis Installation Guide

CertAegis runs on **Windows, Linux, macOS, and Docker**. Python 3.10+ is required.

## Prerequisites

- Python 3.10 or newer
- Outbound HTTPS for ACME directories (Let's Encrypt, ZeroSSL, Google Trust Services, Buypass)
- For production: Active Directory / LDAP and membership in `CERTAEGIS-Users`

## Linux (Ubuntu, Debian, RHEL, Rocky, Fedora, Arch)

```bash
# Debian/Ubuntu
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git

# RHEL / Rocky / Fedora
sudo dnf install -y python3 python3-pip git

git clone https://github.com/btstevens1984az/CertAegis.git
cd CertAegis
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m certaegis serve --host 0.0.0.0 --port 8443
```

Open `http://<server>:8443`. Lab credentials are written once to `data/lab-credentials.txt`.

### systemd

```ini
# /etc/systemd/system/certaegis.service
[Unit]
Description=CertAegis Certificate Lifecycle Platform
After=network-online.target

[Service]
WorkingDirectory=/opt/CertAegis
EnvironmentFile=-/etc/certaegis.env
ExecStart=/opt/CertAegis/.venv/bin/python -m certaegis serve --host 0.0.0.0 --port 8443
Restart=on-failure
User=certaegis
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

## macOS (Apple Silicon and Intel)

```bash
brew install python git
git clone https://github.com/btstevens1984az/CertAegis.git
cd CertAegis
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m certaegis serve
```

## Windows (Windows 10/11 and Windows Server)

```powershell
winget install --id Python.Python.3.12 -e
winget install --id Git.Git -e
git clone https://github.com/btstevens1984az/CertAegis.git C:\Tools\CertAegis
Set-Location C:\Tools\CertAegis
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
py -3 -m certaegis serve --host 0.0.0.0 --port 8443
```

### Windows Scheduled Task (renewal cycle)

```powershell
$Action = New-ScheduledTaskAction -Execute "C:\Tools\CertAegis\.venv\Scripts\python.exe" -Argument "-m certaegis renew" -WorkingDirectory "C:\Tools\CertAegis"
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration (New-TimeSpan -Days 3650)
Register-ScheduledTask -TaskName "CertAegis-Renewal" -Action $Action -Trigger $Trigger
```

## Docker

```bash
git clone https://github.com/btstevens1984az/CertAegis.git
cd CertAegis
docker compose up -d --build
```

## Production Active Directory

1. Create security groups: `CERTAEGIS-Users`, `CERTAEGIS-PlatformAdmins`, `CERTAEGIS-PKIAdmins`, `CERTAEGIS-Operators`, `CERTAEGIS-Approvers`, `CERTAEGIS-Auditors`, and optional `CERTAEGIS-Team-<Name>` groups.
2. Set `CERTAEGIS_LAB_MODE=false`.
3. Configure `CERTAEGIS_LDAP_URL`, `CERTAEGIS_LDAP_BASE_DN`, and a read-only bind account.
4. Place CertAegis behind TLS (IIS ARR, NGINX, or F5) and restrict the management port to admin networks.

## CLI

```bash
python -m certaegis serve
python -m certaegis status
python -m certaegis renew
python -m certaegis report
python -m certaegis report --csv
python -m certaegis doctor
```
