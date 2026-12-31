# GateForum

A private, self-hosted forum and shop. Runs on Tor or a normal domain.
No tracking, no ads, no email. Payments in Firo through FiroGate.

## Requirements

- Linux (Debian, Ubuntu, Arch) or Termux on Android
- Python 3.10+

## Setup

**1. Install**

```bash
git clone https://github.com/fenjalal/gateforum.git
cd gateforum
pip install -r requirements.txt
```

If pip refuses (PEP 668), add `--break-system-packages`.

**2. Create the OP password**

```bash
python3 setup_password.py
```

This creates a private settings file in the project folder. Keep it private and never upload it.

**3. Add your settings to that file**

```ini
GATEFORUM_HOST=127.0.0.1
GATEFORUM_PORT=5000
SITE_BASE_URL=https://example.com

FIROGATE_BASE_URL=https://your-firogate-host
FIROGATE_API_KEY=your_api_key
FIROGATE_WEBHOOK_SECRET=your_webhook_secret
```

Optional: `FIROGATE_VERIFY_AMOUNT` (3.99), `FIROGATE_TIMEOUT_MIN` (20), `FIROGATE_USE_TOR` (0), `FIROGATE_ONION_URL`, `SHOP_MAX_UPLOAD_MB` (2048).

**4. Start**

```bash
bash start.sh        # live server
bash start_dev.sh    # testing
```

The start script prints your private admin address. Do not share it.

## Payments

In FiroGate, create an API key that can create and read invoices. Set the webhook to `https://example.com/webhook/firogate` and copy the secret into the settings file, then restart. Only confirmed payments unlock content.
