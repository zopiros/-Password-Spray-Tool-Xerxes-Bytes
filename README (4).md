# 💧 Password Spray Tool — Xerxes Bytes

> *"We will find a way, or we will make a way."*
> — **Xerxes Bytes (XBS)** ⚔️

A **password spraying tool** that tests a **single password against many usernames** — the inverse of brute force. Designed to stay under lockout thresholds with built-in rate limiting and configurable delays.

Supports **HTTP form**, **HTTP Basic Auth**, and **SSH** protocols.

Built and developed by **Xerxes Bytes** — a student-driven cybersecurity research team.

---

## ✨ Features

- 💧 **True Password Spray** — one password, many usernames (vs. brute force)
- ⏱️ **Lockout Protection** — configurable per-request delay (default: 1 second)
- 🌐 **HTTP Form Auth** — POST-based login with configurable field names
- 🔒 **HTTP Basic Auth** — `Authorization: Basic` header
- 🖥️ **SSH Protocol** — via Paramiko
- 📊 **Live Progress** — username, status, speed counter
- 💾 **Output File** — save valid credentials to text file
- 🌀 **Custom Headers** — inject cookies, CSRF tokens, etc.

---

## 📦 Installation

```bash
git clone https://github.com/ZopIros/Password-Spray-Xerxes-Bytes.git
cd Password-Spray-Xerxes-Bytes
pip install paramiko    # only required for SSH spraying
```

---

## 🚀 Usage

### HTTP Form Spray
```bash
python password_spray.py -t http://target.com/login -p "Summer2024!" -U users.txt
```

### HTTP Basic Auth Spray
```bash
python password_spray.py -t http://192.168.1.1/ -p "admin" -U users.txt --protocol http-basic
```

### SSH Spray
```bash
python password_spray.py -t 192.168.1.100 -p "Password1" -U users.txt --protocol ssh
```

### Custom Fields + Success Detection
```bash
python password_spray.py -t http://target.com/auth \
  -p "Welcome123" -U users.txt \
  --user-field email \
  --pass-field passwd \
  --success "Logged in"
```

### Safe Spray (slow, avoid lockout)
```bash
python password_spray.py -t http://target.com/login \
  -p "Password1" -U users.txt \
  --delay 5.0 -T 1 -v
```

---

## 🛠️ Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t`, `--target` | Target URL or SSH host | *required* |
| `-p`, `--password` | Password to spray | *required* |
| `-U`, `--users` | Username list file | *required* |
| `--protocol` | `http-form`, `http-basic`, or `ssh` | `http-form` |
| `--port` | SSH port | `22` |
| `-T`, `--threads` | Thread count | `3` |
| `--delay` | Delay between attempts (seconds) | `1.0` |
| `--timeout` | Request timeout (seconds) | `8` |
| `--user-field` | Form username field | `username` |
| `--pass-field` | Form password field | `password` |
| `--success` | Body string indicating success | — |
| `--fail` | Body string indicating failure | — |
| `--headers` | Extra headers `Key:Val; Key2:Val2` | — |
| `-o`, `--output` | Output file for valid results | — |
| `-v`, `--verbose` | Show each attempt live | `False` |

---

## ⚖️ Spray vs Brute Force

| | Brute Force | Password Spray |
|---|-------------|----------------|
| Accounts tested | One account | Many accounts |
| Passwords tried | Many | One |
| Lockout risk | High | Low |
| Use case | Single target | Domain/service-wide |

---

## ⚠️ Legal Disclaimer

This tool is intended **exclusively for authorized penetration testing**, red team engagements, and security research. Using against systems without explicit written permission is **illegal and unethical**.

**Xerxes Bytes (XBS) assumes no responsibility for misuse.**

---

## 👤 Author

**Xerxes Bytes (XBS)**
🔗 [github.com/ZopIros](https://github.com/ZopIros)
⚔️ *"We will find a way, or we will make a way."*
