# 🛡️ Bulk IP Scanner

**Scan unlimited IP addresses against VirusTotal in one click.**

A lightweight desktop app for security engineers, SOC analysts, and IT teams who need to quickly check if IPs are malicious, suspicious, or clean — without scanning them one by one on a website.

---

## 🚀 How It Works

1. **Get a free API key** from [VirusTotal](https://www.virustotal.com/gui/join-us) (takes 30 seconds)
2. **Paste your API key** into the script (line 13)
3. **Run the app**, paste your IPs, and hit **SCAN**
4. **Done** — results appear instantly, color-coded by threat level

That's it. No limits on how many IPs you can scan.

---

## 📸 What It Looks Like

| Scanner Tab | History Tab |
|:-----------:|:-----------:|
| Paste IPs, hit scan, see results | Every IP you've ever scanned, searchable |

- 🔴 **Red** = Malicious — flagged by multiple security vendors
- 🟡 **Yellow** = Suspicious — flagged but not confirmed malicious
- 🟢 **Green** = Clean — no threats detected

---

## 📋 Features

- **Unlimited bulk scanning** — paste as many IPs as you want, one per line or comma-separated
- **Real-time activity log** — watch each IP get scanned live with animated progress
- **Color-coded results table** — threats sorted to the top so you see the bad stuff first
- **Stats dashboard** — instant count of clean, malicious, suspicious, and errors
- **Export to Excel** — one-click export to `.xlsx` for reporting
- **Scan history** — every IP you scan is saved locally so you never duplicate work
  - Search and filter past scans
  - Re-scan IPs directly from history
  - Tracks how many times each IP has been scanned
- **Duplicate detection** — alerts you when you're about to re-scan an IP already in history
- **Dark themed UI** — easy on the eyes during long triage sessions

---

## 🔑 Getting Your API Key (Required)

You need a **free** VirusTotal API key. Here's how:

1. Go to [https://www.virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
2. Create a free account
3. Once logged in, go to your profile → **API Key**
4. Copy the key
5. Open `Bulk IPs.py` and paste it on **line 13**:

```python
API_KEY = 'paste-your-key-here'
```

> **Note:** The free API allows 4 requests per minute. The app handles rate limiting automatically — you just paste and scan, it does the waiting for you.

---

## 🛠️ Installation

### 1. Install Python

Download Python 3.x from [python.org](https://www.python.org/downloads/) if you don't have it.

### 2. Install dependencies

Open a terminal and run:

```bash
pip install pandas requests openpyxl
```

### 3. Run the app

Open PowerShell or Command Prompt, navigate to the folder where you saved the script, and run:

```bash
python "Bulk IPs.py"
```

A **GUI window** will pop up — no terminal interaction needed. Just paste your IPs and click Scan.

---

## 📂 Files

| File | What it does |
|------|-------------|
| `Bulk IPs.py` | The main application — this is all you need |
| `scan_history.json` | Auto-created on first scan — stores your scan history locally |

---

## 💡 Tips

- **Paste from Excel** — copy a column of IPs from a spreadsheet and paste directly into the app
- **Use the History tab** — before scanning a list, check if you've already scanned some of those IPs
- **Export regularly** — after each scan session, export results to Excel for your records or to share with your team
- **Premium API key?** — if you have a paid VirusTotal plan, lower the `RATE_LIMIT` value in the script for faster scanning

---

## 🤝 Contributing

Found a bug or want to add a feature? Open an issue or submit a pull request.

## 📄 License

MIT License — use it however you want.
