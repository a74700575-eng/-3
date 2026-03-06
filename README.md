# Telegram Account Security Bot

A Telegram bot focused on practical account protection actions:
- Security checklist
- Password strength estimation with stronger heuristics (for sample patterns only)
- Phishing link risk scan with more signals (shorteners, Unicode spoofing, subdomains)
- Emergency lockdown guidance
- Secure sample passphrase generation
- Random security tips
- Light security jokes
- Periodic security reminders
- Owner-only smart text mode with trigger `مرام`
- Smart command registry + built-in command menu
- Centralized error handling and cached analysis for better speed

## 1) Requirements
- Python 3.10+
- Telegram bot token from BotFather

## 2) Install
```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 3) Configure
Set your bot token in an environment variable:

```powershell
$env:TELEGRAM_BOT_TOKEN="YOUR_BOT_TOKEN_HERE"
$env:TELEGRAM_OWNER_ID="123456789"
```

`TELEGRAM_OWNER_ID` is optional, but required for owner-only text mode.
Use `.env.example` as a reference file for required variable names.

## 4) Run
```bash
python main.py
```

## 5) Project Structure
- `main.py`: Telegram handlers, routing, and app wiring.
- `security_logic.py`: Password/link risk analysis and passphrase generation.
- `owner_access.py`: Owner identity checks and owner-trigger parsing.
- `tests/test_security_logic.py`: Core behavior tests for security/owner logic.

## 6) Bot Commands
- `/start` Show intro and command list
- `/help` Show command list
- `/checklist` Show account security checklist
- `/password <sample_password>` Estimate password strength
- `/phishing <url>` Scan basic phishing signals
- `/passphrase [words]` Generate a strong sample passphrase (words: 3-8)
- `/lockdown` Show emergency steps for compromised accounts
- `/tip` Show a random practical security tip
- `/joke` Show a light security joke
- `/remind <hours>` Set repeating security reminder (1-168)
- `/stopremind` Stop active reminder

## Arabic Text Commands (Recommended)
Telegram requires `/commands` to use English letters only.  
This bot also supports full Arabic text commands, for example:
- `ابدأ` / `المساعدة` / `الاوامر`
- `قائمة الأمان`
- `فحص كلمة المرور <نموذج>`
- `فحص رابط <url>`
- `عبارة مرور [عدد الكلمات]`
- `تذكير <ساعات>` و `ايقاف التذكير`
- `العاب` / `فزورة` / `حل <إجابة>` / `تحدي` / `فكرة`

## Owner-Only Text Mode
- If a message starts with `مرام`, the bot treats it as owner-only.
- If sender id matches `TELEGRAM_OWNER_ID`: bot replies in a private playful style.
- In private chat for non-owner users: bot replies `هذا الأمر متاح للمالك فقط.`

## 7) Run Tests
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## Security Notes
- Do not send real passwords, OTP codes, or private recovery data through Telegram.
- Use `/password` only with a similar sample pattern, not real credentials.
- This bot gives guidance and heuristic checks, not forensic security guarantees.
