# CyberScan Pro - Complete Setup & Run Guide

## ✅ STEP-BY-STEP INSTALLATION (NO ERRORS)

### **STEP 1: Install Required Python Packages**

Open PowerShell in the backend folder and run:

```powershell
cd C:\Users\kesha\OneDrive\Desktop\safe\file-shield-watchs\backend
pip install watchdog
```

**Wait for it to complete** - You should see:

```
Successfully installed watchdog-3.0.0
```

---

### **STEP 2: Test the Monitor (First Run)**

```powershell
python monitor\file_monitor.py
```

**You should see:**

```
====================================
🛡️  CyberScan Pro - Real-time Ransomware Protection
====================================
Version: 1.0.0
Started: 2026-01-25 14:30:00
====================================

📁 Monitoring Folders:
   ✓ C:\Users\kesha\Downloads
   ✓ C:\Users\kesha\Documents
   ✓ C:\Users\kesha\Desktop

====================================
✅ Monitor is running...
   - Files will be scanned automatically when downloaded
   - Dangerous files will be quarantined
   - Press Ctrl+C to stop
====================================
```

**If you see this, SUCCESS! ✅**

---

### **STEP 3: Test with a File**

**Keep the monitor running**, then:

1. Open **another PowerShell window**
2. Run this command:

```powershell
echo "This is a test file" > $env:USERPROFILE\Downloads\testfile.txt
```

3. **Look at the monitor window** - you should see:

```
────────────────────────────────────────────────────────────
🔍 Scanning: testfile.txt
✅ Safe: testfile.txt
   Confidence: 95.0%
────────────────────────────────────────────────────────────
```

**If you see this, it's working! ✅**

---

## 🚀 HOW TO RUN IT

### **Option 1: Using the Batch File (EASIEST)**

1. Double-click: `backend\START_MONITOR.bat`
2. A green terminal window will open
3. Monitor is now running!

### **Option 2: Using PowerShell**

```powershell
cd C:\Users\kesha\OneDrive\Desktop\safe\file-shield-watchs\backend
python monitor\file_monitor.py
```

### **Option 3: Monitor Custom Folders**

```powershell
python monitor\file_monitor.py --folders "C:\MyFolder" "D:\Downloads"
```

---

## 🔄 AUTO-START WITH WINDOWS

### **Make it run automatically when Windows starts:**

1. Press `Win + R`
2. Type: `shell:startup`
3. Press Enter
4. Copy `START_MONITOR.bat` into this folder
5. Done! Monitor will start on every login

---

## 📋 WHAT IT DOES

✅ **Monitors** Downloads, Documents, Desktop folders  
✅ **Scans** every new file automatically  
✅ **Detects** ransomware using multiple methods  
✅ **Quarantines** dangerous files  
✅ **Shows** real-time scan results  
✅ **Logs** everything to `file_monitor.log`

---

## 🧪 TEST WITH REAL DOWNLOAD

1. **Start the monitor**
2. **Download any file** from your browser
3. **Watch the terminal** - it will scan automatically!

Example:

- Download a PDF/image/exe from internet
- Monitor detects it
- Scans automatically
- Shows result (Safe ✅ or Threat ⚠️)

---

## 🚨 IF THREAT DETECTED

When a dangerous file is found:

```
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
🚨 FILE QUARANTINED!
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
Original: dangerous.exe
Location: backend\quarantine\20260125_143000_dangerous.exe
Threat Level: CRITICAL
🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨
```

The file is **automatically moved** to `backend\quarantine\`

---

## 📁 FILES CREATED

```
backend/
├── monitor/
│   ├── __init__.py             ✅ Created
│   ├── file_monitor.py         ✅ Created
│   └── file_monitor.log        (Auto-generated)
├── quarantine/                 ✅ Created
├── START_MONITOR.bat           ✅ Created
└── SETUP_GUIDE.md              ✅ This file
```

---

## ⚙️ ADVANCED OPTIONS

### Monitor Specific Folders Only

```powershell
python monitor\file_monitor.py --folders "C:\Important\Files"
```

### View Logs

```powershell
notepad monitor\file_monitor.log
```

### Check Quarantined Files

```powershell
cd quarantine
dir
```

---

## 🛠️ TROUBLESHOOTING

### ❌ Error: "No module named watchdog"

**Solution:**

```powershell
pip install watchdog
```

### ❌ Error: "No module named models"

**Solution:**

```powershell
cd backend
python monitor\file_monitor.py
```

Make sure you're in the `backend` folder!

### ❌ Monitor not detecting files

**Solution:**

1. Make sure monitor is running
2. Wait 2-3 seconds after creating/downloading file
3. Check the folder path is correct

### ❌ Permission errors

**Solution:**

- Run PowerShell as Administrator
- Right-click PowerShell → "Run as administrator"

---

## 🎯 COMPLETE WORKFLOW

### **Daily Use:**

1. **Start Monitor:**
   - Double-click `START_MONITOR.bat`
2. **Browse & Download Files:**
   - Use your computer normally
   - Download files from browser
   - Copy files to monitored folders
3. **Monitor Auto-Scans:**
   - Every new file is scanned
   - Results shown in terminal
   - Threats quarantined automatically
4. **Stop Monitor:**
   - Press `Ctrl + C` in the terminal
   - Or just close the window

---

## 📊 SCAN RESULTS EXPLAINED

### ✅ Safe File

```
✅ Safe: document.pdf
   Confidence: 95.0%
```

→ File is clean, no action needed

### ⚠️ Suspicious File

```
⚠️ THREAT DETECTED!
File: suspicious.exe
Threat Level: LOW
Confidence: 45.5%
```

→ File flagged but not quarantined

### 🚨 Dangerous File

```
⚠️ THREAT DETECTED!
File: ransomware.exe
Threat Level: CRITICAL
Confidence: 98.2%
```

→ File automatically quarantined

---

## 🔐 SECURITY FEATURES

- ✅ Real-time scanning
- ✅ Entropy analysis
- ✅ Signature detection
- ✅ Behavioral analysis
- ✅ Machine learning detection
- ✅ Automatic quarantine
- ✅ Detailed logging
- ✅ No internet required

---

## 📞 QUICK REFERENCE

| Action           | Command                                                  |
| ---------------- | -------------------------------------------------------- |
| Start monitor    | Double-click `START_MONITOR.bat`                         |
| Stop monitor     | Press `Ctrl + C`                                         |
| View logs        | `notepad monitor\file_monitor.log`                       |
| Check quarantine | `cd quarantine` then `dir`                               |
| Custom folders   | `python monitor\file_monitor.py --folders "C:\MyFolder"` |

---

## ✅ VERIFICATION CHECKLIST

- [ ] Installed watchdog package
- [ ] Monitor starts without errors
- [ ] Test file is detected and scanned
- [ ] Results show in terminal
- [ ] Log file is created
- [ ] Can stop with Ctrl+C

**If all checked, you're ready! 🎉**

---

**Need help? Check `file_monitor.log` for detailed error messages.**
