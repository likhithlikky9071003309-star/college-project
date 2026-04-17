# 🛡️ ANONIX-GUARD — Security Intelligence System
### Final Year Project · v2.0

---

## ⚡ QUICK START IN VS CODE

### Step 1 — Open the project
```
File → Open Folder → select the `anonix_guard` folder
```

### Step 2 — Open a Terminal in VS Code
```
Terminal → New Terminal  (or press Ctrl + ` )
```

### Step 3 — Install Python packages
```bash
pip install flask flask-cors opencv-python face-recognition numpy pillow
```
> ⚠️ **Windows note**: If face-recognition fails, first run:
> `pip install cmake` then `pip install dlib` then `pip install face-recognition`
>
> ⚠️ **Mac (Apple Silicon)**: Use `pip3` instead of `pip`

### Step 4 — Run the server
```bash
python app.py
```

### Step 5 — Open in browser
| Page | URL |
|------|-----|
| 🔐 Login / Register | http://localhost:5000/login |
| 📹 Security Monitor | http://localhost:5000/ |
| ⚙️ Admin Panel | http://localhost:5000/admin |

### Step 6 (Optional) — Mobile Camera
Open a **second terminal** and run:
```bash
python mobile_bridge.py
```
Then open `http://YOUR_LOCAL_IP:8080` on your phone (same WiFi).

---

## 📁 PROJECT STRUCTURE
```
anonix_guard/
├── app.py                  ← Main Flask backend (edit this)
├── mobile_bridge.py        ← Mobile camera relay server
├── requirements.txt        ← Python dependencies
├── README.md               ← This file
├── database/
│   ├── security.db         ← SQLite database (auto-created)
│   └── faces/              ← Enrolled face photos
└── templates/
    ├── login.html          ← Login & Register page
    ├── index.html          ← Security Monitor page
    ├── admin.html          ← Admin Panel page
    └── mobile_cam.html     ← Mobile camera page
```

---

## 🔧 VS CODE TIPS

**Run with one click** — Create `.vscode/launch.json`:
```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Run ANONIX-GUARD",
      "type": "python",
      "request": "launch",
      "program": "app.py",
      "console": "integratedTerminal"
    }
  ]
}
```
Then press **F5** to launch.

**Recommended VS Code Extensions:**
- Python (Microsoft)
- Pylance
- SQLite Viewer (to inspect the database)
- Live Server (for HTML preview)

---

## 🗄️ DATABASE TABLES
| Table | Purpose |
|-------|---------|
| `admins` | Admin user accounts |
| `persons` | Enrolled persons with face data |
| `detection_logs` | All face detection events |
| `alerts` | Security alerts |
| `cameras` | Registered camera feeds |
| `locations` | Access point locations |
| `sessions_log` | Admin login history |

---

## 🎯 FEATURES
- ✅ Secure login / registration (SHA-256 password hashing)
- ✅ Google OAuth button (UI ready — wire backend OAuth when deploying)
- ✅ Face enrollment: 3 angles (front / left / right)
- ✅ Real-time face detection (demo mode if face_recognition not installed)
- ✅ Live alerts: Authorized (green) / Unknown (red alarm)
- ✅ Webcam + Mobile + CCTV/IP camera support
- ✅ Locations manager: add/edit/delete access points
- ✅ Camera registry: manage all feeds
- ✅ Admin panel: persons, logs, alerts, admins
- ✅ Delete account with confirmation
- ✅ Change password
- ✅ 7-day detection chart
- ✅ Mobile responsive

---

## 🛠️ MODIFYING THE CODE

**To change detection confidence threshold** → `app.py` line ~330:
```python
if conf > 52:   # ← change this number (0-100)
```

**To add a new API endpoint** → add a `@app.route(...)` block in `app.py`

**To modify the UI** → edit files in `templates/` folder
- `login.html` — Login & Register page
- `index.html` — Monitor page
- `admin.html` — Admin dashboard

**To change the port** → last line of `app.py`:
```python
app.run(debug=True, host='0.0.0.0', port=5000)  # ← change port here
```

---

*ANONIX-GUARD · Final Year College Project*
