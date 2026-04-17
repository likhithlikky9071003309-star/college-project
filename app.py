"""
╔══════════════════════════════════════════════════════╗
║          ANONIX-GUARD  —  Security System            ║
║          Final Year Project  ·  v2.0                 ║
╠══════════════════════════════════════════════════════╣
║  SETUP:                                              ║
║    pip install flask flask-cors opencv-python        ║
║         face-recognition numpy pillow                ║
║    python app.py                                     ║
║                                                      ║
║  URLS:                                               ║
║    Login   → http://localhost:5000/login             ║
║    Monitor → http://localhost:5000/                  ║
║    Admin   → http://localhost:5000/admin             ║
║                                                      ║
║  MOBILE BRIDGE (optional, separate terminal):        ║
║    python mobile_bridge.py                           ║
╚══════════════════════════════════════════════════════╝
"""

from flask import Flask, request, jsonify, send_from_directory, session, redirect
from functools import wraps
import sqlite3, base64, json, os, datetime, hashlib, secrets, socket
import numpy as np

app = Flask(__name__, static_folder='static', template_folder='templates')

# ── Stable secret key (survives restarts) ──────────────────────────
os.makedirs('database', exist_ok=True)
_KEY_FILE = os.path.join('database', '.secret_key')
if os.path.exists(_KEY_FILE):
    with open(_KEY_FILE) as _f: app.secret_key = _f.read().strip()
else:
    _k = secrets.token_hex(32)
    with open(_KEY_FILE, 'w') as _f: _f.write(_k)
    app.secret_key = _k
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE']   = False
app.config['SESSION_COOKIE_HTTPONLY'] = True

# ── Paths ──────────────────────────────────────────────────────────
DB_PATH   = os.path.join('database', 'security.db')
FACES_DIR = os.path.join('database', 'faces')
os.makedirs(FACES_DIR, exist_ok=True)
os.makedirs('database', exist_ok=True)

# ── Schema ─────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    email         TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,
    full_name     TEXT,
    role          TEXT    DEFAULT 'admin',
    is_active     INTEGER DEFAULT 1,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login    TIMESTAMP
);
CREATE TABLE IF NOT EXISTS persons (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL,
    employee_id    TEXT    UNIQUE,
    department     TEXT,
    role           TEXT,
    email          TEXT,
    phone          TEXT,
    access_level   INTEGER DEFAULT 1,
    face_encodings TEXT,
    photo_path     TEXT,
    is_active      INTEGER DEFAULT 1,
    enrolled_by    INTEGER,
    created_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    notes          TEXT
);
CREATE TABLE IF NOT EXISTS detection_logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id    INTEGER,
    person_name  TEXT,
    status       TEXT,
    confidence   REAL,
    location     TEXT,
    camera_id    TEXT,
    timestamp    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type  TEXT,
    severity    TEXT DEFAULT 'medium',
    message     TEXT,
    person_name TEXT,
    location    TEXT,
    is_read     INTEGER DEFAULT 0,
    resolved_by INTEGER,
    timestamp   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS cameras (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    location    TEXT NOT NULL,
    cam_type    TEXT DEFAULT 'webcam',
    stream_url  TEXT DEFAULT '',
    is_active   INTEGER DEFAULT 1,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS locations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT UNIQUE NOT NULL,
    description TEXT DEFAULT '',
    icon        TEXT DEFAULT '📍',
    is_builtin  INTEGER DEFAULT 0,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id   INTEGER,
    action     TEXT,
    ip_address TEXT,
    timestamp  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    # Default cameras
    for row in [
        (1,'CAM-01','Main Entrance','webcam',''),
        (2,'CAM-02','Server Room','cctv',''),
        (3,'CAM-03','Lab Access','webcam',''),
        (4,'CAM-04','Emergency Exit','cctv',''),
    ]:
        conn.execute("INSERT OR IGNORE INTO cameras (id,name,location,cam_type,stream_url) VALUES (?,?,?,?,?)", row)
    # Default locations
    for row in [
        (1,'Main Entrance','Primary building entry point','🚪',1),
        (2,'Server Room','IT infrastructure room','🖥️',1),
        (3,'Lab Access','Research laboratory','🔬',1),
        (4,'Emergency Exit','Emergency evacuation exit','🚨',1),
    ]:
        conn.execute("INSERT OR IGNORE INTO locations (id,name,description,icon,is_builtin) VALUES (?,?,?,?,?)", row)
    conn.commit()
    conn.close()
    print("✅ Database ready:", DB_PATH)

init_db()

# ── Helpers ────────────────────────────────────────────────────────
def get_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return '127.0.0.1'

def require_login(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'admin_id' not in session:
            if request.is_json:
                return jsonify({'error': 'Unauthorized', 'redirect': '/login'}), 401
            return redirect('/login')
        return f(*args, **kwargs)
    return decorated

def log_action(admin_id, action):
    try:
        conn = get_db()
        conn.execute('INSERT INTO sessions_log (admin_id,action,ip_address) VALUES (?,?,?)',
                     (admin_id, action, request.remote_addr or 'unknown'))
        conn.commit(); conn.close()
    except: pass

def _log(pid, name, status, conf, loc, cam=''):
    conn = get_db()
    conn.execute('INSERT INTO detection_logs (person_id,person_name,status,confidence,location,camera_id) VALUES (?,?,?,?,?,?)',
                 (pid, name, status, conf, loc, cam))
    conn.commit(); conn.close()

def _alert(typ, sev, msg, name, loc):
    conn = get_db()
    conn.execute('INSERT INTO alerts (alert_type,severity,message,person_name,location) VALUES (?,?,?,?,?)',
                 (typ, sev, msg, name, loc))
    conn.commit(); conn.close()

# ══════════════════════════════════════════════════════════════════
#  PAGE ROUTES
# ══════════════════════════════════════════════════════════════════

@app.route('/')
def root():
    if 'admin_id' in session:
        return send_from_directory('templates', 'index.html')
    return redirect('/login')

@app.route('/login')
def login_page():
    if 'admin_id' in session:
        return redirect('/')
    return send_from_directory('templates', 'login.html')

@app.route('/admin')
@require_login
def admin_page():
    return send_from_directory('templates', 'admin.html')

@app.route('/mobile-cam')
def mobile_cam_page():
    return send_from_directory('templates', 'mobile_cam.html')

@app.route('/database/faces/<path:fn>')
@require_login
def face_files(fn):
    return send_from_directory(FACES_DIR, fn)

# ══════════════════════════════════════════════════════════════════
#  AUTH ENDPOINTS
# ══════════════════════════════════════════════════════════════════

@app.route('/api/auth/register', methods=['POST'])
def register():
    d         = request.json or {}
    username  = (d.get('username') or '').strip()
    email     = (d.get('email') or '').strip().lower()
    password  = d.get('password') or ''
    full_name = (d.get('full_name') or '').strip()

    if not username or not email or not password:
        return jsonify({'error': 'All fields required'}), 400
    if len(username) < 3:
        return jsonify({'error': 'Username must be 3+ characters'}), 400
    if len(password) < 6:
        return jsonify({'error': 'Password must be 6+ characters'}), 400

    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO admins (username,email,password_hash,full_name) VALUES (?,?,?,?)',
            (username, email, hash_pw(password), full_name or username)
        )
        conn.commit()
        aid = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
        conn.close()
        log_action(aid, 'register')
        return jsonify({'success': True, 'message': 'Account created! Please log in.'})
    except sqlite3.IntegrityError as e:
        conn.close()
        if 'username' in str(e):
            return jsonify({'error': 'Username already taken'}), 400
        return jsonify({'error': 'Email already registered'}), 400


@app.route('/api/auth/login', methods=['POST'])
def login():
    d          = request.json or {}
    identifier = (d.get('username') or '').strip()
    password   = d.get('password') or ''

    if not identifier or not password:
        return jsonify({'error': 'Username and password required'}), 400

    conn  = get_db()
    admin = conn.execute(
        'SELECT * FROM admins WHERE (username=? OR email=?) AND is_active=1',
        (identifier, identifier)
    ).fetchone()

    if not admin or admin['password_hash'] != hash_pw(password):
        conn.close()
        return jsonify({'error': 'Invalid credentials'}), 401

    conn.execute('UPDATE admins SET last_login=CURRENT_TIMESTAMP WHERE id=?', (admin['id'],))
    conn.commit(); conn.close()

    session['admin_id']   = admin['id']
    session['admin_name'] = admin['full_name'] or admin['username']
    session['admin_role'] = admin['role']
    log_action(admin['id'], 'login')
    return jsonify({'success': True, 'name': session['admin_name'], 'role': admin['role']})


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    if 'admin_id' in session:
        log_action(session['admin_id'], 'logout')
    session.clear()
    return jsonify({'success': True})


@app.route('/api/auth/me')
def me():
    if 'admin_id' not in session:
        return jsonify({'logged_in': False, 'success': False}), 401
    conn  = get_db()
    admin = conn.execute(
        'SELECT id,username,email,full_name,role,is_active FROM admins WHERE id=?',
        (session['admin_id'],)
    ).fetchone()
    conn.close()
    if not admin:
        session.clear()
        return jsonify({'logged_in': False, 'success': False}), 401
    return jsonify({
        'logged_in': True,
        'success':   True,
        'name':      session.get('admin_name', admin['username']),
        'role':      session.get('admin_role', admin['role']),
        'id':        session['admin_id'],
        'user': {
            'id':        admin['id'],
            'username':  admin['username'],
            'email':     admin['email'] or '',
            'full_name': admin['full_name'] or admin['username'],
            'role':      admin['role'],
        }
    })


@app.route('/api/auth/change-password', methods=['POST'])
@require_login
def change_password():
    d      = request.json or {}
    new_pw = d.get('new_password', '').strip()
    if not new_pw or len(new_pw) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    conn = get_db()
    conn.execute('UPDATE admins SET password_hash=? WHERE id=?',
                 (hash_pw(new_pw), session['admin_id']))
    conn.commit(); conn.close()
    log_action(session['admin_id'], 'change_password')
    return jsonify({'success': True, 'message': 'Password updated successfully'})


@app.route('/api/auth/delete-account', methods=['DELETE'])
@require_login
def delete_account():
    admin_id = session['admin_id']
    conn     = get_db()
    count    = conn.execute('SELECT COUNT(*) FROM admins WHERE is_active=1').fetchone()[0]
    if count <= 1:
        conn.close()
        return jsonify({'error': 'Cannot delete the only admin account. Create another admin first.'}), 400
    conn.execute('DELETE FROM admins WHERE id=?', (admin_id,))
    conn.execute('DELETE FROM sessions_log WHERE admin_id=?', (admin_id,))
    conn.commit(); conn.close()
    session.clear()
    return jsonify({'success': True, 'message': 'Account deleted permanently'})

# ══════════════════════════════════════════════════════════════════
#  MOBILE CAMERA RELAY
# ══════════════════════════════════════════════════════════════════

_mobile_frames   = {}   # code -> {image, ts, stored_at}
_mobile_sessions = {}   # code -> admin_id

@app.route('/api/mobile-frame', methods=['POST'])
def receive_mobile_frame():
    d     = request.json or {}
    code  = str(d.get('code', '')).strip()
    image = d.get('image', '')
    if not code or not image:
        return jsonify({'error': 'Missing code or image'}), 400
    _mobile_frames[code] = {
        'image':     image,
        'ts':        d.get('ts', 0),
        'stored_at': datetime.datetime.now().isoformat()
    }
    return jsonify({'ok': True, 'detected': False})

@app.route('/api/mobile-frame/<code>')
@require_login
def get_mobile_frame(code):
    frame = _mobile_frames.get(str(code))
    if not frame:
        return '', 204
    stored = datetime.datetime.fromisoformat(frame['stored_at'])
    if (datetime.datetime.now() - stored).total_seconds() > 4:
        return '', 204
    return jsonify({'ok': True, 'image': frame['image']})

@app.route('/api/mobile-session/<code>/status')
@require_login
def mobile_session_status(code):
    frame = _mobile_frames.get(str(code))
    if not frame:
        return jsonify({'connected': False})
    age = (datetime.datetime.now() - datetime.datetime.fromisoformat(frame['stored_at'])).total_seconds()
    return jsonify({'connected': age < 5})

# Bridge also runs on port 8080 (mobile_bridge.py) — these endpoints are aliases
@app.route('/frame', methods=['POST'])
def bridge_frame():
    return receive_mobile_frame()

@app.route('/latest/<code>')
def bridge_latest(code):
    return get_mobile_frame(code)

@app.route('/status/<code>')
def bridge_status(code):
    return mobile_session_status(code)

@app.route('/api/server-info')
@require_login
def server_info():
    ip = get_local_ip()
    return jsonify({'ip': ip, 'port': 5000, 'mobile_url': f'http://{ip}:8080', 'host': f'{ip}:5000'})

# ══════════════════════════════════════════════════════════════════
#  PERSONS
# ══════════════════════════════════════════════════════════════════

@app.route('/api/persons', methods=['GET'])
@require_login
def get_persons():
    conn = get_db()
    rows = conn.execute(
        'SELECT id,name,employee_id,department,role,email,phone,access_level,is_active,created_at,photo_path,notes FROM persons ORDER BY name'
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/persons/<int:pid>', methods=['GET'])
@require_login
def get_person(pid):
    conn = get_db()
    p = conn.execute('SELECT * FROM persons WHERE id=?', (pid,)).fetchone()
    conn.close()
    if not p: return jsonify({'error': 'Not found'}), 404
    return jsonify(dict(p))

@app.route('/api/persons', methods=['POST'])
@require_login
def add_person():
    d = request.json or {}
    if not d.get('name', '').strip():
        return jsonify({'error': 'Name required'}), 400
    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO persons (name,employee_id,department,role,email,phone,access_level,notes,enrolled_by) VALUES (?,?,?,?,?,?,?,?,?)',
            (d['name'].strip(), d.get('employee_id') or None, d.get('department'), d.get('role'),
             d.get('email'), d.get('phone'), int(d.get('access_level', 1)), d.get('notes'), session['admin_id'])
        )
        conn.commit()
        pid = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
        conn.close()
        return jsonify({'success': True, 'id': pid})
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': 'Employee ID already exists'}), 400

@app.route('/api/persons/<int:pid>', methods=['PUT'])
@require_login
def update_person(pid):
    d = request.json or {}
    conn = get_db()
    conn.execute(
        'UPDATE persons SET name=?,employee_id=?,department=?,role=?,email=?,phone=?,access_level=?,is_active=?,notes=? WHERE id=?',
        (d.get('name'), d.get('employee_id') or None, d.get('department'), d.get('role'),
         d.get('email'), d.get('phone'), d.get('access_level', 1), d.get('is_active', 1), d.get('notes'), pid)
    )
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/persons/<int:pid>', methods=['DELETE'])
@require_login
def delete_person(pid):
    conn = get_db()
    p = conn.execute('SELECT name FROM persons WHERE id=?', (pid,)).fetchone()
    if not p: conn.close(); return jsonify({'error': 'Not found'}), 404
    conn.execute('DELETE FROM persons WHERE id=?', (pid,))
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/persons/<int:pid>/enroll', methods=['POST'])
@require_login
def enroll_face(pid):
    d      = request.json or {}
    images = d.get('images', [])
    if not images:
        return jsonify({'error': 'No images provided'}), 400
    try:
        import face_recognition, cv2
        encodings = []
        for img_b64 in images:
            raw = base64.b64decode(img_b64.split(',')[1] if ',' in img_b64 else img_b64)
            arr = np.frombuffer(raw, np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
            locs = face_recognition.face_locations(rgb, model='hog')
            encs = face_recognition.face_encodings(rgb, locs)
            if encs:
                encodings.append(encs[0].tolist())
        if not encodings:
            return jsonify({'error': 'No face detected in images. Ensure face is clearly visible and well-lit.'}), 400
        # Save main photo
        photo_path = os.path.join(FACES_DIR, f'person_{pid}_main.jpg')
        raw = base64.b64decode(images[0].split(',')[1] if ',' in images[0] else images[0])
        with open(photo_path, 'wb') as f: f.write(raw)
        conn = get_db()
        conn.execute('UPDATE persons SET face_encodings=?,photo_path=? WHERE id=?',
                     (json.dumps(encodings), photo_path, pid))
        conn.commit(); conn.close()
        return jsonify({'success': True, 'message': f'{len(encodings)} face angle(s) enrolled successfully'})
    except ImportError:
        # Demo mode — save photo even without face_recognition
        if images:
            photo_path = os.path.join(FACES_DIR, f'person_{pid}_main.jpg')
            try:
                raw = base64.b64decode(images[0].split(',')[1] if ',' in images[0] else images[0])
                with open(photo_path, 'wb') as f: f.write(raw)
                conn = get_db()
                conn.execute('UPDATE persons SET face_encodings=?,photo_path=? WHERE id=?',
                             (json.dumps([[0.0]*128]), photo_path, pid))
                conn.commit(); conn.close()
            except Exception as e:
                print(f"Photo save error: {e}")
        return jsonify({
            'success': True,
            'message': '📸 Demo mode: photo saved. Install face_recognition for real face detection.',
            'demo': True
        })

# ══════════════════════════════════════════════════════════════════
#  FACE DETECTION
# ══════════════════════════════════════════════════════════════════

@app.route('/api/detect', methods=['POST'])
@require_login
def detect():
    import random
    d         = request.json or {}
    image_b64 = d.get('image')
    location  = d.get('location', 'Main Entrance')
    camera_id = d.get('camera_id', 'CAM-01')
    if not image_b64:
        return jsonify({'error': 'No image provided'}), 400

    ts = datetime.datetime.now().isoformat()

    try:
        import face_recognition, cv2
        raw  = base64.b64decode(image_b64.split(',')[1] if ',' in image_b64 else image_b64)
        arr  = np.frombuffer(raw, np.uint8)
        img  = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        rgb  = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
        locs = face_recognition.face_locations(rgb, model='hog')

        if not locs:
            return jsonify({'detected': False, 'message': 'No face in frame', 'timestamp': ts})

        encs = face_recognition.face_encodings(rgb, locs)
        if not encs:
            return jsonify({'detected': False, 'message': 'Could not encode face', 'timestamp': ts})

        unknown = encs[0]
        conn    = get_db()
        persons = conn.execute(
            'SELECT * FROM persons WHERE is_active=1 AND face_encodings IS NOT NULL'
        ).fetchall()
        conn.close()

        best_id, best_conf, best_p = None, 0, None
        for p in persons:
            try:
                for enc_list in json.loads(p['face_encodings']):
                    dist = face_recognition.face_distance([np.array(enc_list)], unknown)[0]
                    conf = max(0, (1 - dist) * 100)
                    if conf > best_conf and conf > 52:
                        best_conf, best_id, best_p = conf, p['id'], p
            except: continue

        if best_p:
            _log(best_p['id'], best_p['name'], 'authorized', best_conf, location, camera_id)
            return jsonify({
                'detected':   True,
                'authorized': True,
                'person': {
                    'id':           best_p['id'],
                    'name':         best_p['name'],
                    'employee_id':  best_p['employee_id'],
                    'department':   best_p['department'],
                    'role':         best_p['role'],
                    'access_level': best_p['access_level'],
                },
                'confidence': round(best_conf, 1),
                'timestamp':  ts,
                'location':   location,
            })
        else:
            _log(None, 'Unknown', 'unauthorized', 0, location, camera_id)
            _alert('unauthorized', 'high', f'Unknown person detected at {location}', 'Unknown', location)
            return jsonify({
                'detected':   True,
                'authorized': False,
                'confidence': 0,
                'timestamp':  ts,
                'location':   location,
            })

    except ImportError:
        # ── Demo mode (no face_recognition installed) ──
        conn    = get_db()
        persons = conn.execute('SELECT * FROM persons WHERE is_active=1').fetchall()
        conn.close()

        if persons and random.random() > 0.35:
            p    = random.choice(persons)
            conf = round(random.uniform(75, 97), 1)
            _log(p['id'], p['name'], 'authorized', conf, location, camera_id)
            return jsonify({
                'detected':   True,
                'authorized': True,
                'demo_mode':  True,
                'person': {
                    'id':           p['id'],
                    'name':         p['name'],
                    'employee_id':  p['employee_id'],
                    'department':   p['department'],
                    'role':         p['role'],
                    'access_level': p['access_level'],
                },
                'confidence': conf,
                'timestamp':  ts,
                'location':   location,
            })
        else:
            _log(None, 'Unknown', 'unauthorized', 0, location, camera_id)
            _alert('unauthorized', 'high', f'Unknown person at {location}', 'Unknown', location)
            return jsonify({
                'detected':   True,
                'authorized': False,
                'demo_mode':  True,
                'confidence': 0,
                'timestamp':  ts,
                'location':   location,
            })

# ══════════════════════════════════════════════════════════════════
#  LOCATIONS API
# ══════════════════════════════════════════════════════════════════

@app.route('/api/locations', methods=['GET'])
@require_login
def get_locations():
    conn = get_db()
    rows = conn.execute('SELECT * FROM locations ORDER BY id').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/locations', methods=['POST'])
@require_login
def add_location():
    d    = request.json or {}
    name = (d.get('name') or '').strip()
    if not name:
        return jsonify({'error': 'Location name required'}), 400
    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO locations (name,description,icon,is_builtin) VALUES (?,?,?,0)',
            (name, d.get('description', ''), d.get('icon', '📍'))
        )
        conn.commit()
        lid = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
        conn.close()
        return jsonify({'success': True, 'id': lid})
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': 'Location name already exists'}), 400

@app.route('/api/locations/<int:lid>', methods=['PUT'])
@require_login
def update_location(lid):
    d = request.json or {}
    conn = get_db()
    conn.execute(
        'UPDATE locations SET name=?,description=?,icon=? WHERE id=?',
        (d.get('name'), d.get('description', ''), d.get('icon', '📍'), lid)
    )
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/locations/<int:lid>', methods=['DELETE'])
@require_login
def delete_location(lid):
    conn = get_db()
    conn.execute('DELETE FROM locations WHERE id=?', (lid,))
    conn.commit(); conn.close()
    return jsonify({'success': True})

# ══════════════════════════════════════════════════════════════════
#  CAMERAS API
# ══════════════════════════════════════════════════════════════════

@app.route('/api/cameras', methods=['GET'])
@require_login
def get_cameras():
    conn = get_db()
    rows = conn.execute('SELECT * FROM cameras ORDER BY name').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/cameras', methods=['POST'])
@require_login
def add_camera():
    d = request.json or {}
    if not d.get('name', '').strip():
        return jsonify({'error': 'Camera name required'}), 400
    conn = get_db()
    conn.execute(
        'INSERT INTO cameras (name,location,cam_type,stream_url,is_active) VALUES (?,?,?,?,1)',
        (d['name'].strip(), d.get('location', 'Main Entrance'), d.get('cam_type', 'webcam'), d.get('stream_url', ''))
    )
    conn.commit()
    cid = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
    conn.close()
    return jsonify({'success': True, 'id': cid})

@app.route('/api/cameras/<int:cid>', methods=['PUT'])
@require_login
def update_camera(cid):
    d = request.json or {}
    conn = get_db()
    conn.execute(
        'UPDATE cameras SET name=?,location=?,cam_type=?,stream_url=?,is_active=? WHERE id=?',
        (d.get('name'), d.get('location'), d.get('cam_type', 'webcam'), d.get('stream_url', ''), d.get('is_active', 1), cid)
    )
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/cameras/<int:cid>/toggle', methods=['PUT'])
@require_login
def toggle_camera(cid):
    conn = get_db()
    cam  = conn.execute('SELECT is_active FROM cameras WHERE id=?', (cid,)).fetchone()
    if not cam: conn.close(); return jsonify({'error': 'Not found'}), 404
    conn.execute('UPDATE cameras SET is_active=? WHERE id=?', (0 if cam['is_active'] else 1, cid))
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/cameras/<int:cid>', methods=['DELETE'])
@require_login
def delete_camera(cid):
    conn = get_db()
    conn.execute('DELETE FROM cameras WHERE id=?', (cid,))
    conn.commit(); conn.close()
    return jsonify({'success': True})

# ══════════════════════════════════════════════════════════════════
#  DATA & STATS
# ══════════════════════════════════════════════════════════════════

@app.route('/api/logs')
@require_login
def get_logs():
    limit = int(request.args.get('limit', 100))
    conn  = get_db()
    rows  = conn.execute('SELECT * FROM detection_logs ORDER BY timestamp DESC LIMIT ?', (limit,)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/alerts')
@require_login
def get_alerts():
    conn = get_db()
    rows = conn.execute('SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 50').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/alerts/<int:aid>/read', methods=['PUT'])
@require_login
def read_alert(aid):
    conn = get_db()
    conn.execute('UPDATE alerts SET is_read=1, resolved_by=? WHERE id=?', (session['admin_id'], aid))
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/alerts/read-all', methods=['PUT'])
@require_login
def read_all():
    conn = get_db()
    conn.execute('UPDATE alerts SET is_read=1, resolved_by=?', (session['admin_id'],))
    conn.commit(); conn.close()
    return jsonify({'success': True})

@app.route('/api/stats')
@require_login
def get_stats():
    today = datetime.date.today().isoformat()
    conn  = get_db()
    s = {
        'total_persons':      conn.execute("SELECT COUNT(*) FROM persons WHERE is_active=1").fetchone()[0],
        'enrolled_with_face': conn.execute("SELECT COUNT(*) FROM persons WHERE face_encodings IS NOT NULL AND is_active=1").fetchone()[0],
        'today_total':        conn.execute("SELECT COUNT(*) FROM detection_logs WHERE date(timestamp)=?", (today,)).fetchone()[0],
        'today_auth':         conn.execute("SELECT COUNT(*) FROM detection_logs WHERE date(timestamp)=? AND status='authorized'", (today,)).fetchone()[0],
        'today_unauth':       conn.execute("SELECT COUNT(*) FROM detection_logs WHERE date(timestamp)=? AND status='unauthorized'", (today,)).fetchone()[0],
        'total_logs':         conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0],
        'unread_alerts':      conn.execute("SELECT COUNT(*) FROM alerts WHERE is_read=0").fetchone()[0],
        'total_admins':       conn.execute("SELECT COUNT(*) FROM admins WHERE is_active=1").fetchone()[0],
    }
    chart = []
    for i in range(6, -1, -1):
        day = (datetime.date.today() - datetime.timedelta(days=i)).isoformat()
        a   = conn.execute("SELECT COUNT(*) FROM detection_logs WHERE date(timestamp)=? AND status='authorized'", (day,)).fetchone()[0]
        u   = conn.execute("SELECT COUNT(*) FROM detection_logs WHERE date(timestamp)=? AND status='unauthorized'", (day,)).fetchone()[0]
        chart.append({'date': day[-5:], 'authorized': a, 'unauthorized': u})
    s['chart'] = chart
    conn.close()
    return jsonify(s)

@app.route('/api/admins')
@require_login
def get_admins():
    conn = get_db()
    rows = conn.execute(
        'SELECT id,username,email,full_name,role,is_active,created_at,last_login FROM admins ORDER BY created_at DESC'
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/admins/<int:aid>/toggle', methods=['PUT'])
@require_login
def toggle_admin(aid):
    if aid == session['admin_id']:
        return jsonify({'error': 'Cannot deactivate your own account'}), 400
    conn = get_db()
    a    = conn.execute('SELECT is_active FROM admins WHERE id=?', (aid,)).fetchone()
    if not a: conn.close(); return jsonify({'error': 'Not found'}), 404
    conn.execute('UPDATE admins SET is_active=? WHERE id=?', (0 if a['is_active'] else 1, aid))
    conn.commit(); conn.close()
    return jsonify({'success': True})

# ══════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════
#  MOBILE CAMERA PROXY — avoids browser CORS for IP Webcam capture
# ══════════════════════════════════════════════════════════════════

@app.route('/api/proxy-snapshot')
@require_login
def proxy_snapshot():
    """Server-side proxy: fetches JPEG from phone IP Webcam to avoid CORS."""
    ip = request.args.get('ip', '').strip()
    if not ip:
        return jsonify({'error': 'No IP provided'}), 400
    try:
        import urllib.request, urllib.error
        base_url = ip if ip.startswith('http') else f'http://{ip}:8080'
        snap_url = f'{base_url}/photo.jpg'
        req = urllib.request.Request(snap_url, headers={'User-Agent': 'ANONIX-GUARD/2.0'})
        with urllib.request.urlopen(req, timeout=4) as r:
            data = r.read()
        b64 = 'data:image/jpeg;base64,' + base64.b64encode(data).decode()
        return jsonify({'image': b64})
    except Exception as e:
        return jsonify({'error': str(e)}), 502

if __name__ == '__main__':
    ip = get_local_ip()
    print("\n" + "═"*55)
    print("  🛡️  ANONIX-GUARD  —  Security Intelligence System")
    print("═"*55)
    print(f"  🌐  Login Page  :  http://localhost:5000/login")
    print(f"  📹  Monitor     :  http://localhost:5000/")
    print(f"  ⚙️   Admin Panel :  http://localhost:5000/admin")
    print(f"  📱  Mobile URL  :  http://{ip}:5000/mobile-cam")
    print("═"*55)
    print("  Also run:  python mobile_bridge.py  (for phone cam)")
    print("═"*55 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
