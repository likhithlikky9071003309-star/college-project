"""
ANONIX-GUARD — Mobile Camera Bridge
Run this SEPARATELY alongside app.py:
    python mobile_bridge.py

This runs on port 8080 which has fewer firewall issues.
The phone connects to this, and it relays frames to the main app.
"""
import socket, json, base64, threading, time
from http.server import HTTPServer, BaseHTTPRequestHandler

# ── shared frame store ──────────────────────────────────
frames = {}   # code -> {image, ts}
lock   = threading.Lock()

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return '127.0.0.1'

LOCAL_IP = get_local_ip()
PORT     = 8080

# ── HTML for mobile page ────────────────────────────────
MOBILE_HTML = """<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no">
<title>Mobile Cam</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#050810;color:#c8d8f0;font-family:monospace;height:100vh;display:flex;flex-direction:column;overflow:hidden}
.top{padding:12px 16px;background:#0d1428;border-bottom:1px solid #1a2744;display:flex;align-items:center;justify-content:space-between;flex-shrink:0}
.logo{font-size:13px;font-weight:900;letter-spacing:3px;color:#00f5ff}
.sbadge{font-size:10px;letter-spacing:1px}
.video-wrap{flex:1;position:relative;background:#000;overflow:hidden}
video{width:100%;height:100%;object-fit:cover;display:block;transform:scaleX(-1)}
.overlay{position:absolute;inset:0;pointer-events:none}
.oval{position:absolute;top:50%;left:50%;transform:translate(-50%,-55%);width:130px;height:175px;border:2px solid rgba(0,245,255,0.5);border-radius:50%}
.scanbeam{position:absolute;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,#00f5ff,transparent);animation:sc 2s linear infinite;opacity:0.7}
@keyframes sc{0%{top:-2px}100%{top:100%}}
.vstat{position:absolute;bottom:0;left:0;right:0;background:linear-gradient(0deg,rgba(0,0,0,0.9),transparent);padding:20px 12px 8px;display:flex;justify-content:space-between;font-size:10px;letter-spacing:1px}
.bottom{padding:10px 14px;background:#0d1428;border-top:1px solid #1a2744;flex-shrink:0;display:flex;flex-direction:column;gap:8px}
.srow{display:flex;gap:8px}
.sc{flex:1;background:#0a0f1e;border:1px solid #1a2744;border-radius:8px;padding:8px;text-align:center}
.sv{font-size:18px;font-weight:900;color:#00f5ff}
.sl{font-size:8px;color:#4a6080;margin-top:2px;letter-spacing:1px}
.brow{display:flex;gap:8px}
.btn{flex:1;padding:12px;border:none;border-radius:8px;font-size:10px;font-weight:700;letter-spacing:2px;cursor:pointer}
.bstart{background:linear-gradient(135deg,#0066ff,#004db3);color:#fff}
.bstop{background:linear-gradient(135deg,#ff2244,#aa0022);color:#fff}
.bflip{background:#0a0f1e;border:1px solid #1a2744;color:#c8d8f0;flex:0 0 auto;padding:12px 14px}
.cinfo{background:#0a0f1e;border:1px solid #1a2744;border-radius:7px;padding:8px 12px;font-size:9px;letter-spacing:1px;color:#4a6080;display:flex;align-items:center;gap:8px}
.cdot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.setup{position:absolute;inset:0;background:#050810;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px;gap:16px;z-index:50}
.stitle{font-size:18px;font-weight:900;letter-spacing:3px;color:#00f5ff;text-align:center}
.ssub{font-size:10px;color:#4a6080;letter-spacing:2px;text-align:center}
.codebox{background:#0d1428;border:1px solid #1a2744;border-radius:10px;padding:14px 20px;text-align:center;width:100%}
.clabel{font-size:9px;color:#4a6080;letter-spacing:2px;margin-bottom:8px}
.code{font-size:32px;font-weight:900;letter-spacing:8px;color:#00f5ff;text-shadow:0 0 20px rgba(0,245,255,0.5)}
.steps{width:100%;display:flex;flex-direction:column;gap:8px}
.step{display:flex;gap:10px;align-items:flex-start;font-size:10px;color:#4a6080}
.snum{width:20px;height:20px;border-radius:50%;background:#0d1428;border:1px solid #0066ff;color:#00f5ff;font-size:10px;font-weight:700;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.gobtn{width:100%;padding:14px;border:none;border-radius:10px;background:linear-gradient(135deg,#0066ff,#004db3);color:#fff;font-size:12px;font-weight:700;letter-spacing:3px;cursor:pointer}
.toast{position:fixed;top:14px;left:50%;transform:translateX(-50%) translateY(-60px);background:#0d1428;border:1px solid #1a2744;border-radius:8px;padding:8px 16px;font-size:11px;z-index:200;transition:transform 0.3s;white-space:nowrap}
.toast.show{transform:translateX(-50%) translateY(0)}
.toast.ok{border-color:#00ff88;color:#00ff88}
.toast.err{border-color:#ff2244;color:#ff2244}
</style></head><body>

<div id="setup" class="setup">
  <div style="font-size:44px">📱</div>
  <div class="stitle">MOBILE CAM</div>
  <div class="ssub">ANONIX-GUARD</div>
  <div class="codebox">
    <div class="clabel">YOUR SESSION CODE</div>
    <div class="code" id="codeDisplay">----</div>
  </div>
  <div class="steps">
    <div class="step"><div class="snum">1</div><span>On PC Security Monitor → Start Monitoring → Mobile Camera</span></div>
    <div class="step"><div class="snum">2</div><span>Enter this 4-digit code on the PC</span></div>
    <div class="step"><div class="snum">3</div><span>Tap Start below to begin streaming</span></div>
  </div>
  <button class="gobtn" onclick="beginCam()">▶ START CAMERA STREAM</button>
</div>

<div class="top">
  <div class="logo">📱 MOBILE CAM</div>
  <div class="sbadge" id="topStatus" style="color:#4a6080">OFFLINE</div>
</div>
<div class="video-wrap">
  <video id="vid" autoplay muted playsinline></video>
  <div class="overlay">
    <div class="scanbeam" id="beam" style="display:none"></div>
    <div class="oval" id="oval" style="display:none"></div>
    <div class="vstat">
      <span id="vstatText" style="color:#4a6080;letter-spacing:2px">● READY</span>
      <span id="fpsText" style="color:#4a6080">0 FPS</span>
    </div>
  </div>
</div>
<div class="bottom">
  <div class="srow">
    <div class="sc"><div class="sv" id="stFrames">0</div><div class="sl">FRAMES</div></div>
    <div class="sc"><div class="sv" id="stDet">0</div><div class="sl">DETECTED</div></div>
    <div class="sc"><div class="sv" id="stQ">HD</div><div class="sl">QUALITY</div></div>
  </div>
  <div class="cinfo"><div class="cdot" id="cdot" style="background:#4a6080"></div><span id="ctext">Not connected</span></div>
  <div class="brow">
    <button class="btn bstart" id="btnStart" onclick="startCam()" disabled>▶ STREAM</button>
    <button class="btn bstop" id="btnStop" onclick="stopCam()" disabled>■ STOP</button>
    <button class="btn bflip" onclick="flipCam()">🔄</button>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
const SERVER = window.location.origin;
let camStream=null, interval=null, fps=0, fpsT=null, frames=0, dets=0;
let facing='user', streaming=false, code='';
const canvas=document.createElement('canvas');
const ctx=canvas.getContext('2d');

// Generate code
code = String(Math.floor(1000+Math.random()*9000));
const p = new URLSearchParams(window.location.search);
if(p.get('code')) code = p.get('code');
document.getElementById('codeDisplay').textContent = code;
history.replaceState({},'',`?code=${code}`);

function toast(msg,type='ok'){
  const t=document.getElementById('toast');
  t.textContent=msg; t.className=`toast show ${type}`;
  setTimeout(()=>t.className='toast',3000);
}
function setStatus(state){
  const states={
    off:{dot:'#4a6080',top:'OFFLINE',ci:'Not connected',vt:'● READY'},
    on:{dot:'#00ff88',top:'STREAMING',ci:'✓ Connected — streaming to PC',vt:'● STREAMING'},
    err:{dot:'#ff2244',top:'ERROR',ci:'Connection error — retrying',vt:'● ERROR'},
  };
  const s=states[state]||states.off;
  document.getElementById('cdot').style.background=s.dot;
  document.getElementById('topStatus').style.color=s.dot;
  document.getElementById('topStatus').textContent=s.top;
  document.getElementById('ctext').textContent=s.ci;
  document.getElementById('vstatText').textContent=s.vt;
  document.getElementById('vstatText').style.color=s.dot;
}

async function beginCam(){
  document.getElementById('setup').style.display='none';
  await startCam();
}

async function startCam(){
  if(streaming)return;
  document.getElementById('btnStart').disabled=true;
  try{
    camStream=await navigator.mediaDevices.getUserMedia({
      video:{facingMode:facing,width:{ideal:640},height:{ideal:480}},audio:false
    });
    const v=document.getElementById('vid');
    v.srcObject=camStream;
    v.style.transform=facing==='user'?'scaleX(-1)':'scaleX(1)';
    await v.play();
    document.getElementById('beam').style.display='block';
    document.getElementById('oval').style.display='block';
    document.getElementById('btnStop').disabled=false;
    streaming=true;
    setStatus('on');
    toast('📡 Streaming started!','ok');
    interval=setInterval(sendFrame,800);
    fpsT=setInterval(()=>{
      document.getElementById('fpsText').textContent=fps+' FPS';
      fps=0;
    },1000);
  }catch(e){
    setStatus('err');
    toast('❌ Camera denied: '+e.message,'err');
    document.getElementById('btnStart').disabled=false;
  }
}

function stopCam(){
  if(camStream)camStream.getTracks().forEach(t=>t.stop());
  camStream=null; clearInterval(interval); clearInterval(fpsT);
  streaming=false;
  document.getElementById('vid').srcObject=null;
  document.getElementById('beam').style.display='none';
  document.getElementById('oval').style.display='none';
  document.getElementById('btnStart').disabled=false;
  document.getElementById('btnStop').disabled=true;
  setStatus('off'); toast('⏹ Stopped','err');
}

async function flipCam(){
  facing=facing==='user'?'environment':'user';
  if(streaming){stopCam();await new Promise(r=>setTimeout(r,300));await startCam();}
  toast('📷 '+(facing==='user'?'Front':'Back')+' camera','ok');
}

async function sendFrame(){
  const v=document.getElementById('vid');
  if(!v.videoWidth||!streaming)return;
  canvas.width=v.videoWidth; canvas.height=v.videoHeight;
  if(facing==='user'){ctx.save();ctx.translate(canvas.width,0);ctx.scale(-1,1);ctx.drawImage(v,0,0);ctx.restore();}
  else ctx.drawImage(v,0,0);
  const img=canvas.toDataURL('image/jpeg',0.65);
  frames++; fps++;
  document.getElementById('stFrames').textContent=frames;
  const kb=Math.round(img.length*0.75/1024);
  document.getElementById('stQ').textContent=kb>40?'HD':'SD';
  try{
    const r=await fetch(`${SERVER}/frame`,{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({code,image:img,ts:Date.now()})
    });
    if(r.ok){
      const d=await r.json();
      if(d.detected){dets++;document.getElementById('stDet').textContent=dets;}
      setStatus('on');
    }
  }catch(e){setStatus('err');}
}

// Wake lock
try{if('wakeLock' in navigator)navigator.wakeLock.request('screen');}catch(e){}
</script>
</body></html>"""

# ── HTTP handler ────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        pass  # suppress logs

    def send_cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_cors()
        self.end_headers()

    def do_GET(self):
        if self.path == '/' or self.path.startswith('/?'):
            # Serve mobile page
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_cors()
            self.end_headers()
            self.wfile.write(MOBILE_HTML.encode())

        elif self.path.startswith('/latest/'):
            # PC polls: GET /latest/{code}
            code = self.path.split('/')[-1]
            with lock:
                frame = frames.get(code)
            if frame and (time.time() - frame['ts']) < 4:
                body = json.dumps({'ok': True, 'image': frame['image']}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_cors()
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(204)
                self.send_cors()
                self.end_headers()

        elif self.path.startswith('/status/'):
            # PC checks if phone connected: GET /status/{code}
            code = self.path.split('/')[-1]
            with lock:
                frame = frames.get(code)
            connected = frame is not None and (time.time() - frame['ts']) < 5
            body = json.dumps({'connected': connected}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_cors()
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == '/frame':
            length = int(self.headers.get('Content-Length', 0))
            body   = self.rfile.read(length)
            try:
                d = json.loads(body)
                code  = str(d.get('code', ''))
                image = d.get('image', '')
                if code and image:
                    with lock:
                        frames[code] = {'image': image, 'ts': time.time()}
                resp = json.dumps({'ok': True, 'detected': False}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_cors()
                self.end_headers()
                self.wfile.write(resp)
            except Exception as e:
                self.send_response(400)
                self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

def run():
    server = HTTPServer(('0.0.0.0', PORT), Handler)
    print("=" * 55)
    print("  ANONIX-GUARD — Mobile Camera Bridge")
    print("=" * 55)
    print(f"  Phone URL:  http://{LOCAL_IP}:{PORT}")
    print(f"  Local URL:  http://localhost:{PORT}")
    print(f"  PC polls:   http://localhost:{PORT}/latest/{{code}}")
    print("=" * 55)
    print("  Open the Phone URL on your mobile browser")
    print("  Keep this running alongside python app.py")
    print("=" * 55)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBridge stopped.")

if __name__ == '__main__':
    run()
