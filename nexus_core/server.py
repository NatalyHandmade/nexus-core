import os, json, sqlite3, ssl, threading, time, subprocess, hashlib, base64, hmac, re, shutil, urllib.request, collections, math
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from contextlib import closing

DATA=Path(os.getenv('NEXUS_DATA','/data'))
DB=DATA/'home.sqlite3'
LIMIT=6*1024*1024
LOCK=threading.Lock()
logins=collections.defaultdict(list)
start=time.monotonic()
health={'ha':'waiting','mqtt':'off','mesh':{},'devices':[],'last':0}
options={}
broker=None
scan_at=0
def now():return int(time.time())
def connect():return sqlite3.connect(DB,timeout=10)
def init():
 global options
 os.umask(0o077)
 DATA.mkdir(parents=True,exist_ok=True)
 options=json.loads((DATA/'options.json').read_text())
 keys=[options.get(k+'_key','') for k in ('owner','phone','tablet')]
 enabled=[s for s in keys if s]
 if not keys[0] or len(set(enabled))!=len(enabled) or any(not re.fullmatch('[a-zA-Z0-9_-]{20,100}',s) for s in enabled):
  raise SystemExit('Set distinct random keys (20-100 letters A-Z, a-z, digits, _ or -). owner_key is mandatory.')
 with closing(connect()) as db:
  db.executescript('''CREATE TABLE IF NOT EXISTS versions(space TEXT,rev INTEGER,stamp INTEGER,body TEXT,PRIMARY KEY(space,rev));
  CREATE TABLE IF NOT EXISTS events(stamp INTEGER,entity TEXT,kind TEXT,label TEXT,value TEXT);
  CREATE TABLE IF NOT EXISTS last(entity TEXT PRIMARY KEY,value TEXT);''')
 cert,key=DATA/'server.pem',DATA/'key.pem'
 if not cert.exists() or not key.exists():
  subprocess.run(['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-x509','-days','3650','-subj','/CN=Nexus Core','-keyout',str(key),'-out',str(cert)],check=True)
 pin=base64.urlsafe_b64encode(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()).decode().rstrip('=')
 print('NEXUS CERT PIN = '+pin,flush=True)
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
 ctx.load_cert_chain(cert,key)
 return ctx

def valid(space,x):
 if not isinstance(x,dict):return False
 if space!='house':
  return isinstance(x.get('cards'),list) and len(x['cards'])<=600 and all(isinstance(a,dict) and isinstance(a.get('id'),str) for a in x['cards']) and not any(k in x for k in ('rooms','plan','token','config','secret'))
 def num(v):return type(v) in (float,int) and math.isfinite(v) and abs(v)<=1000
 def shape(a):return isinstance(a,dict) and all(num(a.get(k)) for k in ['w','l','x','z','h']) and all(0<a[k]<=100 for k in ['w','l','h'])
 rooms=x.get('rooms')
 if not isinstance(rooms,list) or len(rooms)>100:return False
 for a in rooms:
  if not shape(a) or not isinstance(a.get('items'),list) or len(a['items'])>300 or not all(shape(it) and num(it.get('rot')) for it in a['items']):return False
  if 'poly' in a and (not isinstance(a['poly'],list) or not 3<=len(a['poly'])<=256 or not all(isinstance(p,list) and len(p)==2 and all(num(n) for n in p) for p in a['poly'])):return False
 return True
def version(db,space):
 return db.execute('SELECT COALESCE(MAX(rev),0) FROM versions WHERE space=?',(space,)).fetchone()[0]
def write(space,base,body):
 if not valid(space,body):return 400,{'error':'shape'}
 with closing(connect()) as db:
  db.execute('BEGIN IMMEDIATE')
  rev=version(db,space)
  if base!=rev:return 409,{'error':'conflict','rev':rev}
  db.execute('INSERT INTO versions VALUES(?,?,?,?)',(space,rev+1,now(),json.dumps(body,ensure_ascii=False,allow_nan=False)))
  db.execute('DELETE FROM versions WHERE space=? AND rev<=?',(space,rev-11))
  db.commit()
 return 200,{'rev':rev+1}
def backup():
 day=time.strftime('%Y%m%d',time.gmtime())
 dest=DATA/('backup-'+day+'.sqlite')
 if dest.exists():return
 tmp=DATA/'snapshot.tmp'
 with closing(connect()) as db,closing(sqlite3.connect(tmp)) as copy:db.backup(copy)
 os.replace(tmp,dest)
 for f in sorted(DATA.glob('backup-*.sqlite'))[:-7]:f.unlink()
def ha(path,body=None):
 req=urllib.request.Request('http://supervisor/core/api/'+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+os.environ['SUPERVISOR_TOKEN'],'Content-Type':'application/json'})
 with urllib.request.urlopen(req,timeout=8) as r:return json.load(r)
def observe(states):
 messages=[]
 with closing(connect()) as db:
  for s in states:
   k=s['entity_id'];a=s.get('attributes',{});v=s['state'];kind=a.get('device_class','')
   if k.startswith('alarm_control_panel.'):kind='alarm'
   elif k.startswith('binary_sensor.') and kind in ('smoke','moisture','gas','carbon_monoxide','battery'):pass
   elif re.search('ups|cyberpower|nut_',k) and re.search('status|on_battery|online|power_source',k):kind='ups'
   else:continue
   if v in ('unavailable','unknown'):continue
   old=db.execute('SELECT value FROM last WHERE entity=?',(k,)).fetchone()
   if old and old[0]==v:continue
   db.execute('INSERT OR REPLACE INTO last VALUES(?,?)',(k,v))
   if not old and v not in ('on','triggered','OB','On Battery'):continue
   label=a.get('friendly_name',k)
   db.execute('INSERT INTO events VALUES(?,?,?,?,?)',(now(),k,kind,label,v))
   if kind!='alarm' or v=='triggered':messages.append(label+' · '+v)
  db.execute('DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events ORDER BY rowid DESC LIMIT 1000)')
  db.commit()
 return messages
def monitor():
 while True:
  try:
   messages=observe(ha('states'));health.update(ha='online',last=now())
   target=options.get('notify_service','').removeprefix('notify.')
   if messages and re.fullmatch('mobile_app_[a-z0-9_]+',target):
    try:ha('services/notify/'+target,{'title':'Nexus Home','message':' · '.join(messages)[:800]});health['notify']='ok'
    except Exception:health['notify']='error'
  except Exception:health['ha']='offline'
  try:backup()
  except Exception:health['backup']='error'
  time.sleep(15)
def mqtt():
 global broker
 if not options.get('mqtt_host'):return
 import paho.mqtt.client as mq
 prefix=options['mqtt_topic'].strip('/')+'/bridge/'
 def connected(c,u,f,rc,props):
  if rc==0:
   health['mqtt']='online'
   for end in ['devices','response/networkmap','state']:c.subscribe(prefix+end)
 def message(c,u,m):
  try:
   item=json.loads(m.payload)
   if m.topic.endswith('/devices'):health['devices']=[{k:x.get(k) for k in ('friendly_name','ieee_address','type','network_address','supported')} for x in item][:500]
   elif m.topic.endswith('/state'):health['bridge']=item.get('state')
   elif item.get('status')=='ok':health['mesh']={'time':now(),'map':item['data']['value']}
  except Exception:health['mqtt_error']=now()
 broker=mq.Client(mq.CallbackAPIVersion.VERSION2)
 if options.get('mqtt_user'):broker.username_pw_set(options['mqtt_user'],options.get('mqtt_password',''))
 if options['mqtt_port']==8883:broker.tls_set()
 broker.on_connect=connected;broker.on_message=message
 broker.on_disconnect=lambda *args:health.update(mqtt='offline')
 broker.connect_async(options['mqtt_host'],options['mqtt_port']);broker.loop_start()
def doctor():
 result=dict(health,free=shutil.disk_usage(DATA).free,uptime=int(time.monotonic()-start),load=os.getloadavg()[0],backups=len(list(DATA.glob('backup-*.sqlite'))))
 try:
  mem=dict((l.split(':')[0],int(l.split()[1])) for l in Path('/proc/meminfo').read_text().splitlines())
  result['ram']=round(100*(1-mem['MemAvailable']/mem['MemTotal']))
 except Exception:pass
 try:result['cpuTemp']=int(Path('/sys/class/thermal/thermal_zone0/temp').read_text())/1000
 except Exception:pass
 return result
def handle(user,payload):
 global scan_at
 op=payload.get('op');scope=payload.get('scope','self')
 if scope not in ('house','self'):return 403,{}
 space='house' if scope=='house' else user
 if op=='put':
  if space=='house' and user!='owner':return 403,{}
  return write(space,payload['base'],payload['body'])
 with closing(connect()) as db:
  if op=='info':
   return 200,{'version':'1.0.0','user':user,'house':version(db,'house'),'self':version(db,user)}
  if op=='versions':
   return 200,{'versions':db.execute('SELECT rev,stamp FROM versions WHERE space=? ORDER BY rev DESC',(space,)).fetchall()}
  if op=='get':
   rev=payload.get('rev',version(db,space))
   row=db.execute('SELECT body FROM versions WHERE space=? AND rev=?',(space,rev)).fetchone()
   return (200,{'rev':rev,'body':json.loads(row[0])}) if row else (404,{})
  if user!='owner':return 403,{}
  if op=='doctor':return 200,doctor()
  if op=='events':return 200,{'events':db.execute('SELECT stamp,entity,kind,label,value FROM events ORDER BY rowid DESC LIMIT 200').fetchall()}
  if op=='scan':
   with LOCK:
    if not broker or not broker.is_connected():return 503,{}
    if now()-scan_at<120:return 429,{}
    scan_at=now()
    broker.publish(options['mqtt_topic'].strip('/')+'/bridge/request/networkmap',json.dumps({'type':'raw','routes':False}))
    return 200,{'started':scan_at}
 return 400,{}
class API(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def reply(self,status,data):
  body=json.dumps(data,ensure_ascii=False,allow_nan=False).encode()
  self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def do_POST(self):
  if self.path!='/v1':return self.reply(404,{})
  try:n=int(self.headers.get('Content-Length',0))
  except ValueError:return self.reply(400,{})
  if not 0<n<=LIMIT:return self.reply(413,{})
  data=self.rfile.read(n)
  ip=self.client_address[0]
  with LOCK:
   logins[ip]=[t for t in logins[ip] if now()-t<60]
   limited=len(logins[ip])>=12
  if limited:return self.reply(429,{})
  secret=self.headers.get('Authorization','')
  user=next((k for k in ('owner','phone','tablet') if options.get(k+'_key') and hmac.compare_digest(secret.encode(),('Bearer '+options[k+'_key']).encode())),None)
  if not user:
   with LOCK:logins[ip].append(now())
   return self.reply(401,{})
  try:
   code,result=handle(user,json.loads(data))
  except (ValueError,TypeError,KeyError,AttributeError,RecursionError):code,result=400,{}
  except Exception:code,result=500,{}
  self.reply(code,result)
class Server(ThreadingHTTPServer):
 def get_request(self):
  s,addr=super().get_request();s.settimeout(12);return s,addr
 def finish_request(self,s,addr):
  try:
   with self.ctx.wrap_socket(s,server_side=True) as tls:super().finish_request(tls,addr)
  except (OSError,ssl.SSLError):pass
if __name__=='__main__':
 ctx=init();srv=Server(('0.0.0.0',8743),API);srv.ctx=ctx
 mqtt();threading.Thread(target=monitor,daemon=True).start()
 srv.serve_forever()
