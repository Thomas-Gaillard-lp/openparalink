#!/usr/bin/python3 -Es
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, opt-in performance sampling; pure parsing/statistics also used by GUI."""
import concurrent.futures, fcntl, ipaddress, json, math, os, pathlib, re, statistics, subprocess, sys, time
from vpn_apps_instances import parse_slot, session_report
SLOT=1
NS='vpn-apps'
TARGET='1.1.1.1'
INTERVAL=2.0
DURATION=600
RUN=pathlib.Path('/run')
ENV={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'}

def ping_result(code,text):
    m=re.search(r'\btime[=<]([\d.]+)\s*ms',text)
    if code==0 and m:
        return {'status':'reply','ms':float(m.group(1))}
    return {'status':'timeout' if code==1 else 'unavailable','ms':None}

def command(args,timeout=4):
    try:
        r=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=ENV)
        return r.returncode,r.stdout
    except (OSError,subprocess.TimeoutExpired):
        return -1,''

def ping(vpn=False):
    args=['ping','-4','-n','-c','1','-W','3']
    if vpn:
        args=[('/usr/bin/ip' if os.path.exists('/usr/bin/ip') else '/usr/sbin/ip'),'netns','exec',NS]+args+['-I','tun0']
    return ping_result(*command(args+[TARGET],4))

def parse_tcp(text):
    # ss -Htein state established dst ADDRESS:PORT, exactly one socket expected.
    if not text.strip():
        return None
    if len(re.findall(r'^\S',text,re.M))!=1:
        return None
    def number(pattern,cast=float):
        m=re.search(pattern,text)
        return cast(m.group(1)) if m else None
    result={'rtt_ms':number(r'\brtt:([\d.]+)/'), 'rto_ms':number(r'\brto:([\d.]+)'),
            'cwnd':number(r'\bcwnd:(\d+)',int),'retrans_total':number(r'\bretrans:\d+/(\d+)',int),
            'bytes_retrans':number(r'\bbytes_retrans:(\d+)',int), 'socket_id':number(r'\bino:(\d+)',int)}
    if result['cwnd'] is not None and result['retrans_total'] is None:
        result['retrans_total']=0
    return result

def wifi_signal(text):
    values=[]
    for line in text.splitlines():
        m=re.fullmatch(r'\*:(\d+)',line.strip())
        if m and 0<=int(m.group(1))<=100:
            values.append(int(m.group(1)))
    return values[0] if len(values)==1 else None

def summarize(samples,key):
    values=[]
    jitter=[]
    previous=None
    attempts=0
    lost=0
    unavailable=0
    for s in samples:
        item=s.get(key,{})
        status=item.get('status')
        if status=='reply' and isinstance(item.get('ms'),(float,int)):
            v=item['ms']
            values.append(v)
            attempts+=1
            if previous is not None:
                jitter.append(abs(v-previous))
            previous=v
        else:
            previous=None
            if status=='timeout':
                attempts+=1
                lost+=1
            else:
                unavailable+=1
    return {'replies':len(values),'attempts':attempts,'unavailable':unavailable,
            'min_ms':min(values) if values else None,'avg_ms':statistics.fmean(values) if values else None,
            'max_ms':max(values) if values else None,'p95_ms':sorted(values)[math.ceil(.95*len(values))-1] if values else None,
            'jitter_ms':statistics.fmean(jitter) if jitter else None,'loss_pct':100*lost/attempts if attempts else None}

def retrans_delta(samples):
    # Do not bridge missing data, resets or different socket connections.
    total=0
    pairs=0
    prev=None
    prev_id=None
    for s in samples:
        tcp=s.get('tcp') or {}
        v=tcp.get('retrans_total')
        sid=tcp.get('socket_id')
        if isinstance(v,int) and isinstance(prev,int) and v>=prev and sid is not None and sid==prev_id:
            total+=v-prev
            pairs+=1
        prev=v if isinstance(v,int) else None
        prev_id=sid
    return total if pairs else None

def identity(pid):
    try:
        p=pathlib.Path('/proc')/str(pid)
        return ((p/'stat').read_text().rsplit(')',1)[1].split()[19],(p/'ns/net').stat().st_ino,(p/'exe').resolve().name)
    except (OSError,IndexError):
        return None

def current(pid,ident):
    try:
        return (int((RUN/(NS+'.pid')).read_text())==pid and identity(pid)==ident and ident[1]==(RUN/'netns'/NS).stat().st_ino and ident[2]=='openvpn')
    except (OSError,ValueError,TypeError):
        return False

def session():
    try:
        h=json.loads((RUN/(NS+'-health.json')).read_text())
    except FileNotFoundError:
        raise ValueError('Wait for the connection health check before starting performance monitoring.') from None
    pid=h['pid']
    server=h['server']
    if h.get('slot',1)!=SLOT:
        raise ValueError('Wrong connection health report.')
    if type(pid) is not int or pid<=1 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',server):
        raise ValueError('Invalid tunnel state.')
    ident=identity(pid)
    if not ident or h['identity']!=ident[0] or not current(pid,ident):
        raise ValueError('Connect to a VPN location before starting performance monitoring.')
    state=session_report(SLOT,run=RUN)
    if not state or state['pid']!=pid or state['identity']!=ident[0] or state['server']!=server:
        raise ValueError('Connection session changed.')
    reg=json.loads(pathlib.Path('/etc/vpn-apps-locations.json').read_text())
    ep=reg[server]
    if isinstance(ep,str):
        ep={'address':ep,'protocol':'tcp','port':443}
    addr=str(ipaddress.IPv4Address(ep['address']))
    proto=state['protocol']
    port=state['port']
    if proto!=ep['protocol']:
        raise ValueError('Connection protocol changed.')
    if proto not in ('tcp','udp') or type(port) is not int or not 1<=port<=65535:
        raise ValueError('Invalid endpoint.')
    return pid,ident,server,addr,proto,port,ep.get('tuning',{})

def emit(data):
    print(json.dumps(data,allow_nan=False),flush=True)

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:
        raise ValueError('Administrator required; no arguments accepted.')
    global SLOT,NS
    instance=parse_slot(os.environ.get('VPN_APPS_SLOT','1'))
    SLOT=instance.slot
    NS=instance.name
    # Separate lock: never block connect/disconnect while monitoring.
    with open(RUN/(NS+'-performance.lock'),'a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('A performance session is already running.')
        pid,ident,server,addr,proto,port,tuning=session()
        emit({'type':'session','slot':SLOT,'server':server,'protocol':proto,'port':port,'tuning':tuning,'target':TARGET,'started':time.time()})
        start=time.monotonic()
        wifi_due=0
        wifi=None
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            while time.monotonic()-start<DURATION and current(pid,ident):
                tick=time.monotonic()
                direct=pool.submit(ping)
                vpn=pool.submit(ping,True)
                tcp=pool.submit(command,[('/usr/bin/ip' if os.path.exists('/usr/bin/ip') else '/usr/sbin/ip'),'netns','exec',NS,'ss','-4Htein','state','established','dst',f'{addr}:{port}'],2) if proto=='tcp' else None
                wf=pool.submit(command,['/usr/bin/nmcli','--wait','2','-t','-f','IN-USE,SIGNAL','device','wifi','list','--rescan','no'],3) if tick>=wifi_due else None
                d=direct.result()
                v=vpn.result()
                t=None
                if tcp:
                    rc,out=tcp.result()
                    t=parse_tcp(out) if rc==0 else None
                if wf:
                    rc,out=wf.result()
                    wifi=wifi_signal(out) if rc==0 else None
                    wifi_due=tick+10
                if not current(pid,ident):
                    break
                emit({'type':'sample','elapsed':round(tick-start,3),'timestamp':time.time(),'direct':d,'vpn':v,'tcp':t,'wifi_pct':wifi})
                time.sleep(max(0,INTERVAL-(time.monotonic()-tick)))
        emit({'type':'end','reason':'Session ended (time limit or tunnel changed).'})
if __name__=='__main__':
    try:
        main()
    except BrokenPipeError:
        # The GUI stopped reading. Do not retry or leave a background monitor.
        os._exit(0)
    except (OSError,ValueError,KeyError,TypeError) as e:
        emit({'type':'error','message':str(e)})
        sys.exit(1)
