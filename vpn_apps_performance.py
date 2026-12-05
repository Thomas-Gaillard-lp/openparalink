#!/usr/bin/python3 -Es
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, opt-in performance sampling; pure parsing/statistics also used by GUI."""
import concurrent.futures, fcntl, ipaddress, json, math, os, pathlib, re, statistics, subprocess, sys, time
from vpn_apps_instances import parse_slot, _public_json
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

def ping(vpn=False,tunnel="tun0"):
    if tunnel not in ("tun0","wg0"):raise ValueError("Invalid tunnel interface")
    args=['ping','-4','-n','-c','1','-W','3']
    if vpn:
        args=[('/usr/bin/ip' if os.path.exists('/usr/bin/ip') else '/usr/sbin/ip'),'netns','exec',NS]+args+['-I',tunnel]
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

def parse_peer_metrics(handshakes, transfers, now=None):
    """Parse only the single peer, stripping public keys from every result."""
    h=handshakes.split()
    t=transfers.split()
    if (len(h)!=2 or len(t)!=3 or h[0]!=t[0] or
            not re.fullmatch(r'[A-Za-z0-9+/]{43}=',h[0]) or
            any(not re.fullmatch(r'[0-9]{1,20}',v) for v in (h[1],t[1],t[2]))):
        return None
    stamp,rx,tx=map(int,(h[1],t[1],t[2]))
    if any(v>=2**64 for v in (stamp,rx,tx)):return None
    now=time.time() if now is None else now
    return {'handshake_seen':stamp>0,'handshake_age_s':round(now-stamp,1) if 0<stamp<=now else None,
            'rx_bytes':rx,'tx_bytes':tx}


def peer_metrics(namespace):
    # Use narrow wg show subcommands only, never dump/private-key/preshared-keys.
    prefix=['ip','netns','exec',namespace,'wg','show','wg0']
    rc,h=command(prefix+['latest-handshakes'],2)
    if rc:return None
    rc,t=command(prefix+['transfer'],2)
    return parse_peer_metrics(h,t) if rc==0 else None


def peer_delta(samples):
    """Observed counter differences, skipping unavailable samples and resets."""
    prev=None
    totals=[0,0]
    pairs=0
    for s in samples:
        d=s.get('peer')
        if not isinstance(d,dict) or any(type(d.get(k)) is not int or d[k]<0 for k in ('rx_bytes','tx_bytes')):
            prev=None
            continue
        values=(d['rx_bytes'],d['tx_bytes'])
        if prev is not None and all(a>=b for a,b in zip(values,prev)):
            totals=[v+a-b for v,a,b in zip(totals,values,prev)]
            pairs+=1
        prev=values
    return dict(rx_bytes=totals[0],tx_bytes=totals[1]) if pairs else None


def session():
    from vpn_apps_measurements import session_token, verified
    try:
        h=_public_json(RUN/(NS+'-health.json'))
    except FileNotFoundError:
        raise ValueError('Wait for the connection health check before starting performance monitoring.') from None
    token=session_token(SLOT,RUN)
    if (token is None or h.get('slot',1)!=SLOT or
            any(h.get(k)!=getattr(token,k) for k in ('pid','identity','server')) or
            not 0<=time.monotonic()-h['checked']<=75 or not verified(token,RUN)):
        raise ValueError('Connect to a verified VPN location before starting performance monitoring.')
    tuning={}
    if token.technology=='openvpn':
        reg=_public_json(pathlib.Path('/etc/vpn-apps-locations.json'))
        ep=reg[token.server]
        if isinstance(ep,dict):tuning=ep.get('tuning',{})
    return token,tuning

def emit(data):
    print(json.dumps(data,allow_nan=False),flush=True)

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:
        raise ValueError('Administrator required; no arguments accepted.')
    global SLOT,NS
    instance=parse_slot(os.environ.get('VPN_APPS_SLOT','1'))
    SLOT=instance.slot
    NS=instance.name
    from vpn_apps_measurements import session_token, verified, worker_lock
    # Lifetime lock avoids duplicate measurements; probe lock is only held
    # during each bounded sample so disconnect/reconnect can drain it.
    fd=worker_lock(RUN/(NS+'-performance.lock'))
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('A performance session is already running.')
        token,tuning=session()
        emit({'type':'session','slot':SLOT,'server':token.server,'protocol':token.protocol,'port':token.port,
              'tuning':tuning,'peer_metrics':token.technology=='wireguard','target':TARGET,'started':time.time()})
        start=time.monotonic()
        wifi_due=0
        wifi=None
        reason='Session ended (time limit or tunnel changed).'
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            while time.monotonic()-start<DURATION and session_token(SLOT,RUN)==token:
                tick=time.monotonic()
                probe_fd=worker_lock(RUN/(NS+'-probe.lock'))
                try:
                    try:fcntl.flock(probe_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:
                        time.sleep(.25)
                        continue
                    # Never transmit a measurement if the selected topology or
                    # guard failed verification. Revalidate before publishing.
                    if not verified(token,RUN):
                        reason='Connection protection changed or could not be verified.'
                        break
                    direct=pool.submit(ping)
                    vpn=pool.submit(ping,True,token.tunnel)
                    tcp=pool.submit(command,['ip','netns','exec',NS,'ss','-4Htein','state','established','dst',f'{token.address}:{token.port}'],2) if token.protocol=='tcp' else None
                    peer=pool.submit(peer_metrics,NS) if token.technology=='wireguard' else None
                    wf=pool.submit(command,['/usr/bin/nmcli','--wait','2','-t','-f','IN-USE,SIGNAL','device','wifi','list','--rescan','no'],3) if tick>=wifi_due else None
                    d=direct.result()
                    v=vpn.result()
                    t=None
                    if tcp:
                        rc,out=tcp.result()
                        t=parse_tcp(out) if rc==0 else None
                    peer_data=peer.result() if peer else None
                    if wf:
                        rc,out=wf.result()
                        wifi=wifi_signal(out) if rc==0 else None
                        wifi_due=tick+10
                    if not verified(token,RUN):
                        reason='Connection protection changed; measurement discarded.'
                        break
                    emit({'type':'sample','elapsed':round(tick-start,3),'timestamp':time.time(),'direct':d,'vpn':v,
                          'tcp':t,'peer':peer_data,'wifi_pct':wifi})
                finally:os.close(probe_fd)
                time.sleep(max(0,INTERVAL-(time.monotonic()-tick)))
        emit({'type':'end','reason':reason})
    finally:os.close(fd)
if __name__=='__main__':
    try:
        main()
    except BrokenPipeError:
        # The GUI stopped reading. Do not retry or leave a background monitor.
        os._exit(0)
    except (OSError,ValueError,KeyError,TypeError) as e:
        emit({'type':'error','message':str(e)})
        sys.exit(1)
