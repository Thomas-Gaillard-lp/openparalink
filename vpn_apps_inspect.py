#!/usr/bin/python3 -Es
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, opt-in packet metadata inspection on managed interfaces only.

Use tcpdump/libpcap as the capture engine. Only fixed, numeric header fields
leave this worker. No raw capture file, DNS names, payload or arbitrary BPF
expression is exposed. Host veth observation precedes filtering: it is not
proof of successful egress. Never add, remove or change a firewall rule.
"""
import fcntl
import ipaddress
import json
import os
import pathlib
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time

from vpn_apps_instances import Instance, parse_slot, session_report, closing_slot
from vpn_apps_guard import verify_session_guard
from vpn_apps_host_guard import verify as verify_host_guard, names, pair_state, ip

RUN = pathlib.Path('/run')
ENV = {'PATH':'/usr/bin:/usr/sbin', 'LC_ALL':'C'}
DURATIONS = (30,60,300)
MAX_PACKETS = 20000
SNAPLEN = 96


class Pcap:
    """Streaming classic-PCAP decoder with bounded packet size and buffer."""
    def __init__(self):
        self.buffer = bytearray()
        self.header = None

    def feed(self, chunk):
        self.buffer.extend(chunk)
        if len(self.buffer) > 131072:
            raise ValueError('Capture buffer limit exceeded')
        if self.header is None:
            if len(self.buffer) < 24:
                return
            magic = bytes(self.buffer[:4])
            formats = {b'\xd4\xc3\xb2\xa1':('<',1000000), b'\xa1\xb2\xc3\xd4':('>',1000000),
                       b'\x4d\x3c\xb2\xa1':('<',1000000000), b'\xa1\xb2\x3c\x4d':('>',1000000000)}
            if magic not in formats:
                raise ValueError('Unsupported capture format')
            endian, scale = formats[magic]
            major, minor, _, _, snap, link = struct.unpack_from(endian+'HHIIII', self.buffer, 4)
            if (major, minor) != (2,4) or not 1<=snap<=SNAPLEN or link not in (1,101,113,276,228,229):
                raise ValueError('Unsupported capture header')
            self.header = (endian, scale, snap, link)
            del self.buffer[:24]
        endian, scale, snap, link = self.header
        while len(self.buffer) >= 16:
            sec, fraction, captured, length = struct.unpack_from(endian+'IIII',self.buffer)
            if captured > snap or captured > length or fraction >= scale:
                raise ValueError('Invalid packet record')
            if len(self.buffer) < 16+captured:
                break
            packet = bytes(self.buffer[16:16+captured])
            del self.buffer[:16+captured]
            yield sec + fraction/scale, length, decode(link, packet)


def decode(link, packet):
    """Extract addresses, IP protocol and available L4 ports, never payload."""
    unknown = dict(src=None, dst=None, protocol='Other', sport=None, dport=None)
    off = 0
    if link == 1:
        if len(packet)<14:return unknown
        eth=int.from_bytes(packet[12:14],'big'); off=14
        for _ in range(2):
            if eth not in (0x8100,0x88a8):break
            if len(packet)<off+4:return unknown
            eth=int.from_bytes(packet[off+2:off+4],'big');off+=4
        if eth==0x806:return dict(unknown,protocol='ARP')
        if eth not in (0x800,0x86dd):return unknown
    elif link in (113,276):
        off=16 if link==113 else 20
        if len(packet)<off:return unknown
        eth=int.from_bytes(packet[14:16] if link==113 else packet[:2],'big')
        if eth==0x806:return dict(unknown,protocol='ARP')
        if eth not in (0x800,0x86dd):return unknown
    elif link not in (101,228,229):return unknown
    b=packet[off:]
    if not b:return unknown
    version=b[0]>>4
    fragmented=False
    if version==4 and len(b)>=20:
        h=(b[0]&15)*4; total=int.from_bytes(b[2:4],'big')
        if h<20 or total<h:return unknown
        src=str(ipaddress.IPv4Address(b[12:16]));dst=str(ipaddress.IPv4Address(b[16:20]));proto=b[9]
        fragmented=bool(int.from_bytes(b[6:8],'big')&0x1fff)
        b=b[:total]
    elif version==6 and len(b)>=40:
        src=str(ipaddress.IPv6Address(b[8:24]));dst=str(ipaddress.IPv6Address(b[24:40]));proto=b[6];h=40
        # Walk a bounded number of common extension headers. A truncated or
        # non-first fragment has no reliable port information.
        for _ in range(8):
            if proto not in (0,43,44,51,60):break
            if len(b)<h+2:break
            old=proto;proto=b[h]
            if old==44:
                if len(b)<h+8: fragmented=True;break
                fragmented=bool(int.from_bytes(b[h+2:h+4],'big')&0xfff8);h+=8
                if fragmented:break
            else:
                h+=(b[h+1]+2)*4 if old==51 else (b[h+1]+1)*8
    else:return unknown
    protocol={1:'ICMP',6:'TCP',17:'UDP',58:'ICMPv6'}.get(proto, f'IP {proto}')
    sport=dport=None
    if proto in (6,17) and not fragmented and len(b)>=h+4:
        sport,dport=struct.unpack_from('!HH',b,h)
    return dict(src=src,dst=dst,protocol=protocol,sport=sport,dport=dport)


def classify(point, packet, endpoint, peer):
    if point=='tunnel':return 'Tunnel'
    if packet['protocol']=='ARP':return 'Link traffic'
    address, protocol, port=endpoint
    if (packet['src']==peer and packet['dst']==address and packet['protocol']==protocol.upper() and packet['dport']==port):
        return 'Endpoint match (out)'
    if (packet['dst']==peer and packet['src']==address and packet['protocol']==protocol.upper() and packet['sport']==port):
        return 'Endpoint match (in)'
    if packet['src']==peer and packet['dst']==address and packet['protocol']==protocol.upper() and packet['dport'] is None:return 'Unclassified veth'
    if packet['dst']==peer and packet['src']==address and packet['protocol']==protocol.upper() and packet['sport'] is None:return 'Unclassified veth'
    if packet['src']==peer:return 'Unexpected on veth (out)'
    if packet['dst']==peer:return 'Other on veth (in)'
    return 'Unclassified veth'


def session_token(slot):
    i=Instance(slot)
    if closing_slot(slot):return None
    session=session_report(slot)
    if not session:return None
    try:
        inode=i.namespace().stat().st_ino
        owner=RUN/(i.name+'-owned');st=owner.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or int(owner.read_text())!=inode:return None
        if pathlib.Path('/proc',str(session['pid']),'exe').resolve().name!='openvpn':return None
        return (session['pid'],session['identity'],session['started'],inode,session['address'],session['protocol'],session['port'])
    except (OSError,ValueError,TypeError,KeyError):return None


def verified_links(slot):
    i=Instance(slot)
    if pair_state(slot,i.name)!='present':return False
    rows=json.loads(ip('-n',i.name,'-d','-j','link','show','dev','tun0'))
    return len(rows)==1 and rows[0].get('linkinfo',{}).get('info_kind')=='tun'


def capture_command(slot, point, duration=300):
    i=Instance(slot)
    if duration not in DURATIONS:raise ValueError('Invalid inspection duration')
    # No user-supplied interface, output filename, filter, or tcpdump options.
    args=['/usr/sbin/tcpdump' if pathlib.Path('/usr/sbin/tcpdump').is_file() else '/usr/bin/tcpdump',
          '-n','-p','-U','-s',str(SNAPLEN),'-Z','nobody','-w','-','-i', 'tun0' if point=='tunnel' else i.host]
    # Independent child deadline even if the worker is killed abruptly.
    args=['/usr/bin/timeout','--signal=INT','--kill-after=2s',str(duration+10)+'s',*args]
    if point=='tunnel':return ['ip','netns','exec',i.name,*args]
    if point=='veth':return args
    raise ValueError('Invalid observation point')


def emit(item):
    # Atomic small JSON lines, and never block the privileged capture worker
    # on a slow/crashed UI. Loss of display records is explicitly counted.
    line=(json.dumps(item,separators=(',',':'),allow_nan=False)+'\n').encode()
    if len(line)>1024:raise ValueError('Oversized capture record')
    try:
        return os.write(sys.stdout.fileno(),line)==len(line)
    except BlockingIOError:return False


def send_final(item):
    for _ in range(10):
        if emit(item):return
        time.sleep(.025)


def stop_child(child):
    # Own Popen children only; no process-name or process-group guessing.
    if child.poll() is None:
        child.send_signal(signal.SIGINT)
        try:child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            # timeout has already been asked to terminate its process group.
            child.kill();child.wait(timeout=2)


def inspect(slot, duration):
    if duration not in DURATIONS:raise ValueError('Invalid inspection duration')
    i=Instance(slot)
    token=session_token(slot)
    if not token or not verify_session_guard(i.name,i.statefile()) or not verify_host_guard(slot,i.statefile()) or not verified_links(slot):
        raise ValueError('Connect to a verified VPN before inspection')
    lock=os.open(RUN/(i.name+'-inspection.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    children={}; parsers={}; errors={}; count=lost=0; reason='Duration reached'; incomplete=False; tail_discarded=0
    stop=False
    def request_stop(*_):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,request_stop);signal.signal(signal.SIGINT,request_stop);signal.signal(signal.SIGHUP,request_stop)
    os.set_blocking(sys.stdout.fileno(),False)
    sel=selectors.DefaultSelector()
    try:
        st=os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077:raise ValueError('Unsafe inspection lock')
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('Inspection already running for this connection')
        # Cleanup may have acquired this lock between the first token check
        # and our acquisition. Recheck before spawning any capture process.
        if session_token(slot)!=token or not verified_links(slot):
            raise ValueError('VPN session or interfaces changed before capture')
        # stdin EOF allows cooperative cancellation without privileged signals
        # from the UI; stdout HUP / deadline also bound helper lifetime.
        try:sel.register(sys.stdin,selectors.EVENT_READ,('cancel',None))
        except (OSError,ValueError):pass
        for point in ('tunnel','veth'):
            child=subprocess.Popen(capture_command(slot,point,duration),start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV)
            children[point]=child;parsers[point]=Pcap();errors[point]=bytearray()
            sel.register(child.stdout,selectors.EVENT_READ,('data',point));sel.register(child.stderr,selectors.EVENT_READ,('err',point))
        if session_token(slot)!=token or not verified_links(slot):raise ValueError('VPN session or interfaces changed during capture setup')
        send_final(dict(type='start',slot=slot,duration=duration,max_packets=MAX_PACKETS))
        deadline=time.monotonic()+duration;next_check=0
        while time.monotonic()<deadline and count<MAX_PACKETS and not stop:
            now=time.monotonic()
            if now>=next_check:
                if session_token(slot)!=token:
                    reason='VPN disconnected or session changed';incomplete=True;break
                next_check=now+.25
            for key,_ in sel.select(.20):
                kind,point=key.data
                if kind=='cancel':
                    # No data is needed from GUI; any byte or EOF stops.
                    os.read(key.fd,1);stop=True;break
                chunk=os.read(key.fd,8192)
                if not chunk:
                    sel.unregister(key.fileobj)
                    if kind=='data':
                        reason=f'{point} capture source ended unexpectedly';incomplete=True;stop=True
                    continue
                if kind=='err':
                    errors[point].extend(chunk)
                    del errors[point][:-8192]
                    continue
                for timestamp,length,packet in parsers[point].feed(chunk):
                    if count>=MAX_PACKETS:break
                    count+=1
                    if not emit(dict(type='packet',point=point,timestamp=timestamp,length=length,
                                     status=classify(point,packet,token[4:],names(slot)[2]),**packet)):
                        lost+=1
        if count>=MAX_PACKETS:reason='Packet limit reached';incomplete=True
        elif stop and reason=='Duration reached':reason='Stopped by user'
    except BrokenPipeError:
        return
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        reason=str(error);incomplete=True
    finally:
        # Request normal tcpdump termination, drain both pipes for bounded
        # time to obtain kernel loss statistics without blocking on writes.
        for child in children.values():
            if child.poll() is None:
                try:child.send_signal(signal.SIGINT)
                except OSError:pass
        drain_until=time.monotonic()+2
        try:
            if any(k.data[0]=='cancel' for k in sel.get_map().values()):
                sel.unregister(sys.stdin)
            while sel.get_map() and time.monotonic()<drain_until:
                for key,_ in sel.select(.1):
                    kind,point=key.data
                    chunk=os.read(key.fd,8192)
                    if not chunk:
                        sel.unregister(key.fileobj);continue
                    if kind=='err':
                        errors[point].extend(chunk);del errors[point][:-8192]
                    else:
                        try:tail_discarded+=sum(1 for _ in parsers[point].feed(chunk))
                        except ValueError:incomplete=True
        except (OSError,ValueError):incomplete=True
        if sel.get_map():incomplete=True
        for point,child in children.items():
            try:
                if child.stdout:child.stdout.close()
                if child.stderr:child.stderr.close()
                stop_child(child)
            except (OSError,subprocess.SubprocessError):incomplete=True
        sel.close();os.close(lock)
    import re
    drops={}
    for point,err in errors.items():
        m=re.search(rb'([0-9]+) packets? dropped by kernel',err)
        drops[point]=int(m.group(1)) if m else None
    # Stopping before draining the last capture buffers is not an exhaustive
    # capture; missing kernel stats never imply zero drops.
    try:send_final(dict(type='end',reason=reason,count=count,display_dropped=lost,kernel_dropped=drops,
                        incomplete=incomplete or lost>0 or tail_discarded>0 or any(v is None or v>0 for v in drops.values()) or len(drops)!=2,
                        tail_discarded=tail_discarded))
    except BrokenPipeError:pass


def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3:raise ValueError('Root and a fixed slot/duration required')
        inspect(parse_slot(sys.argv[1]).slot,int(sys.argv[2]))
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print(json.dumps(dict(type='error',message=str(exc))),flush=True);sys.exit(1)


if __name__=='__main__':main()
