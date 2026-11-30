#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the self-contained graphical installer using a deterministic payload."""
import argparse, base64, gzip, hashlib, io, pathlib, tarfile
root=pathlib.Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('output',type=pathlib.Path)
args=parser.parse_args()
files=sorted(p for p in root.iterdir() if p.is_file() and (p.suffix in {'.py','.sh','.svg','.txt'} or p.name in {'LICENSE','vpn-appsctl','vpn-apps-locations','vpn-apps-monitor','vpn-apps-firewall'}))
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w',format=tarfile.PAX_FORMAT) as tar:
    for path in files:
        data=path.read_bytes(); info=tarfile.TarInfo(path.name);info.size=len(data);info.mode=0o755 if path.stat().st_mode & 0o111 else 0o644;info.uid=info.gid=info.mtime=0
        tar.addfile(info,io.BytesIO(data))
payload=gzip.compress(buf.getvalue(),mtime=0)
template=(root/'packaging/installer-template.sh').read_text()
assert template.count('@PAYLOAD_BASE64@')==template.count('@PAYLOAD_SHA256@')==1
out=template.replace('@PAYLOAD_BASE64@',base64.encodebytes(payload).decode().rstrip()).replace('@PAYLOAD_SHA256@',hashlib.sha256(payload).hexdigest())
args.output.write_text(out); args.output.chmod(0o755)
print(f'Built {args.output} with {len(files)} payload files.')
