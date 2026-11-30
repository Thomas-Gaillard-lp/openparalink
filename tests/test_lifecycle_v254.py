# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual disposable child/session test; no networking or host app signals."""
import os, pathlib, pwd, select, shutil, subprocess, tempfile, time, unittest
from vpn_apps_instances import LAUNCH_ENV, _signal_as_caller, _spawn_session, _read_launch, _completed_launch
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]

@unittest.skipUnless(os.geteuid()==0,'root required for disposable unprivileged child')
class RealAnchorTests(unittest.TestCase):
    def test_root_registration_precedes_exec_with_simulated_namespace_keys(self):
        # Only namespace identity is mocked. Actual launcher/credential drop,
        # handshake, record creation and disposable executable run on Linux.
        account=pwd.getpwnam('nobody'); token='c'*32
        with tempfile.TemporaryDirectory() as tmp:
            run=pathlib.Path(tmp); run.chmod(0o755)
            module=run/'vpn_apps_instances.py'; shutil.copyfile(ROOT/module.name,module); module.chmod(0o644)
            result=run/'result'; result.mkdir(); os.chown(result,account.pw_uid,account.pw_gid)
            record=run/'vpn-apps-launches'/str(account.pw_uid)/(token+'.json')
            app=run/'app'
            app.write_text(f'#!/usr/bin/python3\nimport os,pathlib,json\np=pathlib.Path({str(record)!r})\nd=json.loads(p.read_text())\nassert p.stat().st_uid==0 and not os.access(p,os.W_OK)\nassert os.getuid()==d["uid"] and os.getsid(0)==d["pid"]\npathlib.Path({str(result/"ok")!r}).write_text("ok")\n')
            app.chmod(0o755)
            def key(path): return (1,1) if str(path)=='/proc/1/ns/net' else (1,2)
            with patch('vpn_apps_instances._ns_key',side_effect=key), patch('vpn_apps_instances.__file__',str(module)):
                child=_spawn_session(1,token,account.pw_uid,str(app),[],run=run)
            d=_read_launch(token,1,account.pw_uid,run)
            self.assertEqual(d['namespace'],[1,2])
            self.assertEqual(record.stat().st_mode & 0o777,0o644)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and not _completed_launch(run,account.pw_uid,token):
                time.sleep(.05)
            self.assertTrue(_completed_launch(run,account.pw_uid,token))
            self.assertEqual((result/'ok').read_text(),'ok')
            self.assertEqual(child.wait(timeout=5),0)

    def test_subreaper_adopts_markerless_orphan_and_waits_for_exit(self):
        account=pwd.getpwnam('nobody')
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp); root.chmod(0o755)
            module=root/'vpn_apps_instances.py'; shutil.copyfile(ROOT/module.name,module); module.chmod(0o644)
            app=root/'app'; app.write_text('#!/usr/bin/python3\nimport os\nif os.fork(): os._exit(0)\nos.environ.pop("OPENPARALINK_LAUNCH_ID",None)\nos.execv("/usr/bin/sleep",["sleep","30"])\n'); app.chmod(0o755)
            gate_r,gate_w=os.pipe(); ack_r,ack_w=os.pipe()
            anchor=None; fd=None
            done=os.open(root/'done',os.O_CREAT|os.O_WRONLY,0o600)
            try:
                anchor=subprocess.Popen(['/usr/bin/python3','-I','-S',str(module),'launch-anchor',str(gate_r),str(ack_w),str(done),str(app)],
                    user=account.pw_uid,group=account.pw_gid,extra_groups=[],start_new_session=True,pass_fds=(gate_r,ack_w,done),
                    cwd=root,env={'PATH':'/usr/bin:/bin',LAUNCH_ENV:'a'*32},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                os.write(gate_w,b'1')
                self.assertTrue(select.select([ack_r],[],[],5)[0]); self.assertEqual(os.read(ack_r,1),b'1')
                deadline=time.monotonic()+5
                while time.monotonic()<deadline:
                    children=[]
                    for entry in pathlib.Path('/proc').iterdir():
                        if not entry.name.isdecimal(): continue
                        try:
                            fields=(entry/'stat').read_text().rsplit(')',1)[1].split()
                            if int(fields[1])==anchor.pid and fields[0]!='Z': children.append(entry.name)
                        except (OSError,ValueError,IndexError): pass
                    if len(children)==1:
                        pid=int(children[0]); proc=pathlib.Path(f'/proc/{pid}')
                        try:
                            if (proc/'comm').read_text().strip()=='sleep': break
                        except FileNotFoundError: pass
                    time.sleep(.05)
                else: self.fail('Orphaned sleep child not adopted')
                fd=os.pidfd_open(pid)
                self.assertEqual(os.getsid(pid),anchor.pid)
                self.assertEqual(os.getpgid(pid),anchor.pid)
                self.assertNotIn((LAUNCH_ENV+'=').encode(),subprocess.check_output(['/usr/bin/cat',str(proc/'environ')],user=account.pw_uid,group=account.pw_gid,extra_groups=[]))
                self.assertIsNone(anchor.poll())
                _signal_as_caller(fd,account.pw_uid)
                self.assertEqual(anchor.wait(timeout=5),0)
                self.assertEqual((root/'done').read_bytes(),b'complete\n')
            finally:
                if fd is not None: os.close(fd)
                for pipe in (gate_r,gate_w,ack_r,ack_w,done): os.close(pipe)
                if anchor is not None and anchor.poll() is None:
                    # No production helper invoked on host; only this child.
                    anchor.terminate(); anchor.wait(timeout=5)

if __name__=='__main__': unittest.main()
