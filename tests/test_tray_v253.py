# SPDX-License-Identifier: GPL-3.0-or-later
"""Selective tray closure without changing real networking."""
import ast
import json
import os
import pathlib
import pwd
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from vpn_apps_instances import (Instance, LAUNCH_ENV, tracked_launches,
    close_tracked_launch, tray_close_rows, valid_launch_id, _signal_as_caller, _record_dir, _ns_key)

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOKEN = 'a'*32
OTHER = 'b'*32

@unittest.skipUnless(os.geteuid()==0, 'root required for UID fixture')
class LaunchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run = pathlib.Path(tmp.name)
        self.proc = self.run/'proc'
        (self.proc/'self/ns').mkdir(parents=True)
        (self.proc/'self/ns/net').touch()
        (self.run/'netns').mkdir()
        for slot in (1,2):
            Instance(slot).namespace(self.run).touch()
        self.sandbox = self.run/'sandbox'; self.sandbox.touch()
        self.uid = pwd.getpwnam('nobody').pw_uid
        self.anchor = self.process(100, sid=100, parent=1)
        self.record = self.write_record(TOKEN,1,100)

    def process(self, pid, slot=1, uid=None, state='S', sid=100, parent=100, start='12345'):
        uid=self.uid if uid is None else uid
        p=self.proc/str(pid)
        (p/'ns').mkdir(parents=True)
        target=(Instance(slot).namespace(self.run) if slot in (1,2) else
                self.proc/'self/ns/net' if slot==0 else self.sandbox)
        os.link(target,p/'ns/net')
        p.joinpath('status').write_text('Uid:\t'+('\t'.join([str(uid)]*4))+'\n')
        self.setstat(p,state,sid,parent,start)
        p.joinpath('environ').write_bytes(b'OTHER=x\0') # deliberately no launch marker
        os.chown(p,uid,-1)
        return p

    def setstat(self,p,state='S',sid=100,parent=100,start='12345'):
        p.joinpath('stat').write_text(f'{p.name} (app) '+ ' '.join([state,str(parent),str(sid),str(sid)]+['0']*15+[start]))

    def write_record(self,token,slot,pid):
        directory=_record_dir(self.run,self.uid,create=True)
        path=directory/(token+'.json')
        path.write_text(json.dumps(dict(slot=slot,uid=self.uid,pid=pid,start='12345',namespace=list(_ns_key(Instance(slot).namespace(self.run))))))
        path.chmod(0o644)
        path.with_suffix('.done').touch(mode=0o644)
        return path

    def matches(self, **kw):
        return tracked_launches({TOKEN:1}, self.uid, run=self.run,proc_root=self.proc,strict=kw.pop('strict',True),**kw)

    def close(self,**kw):
        return close_tracked_launch('vpn-apps',TOKEN,self.uid,run=self.run,proc_root=self.proc,**kw)

    def test_markerless_application_is_discovered_from_record(self):
        self.process(101)
        self.assertEqual(self.matches(), [(TOKEN,100,'12345')])

    def test_root_owned_record_and_directory_required(self):
        self.record.chmod(0o666); self.assertEqual(self.matches(),[])
        self.record.chmod(0o644); self.record.parent.chmod(0o777)
        self.assertEqual(self.matches(),[])

    def test_symlink_record_rejected(self):
        original=self.record.with_suffix('.orig'); self.record.rename(original)
        self.record.symlink_to(original); self.assertEqual(self.matches(),[])

    def test_mixed_uid_rejected(self):
        self.anchor.joinpath('status').write_text(f'Uid: {self.uid} {self.uid} 0 {self.uid}\n')
        self.assertEqual(self.matches(),[])

    def test_unreadable_namespace_ui_hint_not_authority(self):
        original=pathlib.Path.stat
        def restricted(path,*args,**kwargs):
            if path==self.anchor/'ns/net': raise PermissionError()
            return original(path,*args,**kwargs)
        with patch.object(pathlib.Path,'stat',restricted):
            self.assertEqual(self.matches(strict=False),[(TOKEN,100,'12345')])
            self.assertEqual(self.matches(),[])

    def test_unreadable_handle_is_only_ui_hint(self):
        original=pathlib.Path.stat
        def restricted(path,*args,**kwargs):
            if path==Instance(1).namespace(self.run): raise PermissionError()
            return original(path,*args,**kwargs)
        with patch.object(pathlib.Path,'stat',restricted):
            self.assertEqual(self.matches(strict=False),[(TOKEN,100,'12345')])
            self.assertEqual(self.matches(),[])

    def test_host_alias_rejected(self):
        n=Instance(1).namespace(self.run); n.unlink(); os.link(self.proc/'self/ns/net',n)
        with self.assertRaisesRegex(RuntimeError,'host namespace'): self.close()

    def test_only_main_then_adopted_child_is_signalled(self):
        main=self.process(101); adopted=self.process(102,parent=101)
        self.process(103,2,sid=103,parent=1); self.process(104,0,sid=104,parent=1)
        self.process(105,sid=105,parent=1)
        nested=self.process(106,3,parent=101)
        def close(fd,uid):
            self.assertEqual(uid,self.uid)
            if fd==101:
                self.setstat(main,'Z'); self.setstat(adopted,parent=100); self.setstat(nested,'Z')
            else:
                self.assertEqual(fd,102); self.setstat(adopted,'Z'); self.setstat(self.anchor,'Z',parent=1)
                self.record.with_suffix('.done').write_bytes(b'complete\n')
        with patch('os.pidfd_open',side_effect=lambda pid:pid) as pidfd, patch('os.close'), patch('vpn_apps_instances._signal_as_caller',side_effect=close) as send:
            self.close()
        self.assertEqual([x.args[0] for x in pidfd.call_args_list],[101,102])
        self.assertEqual(send.call_count,2)

    def test_pid_reuse_after_pidfd_open_is_not_signalled(self):
        main=self.process(101)
        def replace(pid):
            self.setstat(main,start='99999'); return 9
        with patch('os.pidfd_open',side_effect=replace),patch('os.close'),patch('vpn_apps_instances._signal_as_caller') as send:
            with self.assertRaisesRegex(RuntimeError,'not confirmed'): self.close(grace=0)
        send.assert_not_called()

    def test_reused_anchor_is_rejected(self):
        self.setstat(self.anchor,parent=1,start='99999'); self.process(101)
        with patch('vpn_apps_instances._signal_as_caller') as send:
            with self.assertRaisesRegex(RuntimeError,'No verified'): self.close()
        send.assert_not_called()

    def test_nested_or_foreign_process_prevents_success(self):
        self.process(101,3); self.process(102,2); self.process(103,0); self.process(104,uid=0)
        with patch('vpn_apps_instances._signal_as_caller') as send:
            with self.assertRaisesRegex(RuntimeError,'not confirmed'): self.close(grace=0)
        send.assert_not_called()

    def test_anchor_disappears_with_sandbox_alive_is_not_success(self):
        main=self.process(101); self.process(102,3,parent=101)
        def close(fd,uid): self.setstat(main,'Z'); self.setstat(self.anchor,'Z',parent=1)
        with patch('os.pidfd_open',return_value=9), patch('os.close'), patch('vpn_apps_instances._signal_as_caller',side_effect=close):
            with self.assertRaisesRegex(RuntimeError,'identity was lost'): self.close()

    def test_abrupt_anchor_exit_cannot_report_success(self):
        main=self.process(101)
        def close(fd,uid): self.setstat(main,'Z'); self.setstat(self.anchor,'Z',parent=1)
        with patch('os.pidfd_open',return_value=9), patch('os.close'), patch('vpn_apps_instances._signal_as_caller',side_effect=close):
            with self.assertRaisesRegex(RuntimeError,'identity was lost'): self.close()

    def test_nonresponsive_launch_times_out_without_force(self):
        self.process(101)
        with patch('os.pidfd_open',return_value=9), patch('os.close'), patch('vpn_apps_instances._signal_as_caller') as send:
            with self.assertRaisesRegex(RuntimeError,'VPN was left running'): self.close(grace=0)
        send.assert_called_once_with(9,self.uid)

    def test_root_rejected(self):
        with self.assertRaises(ValueError):
            close_tracked_launch('vpn-apps',TOKEN,0,run=self.run,proc_root=self.proc)

    def test_actual_signal_sent_as_caller(self):
        # No real VPN: exercise the exact pidfd credential-dropping routine on
        # a disposable child. Host signals are never used by the close controller.
        child=subprocess.Popen(['/usr/bin/sleep','30'],user=self.uid,group=pwd.getpwuid(self.uid).pw_gid,extra_groups=[])
        try:
            fd=os.pidfd_open(child.pid)
            try: _signal_as_caller(fd,self.uid)
            finally: os.close(fd)
            self.assertEqual(child.wait(timeout=5),-signal.SIGTERM)
        finally:
            if child.poll() is None: child.kill(); child.wait()

    def test_signal_helper_cannot_signal_root_process(self):
        child=subprocess.Popen(['/usr/bin/sleep','30'])
        try:
            fd=os.pidfd_open(child.pid)
            try:
                with self.assertRaises(RuntimeError): _signal_as_caller(fd,self.uid)
            finally: os.close(fd)
            self.assertIsNone(child.poll())
        finally:
            child.terminate(); child.wait(timeout=5)


@unittest.skipUnless(os.geteuid()==0,'root required for controller fixture')
class ControllerTrayTests(unittest.TestCase):
    def setUp(self):
        import test_multi_backend
        self.f=test_multi_backend.MultiBackendTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups)

    def test_tag_is_passed_through_to_unprivileged_application(self):
        self.f.call(3,'start-new','Milano')
        self.f.call(3,'launch-for','Milano','/usr/bin/true',f'{LAUNCH_ENV}={TOKEN}')
        args=next(c for c in self.f.read()['calls'] if c[:4]==['ip','netns','exec','vpn-apps-3'] and 'launch-session' in c)
        self.assertEqual(args[args.index('launch-session')+1:],["3",TOKEN,"1000",'/usr/bin/true'])
        self.f.call(3,'launch-for','Milano','/usr/bin/true',f'{LAUNCH_ENV}=invalid',ok=False)
        self.f.call(3,'launch-for','Milano','/usr/bin/true',f'{LAUNCH_ENV}={TOKEN}',f'{LAUNCH_ENV}={OTHER}',ok=False)
        self.assertEqual(len(self.f.read()['launches']),1)

    def test_close_dispatch_keeps_tunnels_and_passes_authenticated_uid(self):
        self.f.start_two()
        pids=[(self.f.r/(n+'.pid')).read_text() for n in ('vpn-apps','vpn-apps-2')]
        self.f.call(2,'close-launch',TOKEN)
        self.assertEqual(self.f.read()['close_launches'],[['vpn-apps-2',TOKEN,'1000']])
        self.assertEqual([(self.f.r/(n+'.pid')).read_text() for n in ('vpn-apps','vpn-apps-2')],pids)
        self.f.call(2,'close-launch','invalid',ok=False)
        self.f.call(3,'close-launch',TOKEN,ok=False)
        self.assertEqual(len(self.f.read()['close_launches']),1)

class MenuTests(unittest.TestCase):
    def test_menu_rows_update_and_distinguish_slots(self):
        c='c'*32
        data={TOKEN:('Discord',3,0),OTHER:('Deluge',4,0),c:('Discord',4,0)}
        self.assertEqual(tray_close_rows(data,{TOKEN,OTHER,c}),[(TOKEN,3,'Close Discord · #3'),(OTHER,4,'Close Deluge · #4'),(c,4,'Close Discord · #4')])
        self.assertEqual(tray_close_rows(data,{OTHER}),[(OTHER,4,'Close Deluge · #4')])
        self.assertEqual(tray_close_rows(data,set()),[])

    def test_duplicate_launch_disambiguation(self):
        self.assertEqual([x[2] for x in tray_close_rows({TOKEN:('Discord',1,0),OTHER:('Discord',1,0)},{TOKEN,OTHER})],['Close Discord · #1 (1)','Close Discord · #1 (2)'])

    def test_launch_id_validation(self):
        self.assertTrue(valid_launch_id(TOKEN))
        for bad in (None,'',TOKEN+'x','../x','A'*32): self.assertFalse(valid_launch_id(bad))

    def test_removed_tray_actions_and_global_sidebar(self):
        src=(ROOT/'manager.py').read_text(); tree=ast.parse(src)
        def code(name): return ast.get_source_segment(src,next(x for x in ast.walk(tree) if isinstance(x,ast.FunctionDef) and x.name==name))
        tray=code('update_tray')
        for label in ('Launch Discord','Launch selected applications','Check selected public IP','Disconnect selected VPN'): self.assertNotIn(label,tray)
        self.assertIn('self.close_launch(t,s)',tray); self.assertIn('self.launch_rows',tray)
        transport=code('update_transport')
        note=next(line for line in transport.splitlines() if 'sidebar_note.setText' in line)
        self.assertIn('len(sessions)',note); self.assertNotIn('self.slot',note); self.assertNotIn('protocol',note)
        self.assertIn('class Selector(QComboBox)',src)
        self.assertIn('def paintEvent',src)

if __name__=='__main__': unittest.main()
