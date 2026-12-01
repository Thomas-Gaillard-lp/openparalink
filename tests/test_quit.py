# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise actual Manager methods with a Qt-free harness."""
import ast, pathlib, types, unittest
from unittest.mock import Mock
from vpn_apps_recovery import Recovery
ROOT=pathlib.Path(__file__).resolve().parents[1]
SLOTS=tuple(range(1,9))
class QuitTests(unittest.TestCase):
 def setUp(self):
  tree=ast.parse((ROOT/'manager.py').read_text()); manager=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Manager')
  methods=['quit_manager','finished','closeEvent','attempt_recovery','offer_reconnect']
  module=ast.Module(body=[n for n in manager.body if isinstance(n,ast.FunctionDef) and n.name in methods],type_ignores=[])
  self.app=Mock(); self.msg=Mock();self.msg.StandardButton.Yes=1;self.msg.question.return_value=1
  self.clock=Mock();self.clock.monotonic.return_value=0
  self.tray_type=Mock();self.tray_type.isSystemTrayAvailable.return_value=True
  self.env={'QMessageBox':self.msg,'QApplication':types.SimpleNamespace(instance=lambda:self.app),'QSystemTrayIcon':self.tray_type,'SLOTS':SLOTS,'HELPER':'/helper','time':self.clock}
  exec(compile(module,'manager.py','exec'),self.env)
  self.m=Mock();m=self.m;m.busy=False;m.network_busy=False;m.quit_pending=False;m.quit_requested=False;m.manual_stops=set();m.recoveries={i:Recovery() for i in SLOTS};m.recoveries[1].reset('Milano');m.recoveries[1].schedule(0);m.performance_pages={1:Mock(running=False),2:Mock(running=False)};m.security=Mock(running=False);m.buttons=[]
  for name in methods:setattr(m,name,types.MethodType(self.env[name],m))
  def work(kind,fn):m.busy=True;self.kind=kind;self.action=fn
  m.work.side_effect=work;m.sudo.return_value=''
 def request(self):self.m.quit_manager();self.assertEqual(self.kind,'Quit manager')
 def test_marker_retained_on_failed_shutdown(self):
  self.request();self.m.record_shutdown.assert_called_once_with(True)
  self.m.finished(self.kind,False,'failed');self.m.record_shutdown.assert_called_once_with(True)
 def test_marker_cleared_on_success(self):
  self.request();self.action();self.m.finished(self.kind,True,'')
  self.assertEqual([c.args for c in self.m.record_shutdown.call_args_list],[(True,),(False,)])
 def test_network_probe_timeout_prevents_cleanup(self):
  self.request();self.m.network_busy=True;self.clock.monotonic.side_effect=[0,16]
  self.assertRaises(RuntimeError,self.action);self.m.sudo.assert_not_called()
 def test_no_exit_before_privileged_completion(self):
  self.request();self.assertFalse(self.m.quit_requested);self.app.quit.assert_not_called();self.m.tray.hide.assert_not_called();self.action();self.m.sudo.assert_called_once_with(['/helper','stop-all','--reclaim'],slot=1);self.app.quit.assert_not_called();self.m.finished(self.kind,True,'');self.assertTrue(self.m.quit_requested);self.m.timer.stop.assert_called_once();self.m.tray.hide.assert_called_once();self.app.quit.assert_called_once()
 def test_cancel_confirmation_preserves_state(self):
  self.msg.question.return_value=0;self.m.quit_manager();self.assertFalse(self.m.quit_pending);self.assertEqual(self.m.recoveries[1].due,30);self.m.work.assert_not_called();self.m.pages.setEnabled.assert_not_called();self.app.quit.assert_not_called()
 def test_failed_authorization_or_cleanup_retains_gui(self):
  self.request();self.m.finished(self.kind,False,'authorization denied');self.assertFalse(self.m.quit_pending);self.assertFalse(self.m.quit_requested);self.m.pages.setEnabled.assert_called_with(True);self.m.refresh.assert_called_once();self.msg.warning.assert_called_once();self.app.quit.assert_not_called();self.m.tray.hide.assert_not_called()
 def test_performance_and_recovery_cancelled(self):
  self.request();self.assertEqual(self.m.manual_stops,set(SLOTS));self.assertTrue(all(r.due is None for r in self.m.recoveries.values()));self.assertTrue(all(p.stop.call_count==1 for p in self.m.performance_pages.values()));self.m.security.stop.assert_called_once();self.m.pages.setEnabled.assert_called_with(False)
 def test_reentrant_request_blocked(self):
  self.m.quit_pending=True;self.m.quit_manager();self.m.work.assert_not_called();self.msg.question.assert_not_called()
 def test_monitor_timeout_does_not_claim_shutdown(self):
  self.request();self.m.performance_pages[1].running=True;self.clock.monotonic.side_effect=[0,16];self.assertRaises(RuntimeError,self.action);self.m.sudo.assert_not_called();self.app.quit.assert_not_called()
 def test_recovery_blocked_even_during_confirmation(self):
  self.m.quit_pending=True;self.m.attempt_recovery(1);self.m.offer_reconnect(1);self.m.work.assert_not_called();self.msg.question.assert_not_called()
 def test_window_close_only_hides_with_tray(self):
  e=Mock();self.m.closeEvent(e);self.m.hide.assert_called_once();e.ignore.assert_called_once();self.m.work.assert_not_called()
 def test_window_close_without_tray_uses_secure_quit(self):
  self.tray_type.isSystemTrayAvailable.return_value=False;e=Mock();self.m.closeEvent(e);e.ignore.assert_called_once();self.assertEqual(self.kind,'Quit manager');self.app.quit.assert_not_called()
 def test_idle_quit_still_calls_authoritative_backend(self):
  self.m.recoveries[1].reset();self.request();self.action();self.m.sudo.assert_called_once_with(['/helper','stop-all','--reclaim'],slot=1)
