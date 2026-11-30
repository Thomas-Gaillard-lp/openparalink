# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib,io,json,os,pathlib,socket,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import vpn_apps_performance as p
from vpn_apps_status import helper_error

def sample(status,ms=None):return {'vpn':{'status':status,'ms':ms}}
class PerformanceTests(unittest.TestCase):
 def test_ping_reply_and_timeout(self):
  self.assertEqual(p.ping_result(0,'64 bytes: icmp_seq=1 ttl=55 time=2000 ms'),{'status':'reply','ms':2000.0})
  self.assertEqual(p.ping_result(1,'')['status'],'timeout');self.assertEqual(p.ping_result(2,'')['status'],'unavailable')
 def test_ping_binding(self):
  with patch.object(p,'command',return_value=(0,'time=20 ms')) as c:
   p.ping(True);args=c.call_args.args[0];self.assertEqual(args[:4],['/usr/bin/ip','netns','exec','vpn-apps']);self.assertIn('tun0',args);self.assertEqual(args[-1],p.TARGET)
   p.ping(False);self.assertEqual(c.call_args.args[0][0],'ping')
 def test_summary_loss_jitter_and_p95(self):
  data=[sample('reply',20),sample('reply',40),sample('timeout'),sample('reply',2000),sample('unavailable'),sample('reply',50)]
  d=p.summarize(data,'vpn');self.assertEqual(d['min_ms'],20);self.assertEqual(d['max_ms'],2000);self.assertEqual(d['avg_ms'],527.5);self.assertEqual(d['p95_ms'],2000);self.assertEqual(d['jitter_ms'],20);self.assertEqual(d['loss_pct'],20);self.assertEqual(d['unavailable'],1)
 def test_no_replies(self):
  d=p.summarize([sample('timeout'),sample('unavailable')],'vpn');self.assertEqual(d['loss_pct'],100);self.assertIsNone(d['p95_ms']);self.assertIsNone(d['jitter_ms']);self.assertIsNone(p.summarize([],'vpn')['loss_pct'])
 def test_nearest_rank_p95(self):
  self.assertEqual(p.summarize([sample('reply',i) for i in range(1,21)],'vpn')['p95_ms'],19)
 def test_ss_parser(self):
  out='0 0 10.1.1.2:34444 1.2.3.4:443 ino:100 sk:34\n\t cubic rto:230 rtt:23.1/2.5 cwnd:10 retrans:0/5 bytes_retrans:1800\n'
  self.assertEqual(p.parse_tcp(out),{'rtt_ms':23.1,'rto_ms':230.0,'cwnd':10,'retrans_total':5,'bytes_retrans':1800,'socket_id':100});self.assertIsNone(p.parse_tcp(out+out));self.assertIsNone(p.parse_tcp(''))
 def test_ss_zero_retrans(self):
  self.assertEqual(p.parse_tcp('0 0 10.0.0.1:1234 1.2.3.4:443 ino:12 cwnd:10 rtt:1/1')['retrans_total'],0)
 def test_socket_changes_and_missing_samples(self):
  def r(v,sid):return {'tcp':{'retrans_total':v,'socket_id':sid}}
  self.assertEqual(p.retrans_delta([r(2,1),r(5,1),r(0,2),r(4,2),{'tcp':None},r(6,2),r(7,2)]),8);self.assertIsNone(p.retrans_delta([r(3,1),r(2,1)]));self.assertIsNone(p.retrans_delta([r(1,None),r(4,None)]))
 def test_wifi_cached(self):
  self.assertEqual(p.wifi_signal(':54\n*:81\n:20'),81);self.assertIsNone(p.wifi_signal('*:81\n*:51'));self.assertIsNone(p.wifi_signal('*:101'))
 def test_helper_error(self):
  self.assertEqual(helper_error('success\nsuccess\nTunnel initialization timed out; inspect VPN log.','Place your right index finger on the fingerprint reader'), 'Tunnel initialization timed out; inspect VPN log.');self.assertEqual(helper_error('success','Firewall denied: rule error'),'Firewall denied: rule error')
 def test_session_requires_health(self):
  with tempfile.TemporaryDirectory() as d,patch.object(p,'RUN',pathlib.Path(d)):
   with self.assertRaisesRegex(ValueError,'health check'):p.session()
 def test_single_sample_and_end(self):
  with tempfile.TemporaryDirectory() as d,patch.object(p,'RUN',pathlib.Path(d)),patch.object(p.os,'geteuid',return_value=0),patch.object(p.sys,'argv',['vpn-apps-performance']),patch.object(p,'session',return_value=(123,('1',2,'openvpn'),'Test','1.2.3.4','tcp',443,{})),patch.object(p,'current',side_effect=[True,True,False]),patch.object(p,'ping',return_value={'status':'reply','ms':23.0}),patch.object(p,'command',return_value=(0,'')),patch.object(p.time,'sleep'),contextlib.redirect_stdout(io.StringIO()) as out:
   p.main();data=[json.loads(line) for line in out.getvalue().splitlines()];self.assertEqual([x['type'] for x in data],['session','sample','end']);self.assertEqual(data[1]['vpn']['ms'],23.0);self.assertEqual(data[0]['server'],'Test')
 def test_monitor_does_not_take_connection_lock(self):
  text=(pathlib.Path(__file__).resolve().parents[1]/'vpn-appsctl').read_text();self.assertLess(text.index('exec /usr/local/libexec/vpn-apps-performance'),text.index('exec 9>/run/vpn-apps-manager.lock'))
