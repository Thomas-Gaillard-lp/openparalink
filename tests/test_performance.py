# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib,io,json,os,pathlib,socket,subprocess,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import vpn_apps_performance as p
from vpn_apps_status import helper_error
from vpn_apps_measurements import Token
import vpn_apps_measurements as measurements

def sample(status,ms=None):return {'vpn':{'status':status,'ms':ms}}
class PerformanceTests(unittest.TestCase):
 def test_ping_reply_and_timeout(self):
  self.assertEqual(p.ping_result(0,'64 bytes: icmp_seq=1 ttl=55 time=2000 ms'),{'status':'reply','ms':2000.0})
  self.assertEqual(p.ping_result(1,'')['status'],'timeout');self.assertEqual(p.ping_result(2,'')['status'],'unavailable')
 def test_ping_binding(self):
  with patch.object(p,'command',return_value=(0,'time=20 ms')) as c:
   p.ping(True);args=c.call_args.args[0];self.assertEqual(args[:4],['/usr/bin/ip','netns','exec','vpn-apps']);self.assertIn('tun0',args);self.assertEqual(args[-1],p.TARGET)
   p.ping(True,'wg0');self.assertIn('wg0',c.call_args.args[0]);self.assertNotIn('tun0',c.call_args.args[0])
   p.ping(False);self.assertEqual(c.call_args.args[0][0],'ping')
   with self.assertRaises(ValueError):p.ping(True,'eth0')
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
 def run_measurement(self,technology,guard=(True,True)):
  token=Token(1,123,'1',1,(1,2),(1,3),'Test','1.2.3.4','udp' if technology=='wireguard' else 'tcp',443,technology)
  with tempfile.TemporaryDirectory() as d,patch.object(p,'RUN',pathlib.Path(d)),patch.object(p.os,'geteuid',return_value=0),patch.object(p.sys,'argv',['vpn-apps-performance']),patch.object(p,'session',return_value=(token,{})),patch.object(measurements,'session_token',side_effect=[token,None]),patch.object(measurements,'verified',side_effect=guard),patch.object(measurements,'worker_lock',side_effect=lambda path:os.open(path,os.O_CREAT|os.O_RDWR,0o600)),patch.object(p,'ping',return_value={'status':'reply','ms':23.0}) as ping,patch.object(p,'peer_metrics',return_value={'handshake_seen':True,'handshake_age_s':2,'rx_bytes':100,'tx_bytes':200}) as peer,patch.object(p,'command',return_value=(0,'')) as commands,patch.object(p.time,'sleep'),contextlib.redirect_stdout(io.StringIO()) as out:
   p.main();data=[json.loads(line) for line in out.getvalue().splitlines()]
   return data,ping,peer,commands
 def test_single_sample_and_end(self):
  data,ping,peer,commands=self.run_measurement('openvpn')
  self.assertEqual([x['type'] for x in data],['session','sample','end'])
  self.assertEqual(data[1]['vpn']['ms'],23.0)
  self.assertEqual(data[0]['server'],'Test')
  ping.assert_any_call(True,'tun0')
  peer.assert_not_called()
 def test_wireguard_sample_has_no_tcp_and_no_keys(self):
  data,ping,peer,commands=self.run_measurement('wireguard')
  self.assertEqual([x['type'] for x in data],['session','sample','end'])
  self.assertTrue(data[0]['peer_metrics']);self.assertEqual(data[1]['peer']['rx_bytes'],100)
  self.assertIsNone(data[1]['tcp']);ping.assert_any_call(True,'wg0');peer.assert_called_once()
  self.assertFalse(any('ss' in c.args[0] for c in commands.call_args_list))
 def test_changed_guard_prevents_probe_or_discards_sample(self):
  for guard,called in [((False,),False),((True,False),True)]:
   data,ping,_,_=self.run_measurement('wireguard',guard)
   self.assertEqual([x['type'] for x in data],['session','end'])
   self.assertEqual(ping.called,called)
 def test_peer_metrics_strip_key_and_validate(self):
  key='A'*43+'='
  self.assertEqual(p.parse_peer_metrics(key+' 900',key+' 100 200',1000),dict(handshake_seen=True,handshake_age_s=100,rx_bytes=100,tx_bytes=200))
  self.assertEqual(p.parse_peer_metrics(key+' 0',key+' 100 200',1000)['handshake_seen'],False)
  self.assertIsNone(p.parse_peer_metrics(key+' 1001',key+' 1 2',1000)['handshake_age_s'])
  self.assertIsNone(p.parse_peer_metrics(key+' 900','B'*43+'= 1 2',1000))
  self.assertIsNone(p.parse_peer_metrics(key+' 900',key+' -1 2',1000))
  self.assertIsNone(p.parse_peer_metrics(key+' 900',key+' 1 2\n'+key+' 3 4',1000))
  with patch.object(p,'command',side_effect=[(0,key+' 900'),(0,key+' 100 200')]) as c:
   result=p.peer_metrics('vpn-apps')
   self.assertNotIn(key,json.dumps(result))
   self.assertEqual([r.args[0][-1] for r in c.call_args_list],['latest-handshakes','transfer'])
 def test_peer_delta_resets_and_missing(self):
  def r(a,b):return {'peer':dict(rx_bytes=a,tx_bytes=b)}
  self.assertEqual(p.peer_delta([r(5,10),r(8,20),{},r(9,25),r(1,2),r(3,5)]),dict(rx_bytes=5,tx_bytes=13))
  self.assertIsNone(p.peer_delta([r(2,3),r(1,2)]))
 def test_monitor_does_not_take_connection_lock(self):
  text=(pathlib.Path(__file__).resolve().parents[1]/'vpn-appsctl').read_text();self.assertLess(text.index('exec /usr/local/libexec/vpn-apps-performance'),text.index('exec 9>/run/vpn-apps-manager.lock'))
