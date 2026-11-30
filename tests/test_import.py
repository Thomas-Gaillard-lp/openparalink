# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.machinery,importlib.util,unittest,pathlib,tempfile,json
loader=importlib.machinery.SourceFileLoader('locations',str(pathlib.Path(__file__).resolve().parents[1]/'vpn-apps-locations')); spec=importlib.util.spec_from_loader(loader.name,loader); m=importlib.util.module_from_spec(spec);loader.exec_module(m)
PROFILE='''client
dev tun
proto tcp
remote 195.86.6.249 8443
remote 195.86.6.249 443
remote 195.86.6.249 7770
remote-random
resolv-retry infinite
nobind
cipher AES-256-GCM
setenv CLIENT_CERT 0
tun-mtu 1500
mssfix 0
persist-key
persist-tun
reneg-sec 0
remote-cert-tls server
auth-user-pass
script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
<ca>
-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----
</ca>
<tls-crypt>
# key comment
-----BEGIN OpenVPN Static key V1-----
0123456789abcdef
-----END OpenVPN Static key V1-----
</tls-crypt>
pull-filter ignore "ifconfig-ipv6"
pull-filter ignore "route-ipv6"
'''
class ImportTests(unittest.TestCase):
 def test_valid(self):
  addr,blocks,extra=m.parse(PROFILE);self.assertEqual(addr,{'address':'195.86.6.249','protocol':'tcp','port':443,'ports':[8443,443,7770]});self.assertEqual(set(blocks),{'ca','tls-crypt'});self.assertEqual(extra,'')
 def test_identity(self):self.assertIn('verify-x509-name node-it-09.protonvpn.net name',m.parse(PROFILE+'verify-x509-name node-it-09.protonvpn.net name\n')[2])
 def test_reject(self):
  for text in [PROFILE.replace('proto tcp','proto udp6'),PROFILE.replace(' 443',' 65536'),PROFILE+'up /tmp/run\n',PROFILE+'plugin /tmp/x.so\n',PROFILE.replace('auth-user-pass','auth-user-pass /etc/shadow'),PROFILE.replace('195.86.6.249','127.0.0.1'),PROFILE+'remote 8.8.8.8 443\n',PROFILE.replace('remote-cert-tls server','remote-cert-tls client'),PROFILE+'<key>\nabc\n</key>\n']:
   with self.subTest(text=text[-80:]),self.assertRaises(ValueError):m.parse(text)
 def test_atomic(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'profile';m.atomic(p,'abc',0o600);self.assertEqual(p.read_text(),'abc');self.assertEqual(p.stat().st_mode&0o777,0o600)
if __name__=='__main__':unittest.main()
