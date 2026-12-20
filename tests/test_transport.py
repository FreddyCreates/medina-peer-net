import datetime,os,pathlib,ssl,tempfile,threading,unittest,urllib.request
from unittest.mock import patch
from http.server import HTTPServer,BaseHTTPRequestHandler
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from transport import client,server_socket
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_GET(self):self.send_response(200);self.end_headers();self.wfile.write(b'authenticated')
class TLS(unittest.TestCase):
    def test_private_peer_mutual_tls(self):
        with self.assertRaises(ValueError):client('http://example.com:8000')
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);now=datetime.datetime.now(datetime.timezone.utc)
            def name(s):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
            def pair(subject,issuer=None,issuer_key=None,usage=None):
                k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
                b=x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer or subject)).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1))
                b=b.add_extension(x509.BasicConstraints(ca=issuer is None,path_length=None),critical=True)
                if usage:b=b.add_extension(x509.ExtendedKeyUsage([usage]),False).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
                cert=b.sign(issuer_key or k,hashes.SHA256());cp=r/(subject+'.pem');kp=r/(subject+'.key')
                cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM));kp.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));return k,cp,kp
            ca,cp,_=pair('CA');_,sc,sk=pair('server','CA',ca,ExtendedKeyUsageOID.SERVER_AUTH);_,cc,ck=pair('client','CA',ca,ExtendedKeyUsageOID.CLIENT_AUTH)
            server=HTTPServer(('127.0.0.1',0),Handler);server.socket=server_socket(server.socket,str(cp),str(sc),str(sk))
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();url=f'https://localhost:{server.server_port}'
            try:
                with patch.dict(os.environ,{'MPN_PEER_CA':str(cp),'MPN_PEER_CERT':str(cc),'MPN_PEER_KEY':str(ck)}):
                    with client(url).open(url,timeout=3) as res:self.assertEqual(res.read(),b'authenticated')
                ctx=ssl.create_default_context(cafile=str(cp))
                with self.assertRaises(Exception):urllib.request.urlopen(url,context=ctx,timeout=3)
            finally:server.shutdown();server.server_close();thread.join()
