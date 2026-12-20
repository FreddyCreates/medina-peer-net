"""Mutual TLS private peer transport. No plaintext remote peer RPC."""
import os,ssl,urllib.parse,urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*_):return None

def client(peer):
    u=urllib.parse.urlsplit(peer)
    if u.username or u.password or u.fragment or u.query or u.path not in ('','/'):raise ValueError('Invalid peer URL')
    handlers=[urllib.request.ProxyHandler({}),NoRedirect()]
    if u.scheme=='http' and u.hostname in ('127.0.0.1','::1','localhost'):
        return urllib.request.build_opener(*handlers)
    if u.scheme!='https':raise ValueError('Remote peer requires mutual TLS')
    ca,cert,key=(os.environ.get(x) for x in ('MPN_PEER_CA','MPN_PEER_CERT','MPN_PEER_KEY'))
    if not all((ca,cert,key)):raise ValueError('Mutual TLS client certificates required')
    c=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=ca);c.minimum_version=ssl.TLSVersion.TLSv1_3;c.load_cert_chain(cert,key)
    return urllib.request.build_opener(*handlers,urllib.request.HTTPSHandler(context=c))

def server_socket(sock,ca,cert,key):
    if not all((ca,cert,key)):raise ValueError('Mutual TLS server certificates required')
    c=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH,cafile=ca);c.minimum_version=ssl.TLSVersion.TLSv1_3
    c.verify_mode=ssl.CERT_REQUIRED;c.load_cert_chain(cert,key)
    return c.wrap_socket(sock,server_side=True)
