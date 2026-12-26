"""mTLS transport, injected Ed25519 KMS signer and S3 Object Lock anchor."""
import base64
import hashlib
import json
import ssl
import urllib.request
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

class DeploymentError(ValueError):pass

def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

class KMSCapabilityIssuer:
    """Signer must implement nonexportable Ed25519 sign(bytes)->64-byte signature."""
    def __init__(self,signer):
        if not callable(getattr(signer,'sign',None)):raise DeploymentError('KMS signer required')
        self.signer=signer
    def issue(self,body):
        signature=self.signer.sign(canonical(body))
        if not isinstance(signature,bytes) or len(signature)!=64:raise DeploymentError('incompatible signer')
        return {'body':body,'signature':signature.hex()}

def server_context(certfile,keyfile,ca_file):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile,keyfile)
    context.load_verify_locations(cafile=ca_file)
    context.verify_mode=ssl.CERT_REQUIRED
    return context

def client_context(certfile,keyfile,ca_file):
    context=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=ca_file)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.check_hostname=True
    context.load_cert_chain(certfile,keyfile)
    return context

def make_handler(provider):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if not self.connection.getpeercert():self.send_error(403);return
            if self.path not in ('/v1/synchronize','/v1/execute'):self.send_error(404);return
            try:
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=65536:raise DeploymentError('invalid request size')
                envelope=json.loads(self.rfile.read(size))
                if self.path=='/v1/synchronize':provider.synchronize(envelope);result={'ok':True}
                else:result=provider.execute(envelope)
                body=canonical(result);status=200
            except (ValueError,TypeError):body=b'{"error":"rejected"}';status=403
            except Exception:body=b'{"error":"unavailable"}';status=503
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    return Handler

def serve(provider,address,tls_context):
    server=ThreadingHTTPServer(address,make_handler(provider))
    server.socket=tls_context.wrap_socket(server.socket,server_side=True)
    return server

def post_envelope(url,envelope,tls_context,*,timeout=3):
    if not url.startswith('https://') or timeout<=0:raise DeploymentError('HTTPS and timeout required')
    request=urllib.request.Request(url,data=canonical(envelope),headers={'Content-Type':'application/json'},method='POST')
    with urllib.request.urlopen(request,context=tls_context,timeout=timeout) as response:
        if response.status!=200:raise DeploymentError('request failed')
        return json.loads(response.read(65536))

class S3ObjectLockAnchor:
    """Requires configured Object Lock bucket and injected boto3-compatible client."""
    def __init__(self,client,bucket,*,retention_days=365):
        if not bucket or retention_days<1:raise DeploymentError('invalid retention')
        self.client=client;self.bucket=bucket;self.days=retention_days
    def publish(self,signed_checkpoint):
        body=canonical(signed_checkpoint)
        digest=hashlib.sha256(body).hexdigest()
        response=self.client.put_object(Bucket=self.bucket,Key='jeis-audit/'+digest+'.json',Body=body,
            ContentType='application/json',ObjectLockMode='COMPLIANCE',
            ObjectLockRetainUntilDate=datetime.now(timezone.utc)+timedelta(days=self.days),
            ChecksumSHA256=base64.b64encode(hashlib.sha256(body).digest()).decode())
        if not response.get('VersionId'):raise DeploymentError('object version ID required')
        return {'digest':digest,'version_id':response['VersionId']}
