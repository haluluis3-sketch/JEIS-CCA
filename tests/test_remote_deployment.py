import ssl
import unittest
import urllib.error
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime.remote_deployment import KMSCapabilityIssuer,S3ObjectLockAnchor,DeploymentError,post_envelope,canonical

class Tests(unittest.TestCase):
    def test_signer_interface(self):
        private=Ed25519PrivateKey.generate();issuer=KMSCapabilityIssuer(private)
        envelope=issuer.issue({'task_id':'T1'})
        private.public_key().verify(bytes.fromhex(envelope['signature']),canonical(envelope['body']))
    def test_incompatible_signer_rejected(self):
        class Wrong:
            def sign(self,data):return b'wrong'
        with self.assertRaises(DeploymentError):KMSCapabilityIssuer(Wrong()).issue({'a':1})
    def test_object_lock_parameters(self):
        class Client:
            def put_object(self,**kwargs):self.kwargs=kwargs;return {'VersionId':'v1'}
        client=Client();sink=S3ObjectLockAnchor(client,'audit-bucket',retention_days=365)
        result=sink.publish({'checkpoint':{'sequence':1},'signature':'test'})
        self.assertEqual(result['version_id'],'v1')
        self.assertEqual(client.kwargs['ObjectLockMode'],'COMPLIANCE')
        self.assertEqual(client.kwargs['Bucket'],'audit-bucket')
    def test_object_lock_missing_version_fails(self):
        class Client:
            def put_object(self,**kwargs):return {}
        with self.assertRaises(DeploymentError):S3ObjectLockAnchor(Client(),'bucket').publish({'a':1})
    def test_https_required(self):
        with self.assertRaises(DeploymentError):post_envelope('http://<scrubbed-url-domain>',{},ssl.create_default_context())
    def test_network_connection_refused(self):
        with self.assertRaises((urllib.error.URLError,OSError)):
            post_envelope('https://<scrubbed-url-domain>',{},ssl.create_default_context(),timeout=0.2)

if __name__=='__main__':unittest.main()
