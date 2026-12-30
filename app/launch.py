"""Start DenOps over TLS with its own private certificate authority."""
import datetime
import ipaddress
import os
from urllib.parse import urlparse
import uvicorn
from . import config as c


def tls(folder, hosts):
    """A private CA made once, and a server certificate renewed at start when it nears expiry."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    now, pem = datetime.datetime.now(datetime.timezone.utc), serialization.Encoding.PEM

    def write(path, key):
        path.touch(mode=0o600)
        path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    ca_crt, ca_key, crt, key = (folder / n for n in ('ca.crt', 'ca.key', 'server.crt', 'server.key'))
    if not ca_crt.exists():
        k = ec.generate_private_key(ec.SECP256R1())
        write(ca_key, k)
        cert = (x509.CertificateBuilder().subject_name(name('DenOps private CA')).issuer_name(name('DenOps private CA')).public_key(k.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                .add_extension(x509.NameConstraints(permitted_subtrees=[san(h, True) for h in hosts], excluded_subtrees=None), True)     # it can never vouch for another site
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False).sign(k, hashes.SHA256()))
        ca_crt.write_bytes(cert.public_bytes(pem))
    if crt.exists():
        old = x509.load_pem_x509_certificate(crt.read_bytes())
        sans = old.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if old.not_valid_after_utc > now + datetime.timedelta(days=60) and all(san(h) in sans for h in hosts):
            return str(crt), str(key)
    ca = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    signer = serialization.load_pem_private_key(ca_key.read_bytes(), None)
    k = ec.generate_private_key(ec.SECP256R1())
    write(key, k)
    cert = (x509.CertificateBuilder().subject_name(name('DenOps')).issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=397)).add_extension(x509.SubjectAlternativeName([san(h) for h in hosts]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False).sign(signer, hashes.SHA256()))
    crt.write_bytes(cert.public_bytes(pem) + ca_crt.read_bytes())
    return str(crt), str(key)


def san(host, subtree=False):
    from cryptography import x509
    try:
        return x509.IPAddress(ipaddress.ip_network(host) if subtree else ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def main():
    from .security import keys
    from .db import init
    keys()
    init()
    if not c.file_secret('admin-password'):
        print('DenOps made an owner password. Read it once with: python -m app.password', flush=True)
    hosts = [h for h in {urlparse(c.PUBLIC_URL).hostname, *os.getenv('TLS_HOSTS', '').split(',')} if h]
    extra = {}
    if hosts:
        crt, key = tls(c.DATA / 'tls', sorted(hosts))
        extra = {'ssl_certfile': crt, 'ssl_keyfile': key}
    uvicorn.run('app.main:app', host='0.0.0.0', port=int(os.getenv('PORT', '8443')), access_log=False, proxy_headers=False, server_header=False, timeout_graceful_shutdown=10, **extra)


if __name__ == '__main__':
    main()
