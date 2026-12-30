"""Makes the certificates the phone apps' tests use, with the same code the server uses. Run from the repository root."""
import shutil
import tempfile
from pathlib import Path
from app.launch import tls

out = [Path('mobile/android/app/src/test/resources'), Path('mobile/ios/DenOpsTests')]
with tempfile.TemporaryDirectory() as t:
    for n in ('one', 'two'):
        tls(Path(t) / n, ['192.0.2.10'])
    for folder in out:
        folder.mkdir(parents=True, exist_ok=True)
        shutil.copy(Path(t) / 'one/ca.crt', folder / 'ca.pem')
        (folder / 'server.pem').write_text((Path(t) / 'one/server.crt').read_text().split('-----END CERTIFICATE-----')[0] + '-----END CERTIFICATE-----\n')
        shutil.copy(Path(t) / 'two/ca.crt', folder / 'other-ca.pem')
