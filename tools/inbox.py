"""One-way inbox for content updates (news, meanings, suggestions).

Anyone with the public key in inbox.pub can drop an encrypted update into inbox/, but only the
nightly job, which holds the private key inside the encrypted bundle, can open it. The writer of an
update therefore never needs the app passphrase and can never read the portfolio.

  python3 tools/inbox.py seal patch.json        # writes inbox/<UTC time>.enc
"""
import base64, datetime, json, os, sys
from nacl.public import PrivateKey, PublicKey, SealedBox

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUB = os.path.join(ROOT, 'inbox.pub')
INBOX = os.path.join(ROOT, 'inbox')


def ensure_key(b):
    """Create the inbox key pair if the bundle has none; keep inbox.pub in step with it."""
    if not b.get('inbox_sk'):
        b['inbox_sk'] = base64.b64encode(bytes(PrivateKey.generate())).decode()
    pk = PrivateKey(base64.b64decode(b['inbox_sk'])).public_key
    pub = base64.b64encode(bytes(pk)).decode()
    if not os.path.exists(PUB) or open(PUB).read().strip() != pub:
        open(PUB, 'w').write(pub + '\n')
    return b


def seal(path):
    pk = PublicKey(base64.b64decode(open(PUB).read().strip()))
    data = json.dumps(json.load(open(path)), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    os.makedirs(INBOX, exist_ok=True)
    out = os.path.join(INBOX, datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '.enc')
    open(out, 'w').write(base64.b64encode(SealedBox(pk).encrypt(data)).decode())
    return out


def open_all(b):
    """Decrypt every inbox file in time order; return the patches and the files read."""
    if not os.path.isdir(INBOX):
        return [], []
    box = SealedBox(PrivateKey(base64.b64decode(b['inbox_sk'])))
    patches, files = [], []
    for f in sorted(os.listdir(INBOX)):
        if not f.endswith('.enc'):
            continue
        p = os.path.join(INBOX, f)
        try:
            patches.append(json.loads(box.decrypt(base64.b64decode(open(p).read().strip())).decode('utf-8')))
        except Exception:
            patches.append(None)  # unreadable: skipped, file still removed
        files.append(p)
    return patches, files


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'seal':
        print('wrote', seal(sys.argv[2]))
    else:
        sys.exit(__doc__)
