"""Encrypt / decrypt the app's data bundle.

The bundle is JSON. It is stored as data.enc:
  {"v": 1, "iv": <base64 12 bytes>, "ct": <base64 AES-256-GCM ciphertext+tag>}
The key is PBKDF2-HMAC-SHA256(passphrase, salt, iter) with salt and iter in key.json.
The same scheme is implemented in app.js with the browser's WebCrypto.

Usage:
  DEPOT_PASS=... python3 tools/crypt.py enc bundle.json data.enc
  DEPOT_PASS=... python3 tools/crypt.py dec data.enc bundle.json
  python3 tools/crypt.py newkey            # writes a fresh key.json (new salt)
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYFILE = os.path.join(ROOT, 'key.json')


def derive(passphrase):
    k = json.load(open(KEYFILE))
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=base64.b64decode(k['salt']), iterations=k['iter'])
    return kdf.derive(passphrase.encode('utf-8'))


def encrypt(obj, passphrase):
    key = derive(passphrase)
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8'), None)
    return {'v': 1, 'iv': base64.b64encode(iv).decode(), 'ct': base64.b64encode(ct).decode()}


def decrypt(env, passphrase):
    key = derive(passphrase)
    pt = AESGCM(key).decrypt(base64.b64decode(env['iv']), base64.b64decode(env['ct']), None)
    return json.loads(pt.decode('utf-8'))


def passphrase():
    p = os.environ.get('DEPOT_PASS')
    if not p:
        sys.exit('Set DEPOT_PASS to the app passphrase.')
    return p


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'newkey':
        json.dump({'v': 1, 'kdf': 'PBKDF2-SHA256', 'iter': 600000, 'salt': base64.b64encode(os.urandom(16)).decode()}, open(KEYFILE, 'w'))
        print('wrote', KEYFILE)
    elif cmd == 'enc':
        json.dump(encrypt(json.load(open(sys.argv[2])), passphrase()), open(sys.argv[3], 'w'))
        print('encrypted', sys.argv[2], '->', sys.argv[3])
    elif cmd == 'dec':
        json.dump(decrypt(json.load(open(sys.argv[2])), passphrase()), open(sys.argv[3], 'w'), ensure_ascii=False)
        print('decrypted', sys.argv[2], '->', sys.argv[3])
