"""Face ID (WebAuthn): una sesión con passkey registrada se bloquea y solo se abre con la cara. Autenticador simulado."""
import base64, hashlib, http.cookiejar, json, os, secrets, struct, subprocess, sys, tempfile, time, urllib.error, urllib.request

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

PORT = 8091
ORIGIN = 'http://127.0.0.1:%d' % PORT
RP_ID = '127.0.0.1'
initial = secrets.token_urlsafe(32)
env = dict(os.environ, DATA_DIR=tempfile.mkdtemp(), DEMO='true', APP_TOKEN=initial, PASSKEY_ORIGIN=ORIGIN)
launcher = """import threading
from http.server import ThreadingHTTPServer
import app
app.NINTENDO.close()
threading.Thread(target=app.worker,daemon=True).start()
ThreadingHTTPServer(('127.0.0.1',%d),app.Handler).serve_forever()
""" % PORT


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class Authenticator:
    """Face ID simulado: clave ES256, verificación de usuario (flag UV) configurable."""

    def __init__(self, verified=True):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.count = 0
        self.flags = 0x01 | (0x04 if verified else 0)

    def register(self, options):
        numbers = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big')})
        auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([self.flags | 0x40]) + struct.pack('>I', 0)
        auth_data += bytes(16) + struct.pack('>H', len(self.cred_id)) + self.cred_id + cose
        client = json.dumps({'type': 'webauthn.create', 'challenge': options['challenge'], 'origin': ORIGIN}).encode()
        attestation = cbor2.dumps({'fmt': 'none', 'attStmt': {}, 'authData': auth_data})
        return {'id': b64(self.cred_id), 'rawId': b64(self.cred_id), 'type': 'public-key',
                'response': {'clientDataJSON': b64(client), 'attestationObject': b64(attestation)}}

    def assertion(self, options, origin=ORIGIN):
        self.count += 1
        auth_data = hashlib.sha256(RP_ID.encode()).digest() + bytes([self.flags]) + struct.pack('>I', self.count)
        client = json.dumps({'type': 'webauthn.get', 'challenge': options['challenge'], 'origin': origin}).encode()
        signature = self.key.sign(auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {'id': b64(self.cred_id), 'rawId': b64(self.cred_id), 'type': 'public-key',
                'response': {'clientDataJSON': b64(client), 'authenticatorData': b64(auth_data), 'signature': b64(signature)}}


class Client:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ''

    def call(self, path, body=None, expected=200):
        headers = {'Content-Type': 'application/json', 'X-CSRF-Token': self.csrf}
        req = urllib.request.Request(ORIGIN + '/api/' + path, data=json.dumps(body).encode() if body is not None else None, headers=headers)
        try:
            with self.opener.open(req, timeout=5) as response:
                code, data = response.status, json.load(response)
        except urllib.error.HTTPError as e:
            code, data = e.code, json.load(e)
        assert code == expected, (path, code, data)
        if 'csrf' in data:
            self.csrf = data['csrf']
        return data


process = subprocess.Popen([sys.executable, '-c', launcher], env=env)
try:
    phone = Client()
    for _ in range(50):
        try:
            phone.call('auth/status')
            break
        except OSError:
            time.sleep(.1)
    else:
        raise RuntimeError('App did not start')
    password = 'admin-password-1234'
    phone.call('auth/setup', {'token': initial, 'username': 'admin', 'password': password})
    with urllib.request.urlopen(ORIGIN + '/assets/passkeys.js', timeout=5) as asset:  # sin sesión: el navegador debe poder cargarlo
        assert asset.status == 200 and b'ParentalPasskeys' in asset.read()
    request = urllib.request.Request(ORIGIN + '/', headers={'Host': 'parental.garpei.com'})  # el navegador puede consultar el nombre de detección
    with urllib.request.urlopen(request, timeout=5) as page:
        assert "connect-src 'self' https://*.id.garpei.com" in page.headers['Content-Security-Policy']
    with urllib.request.urlopen(ORIGIN + '/', timeout=5) as page:  # sin dominio (IP o localhost) no se amplía la política
        assert "connect-src 'self';" in page.headers['Content-Security-Policy']
    me = phone.call('me')
    assert not me.get('locked') and me['user']['passkey_count'] == 0

    # Registrar Face ID solo exige verificación de usuario (biometría).
    face = Authenticator()
    options = phone.call('me/passkeys/options', {})
    assert options['authenticatorSelection']['userVerification'] == 'required'
    assert options['authenticatorSelection']['authenticatorAttachment'] == 'platform'
    phone.call('me/passkeys/register', {'credential': Authenticator(verified=False).register(options), 'label': 'x'}, 403)
    options = phone.call('me/passkeys/options', {})
    listed = phone.call('me/passkeys/register', {'credential': face.register(options), 'label': 'iPhone de Jesús'})
    assert [p['label'] for p in listed['passkeys']] == ['iPhone de Jesús']

    # Sigue desbloqueada por el uso reciente; al pasar los 5 minutos sin uso se bloquea.
    assert phone.call('me')['user']['locked'] is False
    import sqlite3
    db = sqlite3.connect(os.path.join(env['DATA_DIR'], 'accounts.db'))
    db.execute('UPDATE sessions SET unlocked=?', (time.time() - 1,)); db.commit()
    locked = phone.call('me')
    assert locked['locked'] is True and set(locked['user']) == {'username'}, locked
    for path in ('me/passkeys', 'clients', 'requests', 'users'):
        phone.call(path, None, 423)
    phone.call('me/passkeys/options', {'password': password}, 423)
    phone.call('me/avatar', {'avatar': ''}, 423)

    # Una aserción sin verificación de usuario, con otro origen o repetida no desbloquea.
    options = phone.call('auth/passkey/options', {})
    phone.call('auth/passkey/verify', {'credential': Authenticator(verified=False).assertion(options)}, 403)
    options = phone.call('auth/passkey/options', {})
    phone.call('auth/passkey/verify', {'credential': face.assertion(options, origin='https://otro.example')}, 403)
    assert phone.call('me')['locked'] is True
    options = phone.call('auth/passkey/options', {})
    assertion = face.assertion(options)
    phone.call('auth/passkey/verify', {'credential': assertion})
    phone.call('auth/passkey/verify', {'credential': assertion}, 403)  # reto de un solo uso
    assert phone.call('me')['user']['locked'] is False
    phone.call('me/passkeys')

    # Un dispositivo con otra sesión (otro navegador) también queda bloqueado pero entra con contraseña.
    other = Client()
    other.call('auth/login', {'username': 'admin', 'password': password})
    assert other.call('me')['user']['locked'] is False

    # Quitar Face ID exige contraseña y desbloquea para siempre esa cuenta.
    phone.call('me/passkeys/delete', {'id': 1, 'password': 'mala'}, 403)
    assert phone.call('me/passkeys/delete', {'id': 1, 'password': password})['passkeys'] == []
    db.execute('UPDATE sessions SET unlocked=0'); db.commit()
    assert phone.call('me')['user']['locked'] is False
    print('Passkey tests passed: registro con biometría, bloqueo a los 5 minutos, desbloqueo y retirada')
finally:
    process.terminate()
    process.wait(timeout=5)
