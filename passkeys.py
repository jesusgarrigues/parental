"""Face ID / huella (WebAuthn): bloquea la sesión de un dispositivo ya vinculado hasta verificar a la persona."""
import base64, json, os, threading, time

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

import auth

CHALLENGE_TTL = 300
MAX_PER_USER = 10
_CHALLENGES = {}
_LOCK = threading.Lock()


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _keep(kind, user, challenge):
    now = time.time()
    with _LOCK:
        for key in [k for k, v in _CHALLENGES.items() if v[1] < now]:
            del _CHALLENGES[key]
        _CHALLENGES[(kind, user['id'])] = (challenge, now + CHALLENGE_TTL)


def _take(kind, user):
    with _LOCK:
        value = _CHALLENGES.pop((kind, user['id']), None)
    if not value or value[1] < time.time():
        raise auth.Forbidden('La petición ha caducado. Inténtalo de nuevo')
    return value[0]


def _rp(rp_id, origin):
    # PASSKEY_ORIGIN fija el dominio público (p. ej. https://parental.garpei.com); si no, se deduce de la petición.
    forced = os.environ.get('PASSKEY_ORIGIN', '').rstrip('/')
    if forced:
        return forced.split('://', 1)[-1].split(':')[0], forced
    return rp_id, origin


def list_for(user):
    rows = auth.DB.execute('SELECT id,label,created FROM passkeys WHERE user_id=? ORDER BY id', (user['id'],)).fetchall()
    return {'passkeys': [dict(row) for row in rows]}


def _ids(user):
    return [row['credential_id'] for row in auth.DB.execute('SELECT credential_id FROM passkeys WHERE user_id=?', (user['id'],))]


def register_options(user, password, ip, rp_id, origin):
    if user.get('locked'):
        raise auth.Forbidden('Desbloquea la sesión primero')
    auth.reauthenticate(user, password if isinstance(password, str) else '', ip)
    rp_id, _ = _rp(rp_id, origin)
    if len(_ids(user)) >= MAX_PER_USER:
        raise ValueError('Has alcanzado el máximo de dispositivos con Face ID')
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name='Parental',
        user_id=str(user['id']).encode(),
        user_name=user['username'],
        user_display_name=user['username'],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=_unb64(c)) for c in _ids(user)],
    )
    _keep('register', user, options.challenge)
    return json.loads(options_to_json(options))


def register_verify(user, credential, label, rp_id, origin):
    if user.get('locked'):
        raise auth.Forbidden('Desbloquea la sesión primero')
    rp_id, origin = _rp(rp_id, origin)
    challenge = _take('register', user)
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    except Exception:
        raise auth.Forbidden('No se pudo verificar Face ID en este dispositivo')
    label = (label if isinstance(label, str) else '').strip()[:60] or 'Este dispositivo'
    with auth.LOCK:
        try:
            auth.DB.execute(
                'INSERT INTO passkeys(user_id,credential_id,public_key,sign_count,label,created) VALUES(?,?,?,?,?,?)',
                (user['id'], _b64(verified.credential_id), verified.credential_public_key, verified.sign_count, label, time.time()),
            )
        except Exception:
            raise ValueError('Este dispositivo ya está registrado')
        auth.DB.commit()
        auth.audit(user, 'passkey_added', {'label': label})
    return list_for(user)


def remove(user, passkey_id, password, ip):
    if user.get('locked'):
        raise auth.Forbidden('Desbloquea la sesión primero')
    auth.reauthenticate(user, password if isinstance(password, str) else '', ip)
    if type(passkey_id) is not int:
        raise ValueError('Dispositivo inválido')
    with auth.LOCK:
        auth.DB.execute('DELETE FROM passkeys WHERE id=? AND user_id=?', (passkey_id, user['id']))
        auth.DB.commit()
        auth.audit(user, 'passkey_removed', {'id': passkey_id})
    return list_for(user)


def unlock_options(user, rp_id, origin):
    rp_id, _ = _rp(rp_id, origin)
    ids = _ids(user)
    if not ids:
        raise auth.Forbidden('No hay Face ID registrado')
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[PublicKeyCredentialDescriptor(id=_unb64(c)) for c in ids],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _keep('unlock', user, options.challenge)
    return json.loads(options_to_json(options))


def unlock_verify(user, token, credential, rp_id, origin):
    rp_id, origin = _rp(rp_id, origin)
    challenge = _take('unlock', user)
    cid = credential.get('id') if isinstance(credential, dict) else None
    row = auth.DB.execute('SELECT * FROM passkeys WHERE user_id=? AND credential_id=?', (user['id'], cid if isinstance(cid, str) else '')).fetchone()
    if not row:
        raise auth.Forbidden('Face ID no reconocido')
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=bytes(row['public_key']),
            credential_current_sign_count=row['sign_count'],
            require_user_verification=True,
        )
    except Exception:
        raise auth.Forbidden('No se pudo verificar tu cara')
    with auth.LOCK:
        auth.DB.execute('UPDATE passkeys SET sign_count=? WHERE id=?', (verified.new_sign_count, row['id']))
        auth.DB.commit()
    auth.unlock(token)
    return {'ok': True}
