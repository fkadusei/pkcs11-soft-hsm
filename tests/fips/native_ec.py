#!/usr/bin/env python3
"""Synthetic EC workflows through the socket gateway. Secrets arrive through stdin."""
import hashlib
import hmac
import json
from pathlib import Path
import sys
import PyKCS11 as P
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def main():
    request = json.load(sys.stdin)
    control = Path(request['control'])
    library = P.PyKCS11Lib()
    library.load('/opt/p11-kit-client.so')
    slot = next(s for s in library.getSlotList(True)
                if library.getTokenInfo(s).serialNumber.strip() == request['token'])
    results = []
    for bits, curve, oid in [(256, ec.SECP256R1(), bytes.fromhex('06082a8648ce3d030107')),
                             (384, ec.SECP384R1(), bytes.fromhex('06052b81040022'))]:
        size = bits // 8
        selector = bytes([bits // 128])
        def session():
            value = library.openSession(slot, P.CKF_SERIAL_SESSION | P.CKF_RW_SESSION)
            value.login(request['pin'])
            return value
        def close(value):
            try:
                value.logout()
                value.closeSession()
            except P.PyKCS11Error:
                pass
        def pair(value):
            return value.generateKeyPair(
                [(P.CKA_TOKEN, True), (P.CKA_ID, selector), (P.CKA_EC_PARAMS, oid), (P.CKA_VERIFY, True)],
                [(P.CKA_TOKEN, True), (P.CKA_ID, selector), (P.CKA_SIGN, True), (P.CKA_DERIVE, True)],
                P.Mechanism(P.CKM_EC_KEY_PAIR_GEN, None))
        def handles(value):
            public = value.findObjects([(P.CKA_ID, selector), (P.CKA_CLASS, P.CKO_PUBLIC_KEY)])[0]
            private = value.findObjects([(P.CKA_ID, selector), (P.CKA_CLASS, P.CKO_PRIVATE_KEY)])[0]
            return public, private
        value = session()
        if request.get('reuse'):
            public_handle, private_handle = handles(value)
            temporary_public, temporary_private = pair(value)
            value.destroyObject(temporary_private)
            value.destroyObject(temporary_public)
        else:
            public_handle, private_handle = pair(value)
        assert value.getAttributeValue(private_handle, [P.CKA_SENSITIVE, P.CKA_EXTRACTABLE]) == [True, False]
        encoded = bytes(value.getAttributeValue(public_handle, [P.CKA_EC_POINT])[0])
        assert encoded[0] == 4 and encoded[1] == len(encoded) - 2
        public = ec.EllipticCurvePublicKey.from_encoded_point(curve, encoded[2:])
        fingerprint = hashlib.sha256(encoded).hexdigest()
        if request.get('seed'):
            results.append({'curve': 'P-' + str(bits), 'public_sha256': fingerprint})
            close(value)
            continue
        if request.get('reuse'):
            assert fingerprint == request['expected_public']['P-' + str(bits)]
        message = b'provider-aware native EC workflow'
        digest = hashlib.sha256(message).digest()
        raw_mechanism = P.Mechanism(P.CKM_ECDSA, None)
        raw = bytes(value.sign(private_handle, digest, raw_mechanism))
        assert len(raw) == 2 * size
        def verify_external(raw_signature, data, algorithm):
            der = utils.encode_dss_signature(int.from_bytes(raw_signature[:size], 'big'),
                                            int.from_bytes(raw_signature[size:], 'big'))
            public.verify(der, data, ec.ECDSA(algorithm))
        verify_external(raw, digest, utils.Prehashed(hashes.SHA256()))
        assert value.verify(public_handle, digest, raw, raw_mechanism)
        assert value.verify(public_handle, hashlib.sha256(b'changed').digest(), raw, raw_mechanism) is False
        for malformed in [raw[:-1], b'\x00' * (size * 2)]:
            try:
                assert value.verify(public_handle, digest, malformed, raw_mechanism) is False
            except P.PyKCS11Error as error:
                assert error.value in {P.CKR_SIGNATURE_INVALID, P.CKR_SIGNATURE_LEN_RANGE}
        for hash_function in [hashes.SHA384(), hashes.SHA512()]:
            hashed = hashes.Hash(hash_function)
            hashed.update(message)
            hashed_data = hashed.finalize()
            signed = bytes(value.sign(private_handle, hashed_data, raw_mechanism))
            verify_external(signed, hashed_data, utils.Prehashed(hash_function))
            assert value.verify(public_handle, hashed_data, signed, raw_mechanism)
        assert value.lib.C_SignInit(value.session, raw_mechanism.to_native(), private_handle) == 0
        query = P.ckbytelist()
        assert value.lib.C_Sign(value.session, P.ckbytelist(digest), query) == 0
        assert len(query) == size * 2
        small = P.ckbytelist([0] * (size * 2 - 1))
        assert value.lib.C_Sign(value.session, P.ckbytelist(digest), small) == P.CKR_BUFFER_TOO_SMALL
        small = P.ckbytelist([0] * (size * 2))
        assert value.lib.C_Sign(value.session, P.ckbytelist(digest), small) == 0
        verify_external(bytes(small), digest, utils.Prehashed(hashes.SHA256()))
        # Exercise the actual multipart function table and length/undersized retries.
        for mechanism, algorithm in [(P.CKM_ECDSA_SHA256, hashes.SHA256()),
                                      (P.CKM_ECDSA_SHA384, hashes.SHA384())]:
            signed = bytes(value.sign(private_handle, message, P.Mechanism(mechanism, None)))
            verify_external(signed, message, algorithm)
            assert value.verify(public_handle, message, signed, P.Mechanism(mechanism, None))
            native_mechanism = P.Mechanism(mechanism, None).to_native()
            assert value.lib.C_SignInit(value.session, native_mechanism, private_handle) == 0
            assert value.lib.C_SignUpdate(value.session, P.ckbytelist(message[:9])) == 0
            assert value.lib.C_SignUpdate(value.session, P.ckbytelist(message[9:])) == 0
            output = P.ckbytelist()
            assert value.lib.C_SignFinal(value.session, output) == 0
            assert len(output) == size * 2
            output = P.ckbytelist([0] * (size * 2 - 1))
            assert value.lib.C_SignFinal(value.session, output) == P.CKR_BUFFER_TOO_SMALL
            output = P.ckbytelist([0] * (size * 2))
            assert value.lib.C_SignFinal(value.session, output) == 0
            verify_external(bytes(output), message, algorithm)
            assert value.lib.C_VerifyInit(value.session, native_mechanism, public_handle) == 0
            assert value.lib.C_VerifyUpdate(value.session, P.ckbytelist(message[:7])) == 0
            assert value.lib.C_VerifyUpdate(value.session, P.ckbytelist(message[7:])) == 0
            assert value.lib.C_VerifyFinal(value.session, output) == 0

        def derive(value, private, peer):
            return value.deriveKey(private,
                [(P.CKA_CLASS, P.CKO_SECRET_KEY), (P.CKA_KEY_TYPE, P.CKK_GENERIC_SECRET),
                 (P.CKA_VALUE_LEN, size), (P.CKA_SIGN, True), (P.CKA_TOKEN, False)],
                P.ECDH1_DERIVE_Mechanism(peer))
        leading_zero = False
        peer_point = None
        for scalar in range(1, 65537):
            peer = ec.derive_private_key(scalar, curve)
            expected = peer.exchange(ec.ECDH(), public)
            if scalar != 1 and expected[0] != 0:
                continue
            peer_point = peer.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)
            derived = derive(value, private_handle, peer_point)
            assert value.getAttributeValue(derived, [P.CKA_SENSITIVE, P.CKA_EXTRACTABLE]) == [True, False]
            challenge = b'prove shared secret without exporting it'
            observed = bytes(value.sign(derived, challenge, P.Mechanism(P.CKM_SHA256_HMAC, None)))
            assert observed == hmac.new(expected, challenge, hashlib.sha256).digest()
            value.destroyObject(derived)
            if expected[0] == 0:
                leading_zero = True
                break
        assert leading_zero and peer_point is not None
        try:
            derive(value, private_handle, b'\x04' + b'\x00' * (size * 2))
        except P.PyKCS11Error:
            pass
        else:
            raise RuntimeError('invalid_peer_accepted')
        close(value)
        failures = {}
        for mode in ['generate', 'import', 'sign', 'verify', 'derive']:
            value = session()
            pub, private = handles(value)
            control.write_text(mode)
            try:
                if mode == 'generate':
                    pair(value)
                elif mode in ['import', 'sign']:
                    value.sign(private, digest, raw_mechanism)
                elif mode == 'verify':
                    if value.verify(pub, digest, raw, raw_mechanism) is not False:
                        raise RuntimeError('provider_verify_failure_accepted')
                    failures[mode] = P.CKR_SIGNATURE_INVALID
                else:
                    derive(value, private, peer_point)
            except P.PyKCS11Error as error:
                assert isinstance(error.value, int) and error.value != 0
                failures[mode] = error.value
            else:
                if mode != 'verify':
                    raise RuntimeError('provider_failure_accepted_' + mode)
            finally:
                control.write_text('')
                close(value)
            value = session()
            pub, private = handles(value)
            verify_external(bytes(value.sign(private, digest, raw_mechanism)), digest,
                            utils.Prehashed(hashes.SHA256()))
            close(value)
        results.append({'curve': 'P-' + str(bits), 'signature_bytes': size * 2,
            'hashed_mechanisms': ['ECDSA-SHA256', 'ECDSA-SHA384'],
            'raw_hashes': ['SHA256', 'SHA384', 'SHA512'], 'buffer_retries': True, 'multipart': True,
            'changed_message_rejected': True, 'malformed_signature_rejected': True,
            'ecdh_verified': True, 'ecdh_leading_zero_verified': True,
            'invalid_peer_rejected': True, 'protected_keys': True,
            'failure_recovery_verified': True, 'provider_failures': failures})
    library.unload()
    return {'ok': True, 'curves': results, 'route': 'p11-kit-client/gateway/engine/provider'}


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except Exception as error:
        traceback = error.__traceback__
        while traceback.tb_next:
            traceback = traceback.tb_next
        print(json.dumps({'ok': False, 'failure': type(error).__name__, 'line': traceback.tb_lineno,
                          'rv': error.value if isinstance(getattr(error, 'value', None), int) else None}))
        raise SystemExit(1)
