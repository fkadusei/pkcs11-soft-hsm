#!/usr/bin/env python3
"""Port pinned EC operations to OpenSSL providers, retaining token encodings."""
import hashlib
from pathlib import Path
import re
import sys

EXPECTED = {
    'OSSLECDSA.cpp': '2b6cfabbac82493d84dd5281b26c90b53db3162fbe3323ed561e3208d5a9dc12',
    'OSSLECDH.cpp': '50b5be659f09641dfad98e86ee7dfa0fa313a2ce41481e1f98ddf691e43c741d',
}


def patch(source):
    crypto = source / 'src/lib/crypto'
    originals = {}
    for name, expected in EXPECTED.items():
        path = crypto / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('provider EC patch source mismatch: ' + name)
        originals[name] = path.read_text()
    for name, text in originals.items():
        text = text.replace('#include "OSSLUtil.h"', '#include "OSSLUtil.h"\n#include "OSSLProviderEC.h"', 1)
        pattern = r'\t// Use the OpenSSL implementation and not any engine\n.*?(?=\t// (?:Pre-hash|Perform|Derive))'
        text, count = re.subn(pattern, '', text, flags=re.S)
        if count != (4 if name == 'OSSLECDSA.cpp' else 1):
            raise ValueError('unexpected method-override count')
        start = text.index('\t// Generate the key-pair\n')
        end = text.index('\t// Create an asymmetric key-pair object', start)
        text = text[:start] + """    // HSM_LAB_PROVIDER_EC_V1: key generation follows OpenSSL provider properties.
    EC_GROUP* grp = OSSL::byteString2grp(params->getEC());
    EC_KEY* eckey = HsmProviderEC::generate(grp);
    EC_GROUP_free(grp);
    if (eckey == NULL) {
        ERROR_MSG("Provider EC key generation failed");
        return false;
    }

""" + text[end:]
        if name == 'OSSLECDSA.cpp':
            text, count = re.subn(r'ECDSA_do_sign\(([^;]+), eckey\)', r'HsmProviderEC::sign(eckey, \1)', text)
            if count != 2:
                raise ValueError('unexpected signing path count')
            text, count = re.subn(r'ECDSA_do_verify\(([^;]+), sig, eckey\)', r'HsmProviderEC::verify(eckey, \1, sig)', text)
            if count != 2:
                raise ValueError('unexpected verification path count')
        else:
            old = 'ECDH_compute_key(&derivedSecret[0], derivedSecret.size(), EC_KEY_get0_public_key(pub), priv, NULL)'
            if text.count(old) != 1:
                raise ValueError('unexpected derivation path count')
            text = text.replace(old, 'HsmProviderEC::derive(priv, pub, &derivedSecret[0], derivedSecret.size())')
        if re.search(r'\b(?:ECDSA_do_sign|ECDSA_do_verify|ECDH_compute_key|EC_KEY_generate_key|EC_KEY_set_method)\s*\(', text):
            raise ValueError('legacy EC operation remains')
        (crypto / name).write_text(text)
    header = Path(__file__).resolve().parents[1] / 'gateway/OSSLProviderEC.h'
    (crypto / 'OSSLProviderEC.h').write_bytes(header.read_bytes())


if __name__ == '__main__':
    patch(Path(sys.argv[1]))
