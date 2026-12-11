"""Pinned private-adapter boundary tests in an empty network-disabled container.

Synthetic keys only. This tests the primitive adapter, not authority admission;
native gateway and recovery acceptance are in qualify_stateful.py.
"""
import ctypes as C
import json
import os


class Bytes(C.Structure):
    _fields_ = [('data', C.c_void_p), ('size', C.c_size_t)]


class Info(C.Structure):
    _fields_ = [('id', C.c_char * 65), ('capacity', C.c_uint64),
                ('signature_size', C.c_size_t)]


lib = C.CDLL('/opt/hsm/libhsm-hbs.so')
lib.hbs_generate.argtypes = [C.c_uint, C.POINTER(Bytes), C.POINTER(Bytes), C.POINTER(Info)]
lib.hbs_describe.argtypes = [C.c_uint, C.c_void_p, C.c_size_t, C.c_int, C.POINTER(Info)]
lib.hbs_sign.argtypes = [C.c_uint, C.c_void_p, C.c_size_t, C.c_uint64,
                        C.c_void_p, C.c_size_t, C.POINTER(Bytes)]
lib.hbs_verify.argtypes = [C.c_uint, C.c_void_p, C.c_size_t, C.c_void_p,
                          C.c_size_t, C.c_void_p, C.c_size_t]
lib.hbs_free.argtypes = [C.POINTER(Bytes)]

for algorithm, capacity in ((1, 32), (2, 1024)):
    private, public, info = Bytes(), Bytes(), Info()
    assert lib.hbs_generate(algorithm, C.byref(private), C.byref(public), C.byref(info)) == 0
    try:
        assert info.capacity == capacity
        for _ in range(3):
            assert lib.hbs_describe(algorithm, private.data, private.size, 1, C.byref(info)) == 0
        message = b'stateful adapter boundary'

        def sign(index, expected):
            signature = Bytes()
            try:
                result = lib.hbs_sign(algorithm, private.data, private.size, index,
                                      message, len(message), C.byref(signature))
                if not expected:
                    assert result != 0 and not signature.data and signature.size == 0
                    return
                assert result == 0 and signature.size == info.signature_size
                raw = C.string_at(signature.data, signature.size)
                offset = 4 if algorithm == 1 else 0
                assert int.from_bytes(raw[offset:offset + 4], 'big') == index
                assert lib.hbs_verify(algorithm, public.data, public.size, message,
                                      len(message), signature.data, signature.size) == 0
                changed = b'X' + message[1:]
                assert lib.hbs_verify(algorithm, public.data, public.size, changed,
                                      len(changed), signature.data, signature.size) != 0
            finally:
                lib.hbs_free(C.byref(signature))

        sign(0, True)
        sign(0, False)
        child = os.fork()
        if child == 0:
            try:
                sign(1, False)
            except BaseException:
                os._exit(1)
            os._exit(0)
        _, status = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        sign(1, True)
        sign(capacity - 1, True)
        sign(capacity - 1, False)
        sign(capacity, False)
    finally:
        lib.hbs_free(C.byref(private))
        lib.hbs_free(C.byref(public))

print(json.dumps({'verdict': 'PASS', 'scope': 'synthetic private primitive adapter',
                  'algorithms': ['LMS', 'XMSS'], 'checks': ['query does not consume',
                  'exact wire index', 'prior-index refusal',
                  'fork signing refusal', 'last leaf', 'exhaustion',
                  'modified-message rejection'], 'working_lab_modified': False}))
