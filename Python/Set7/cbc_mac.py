"""CBC-MAC as a fixed-length primitive; framing belongs to the protocol."""

from Python.Set2.Solution2_10 import aes128_cbc_encrypt, aes128_cbc_encrypt_manual

BLOCK_SIZE = 16
ZERO_IV = bytes(BLOCK_SIZE)


def cbc_mac(message: bytes, key: bytes, iv: bytes = ZERO_IV) -> bytes:
    if not message or len(message) % BLOCK_SIZE:
        raise ValueError("CBC-MAC input must contain complete, nonempty blocks")
    return aes128_cbc_encrypt(message, key, iv)[-BLOCK_SIZE:]


def cbc_mac_manual(message: bytes, key: bytes, iv: bytes = ZERO_IV) -> bytes:
    if not message or len(message) % BLOCK_SIZE:
        raise ValueError("CBC-MAC input must contain complete, nonempty blocks")
    return aes128_cbc_encrypt_manual(message, key, iv)[-BLOCK_SIZE:]
