import uuid

from app.crypto.aes_gcm import decrypt, encrypt, generate_dek
from app.crypto.embeddings_crypto import decrypt_embedding, encrypt_embedding
from app.crypto.envelope import unwrap_dek, wrap_dek
from app.kms.local_kms import LocalKMS


def test_aes_gcm_roundtrip():
    dek = generate_dek()
    aad = b"doc-1"
    payload = encrypt(b"secret hr policy", dek, aad=aad)
    assert decrypt(payload, dek, aad=aad) == b"secret hr policy"


def test_envelope_wrap():
    kms = LocalKMS(master_key=b"0" * 32)
    dek = generate_dek()
    user_kek, kek_id = kms.derive_user_kek(str(uuid.uuid4()), b"verifier")
    aad = b"aad"
    env = wrap_dek(dek, user_kek, kek_id, aad=aad)
    assert unwrap_dek(env, user_kek, aad=aad) == dek


def test_embedding_crypto():
    dek = generate_dek()
    vec = [0.1, -0.2, 0.3, 0.0]
    blob = encrypt_embedding(vec, dek, aad=b"x")
    out = decrypt_embedding(blob, dek, aad=b"x")
    assert len(out) == 4
    assert abs(out[0] - 0.1) < 1e-5


def test_kms_data_key():
    kms = LocalKMS(master_key=b"1" * 32)
    plain, wrapped = kms.create_data_key()
    assert kms.decrypt_data_key(wrapped) == plain
