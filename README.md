# Encrypted RAG (Private Document Chatbot)

Enterprise-style **RAG where documents and embeddings stay protected**: envelope encryption (AES-GCM + KMS), ciphertext-at-rest for chunks *and* vectors, per-user access via wrapped DEKs, and a **confidential computing enclave simulation** (Nitro/SGX-shaped) for decrypt → retrieve → local LLM.

## Why this exists

Plain RAG stores embeddings in the clear — a vector DB breach leaks semantic content. This stack keeps:

| Asset | At rest | During query |
|---|---|---|
| Document / chunks | AES-256-GCM ciphertext | Decrypted only inside enclave |
| Embeddings | AES-GCM blob (not raw float vectors in DB) | Decrypted in enclave for cosine search |
| DEK | Wrapped under user KEK + KMS master | Unwrapped in enclave after ACL check |
| LLM context | Never persisted | Ephemeral inside enclave boundary |

## Quick start

```bash
cd encrypted-rag
# generate master key
python -c "import os,base64; print('KMS_MASTER_KEY_B64='+base64.b64encode(os.urandom(32)).decode())" > .env
cat .env.example >> .env   # or merge manually

docker compose up --build
```

| Surface | URL |
|---|---|
| API / OpenAPI | http://localhost:8200/docs |
| Chat UI | http://localhost:8201 |
| Demo login | `demo@encrypted.local` / `demo-passphrase` |

```bash
bash scripts/demo.sh
```

Optional local LLM (Ollama):

```bash
docker compose --profile llm up --build
# then set LLM_PROVIDER=ollama in api env / .env
```

## Architecture

```
Client / UI
    │  TLS + JWT
    ▼
API ── encrypt-on-ingest (or accept client ciphertext)
    │     envelope: DEK → user KEK + KMS wrap
    │     store: ciphertext chunks + ciphertext embeddings (Postgres)
    │
    ▼
Enclave runtime (simulate | nitro-stub | sgx-stub)
    ├─ attest (measurement + HMAC quote)
    ├─ ACL: load DocumentGrant for user
    ├─ unwrap DEK (user KEK / KMS)
    ├─ decrypt embeddings → cosine top-k
    ├─ decrypt chunk text
    └─ local LLM (stub or Ollama) → answer + citations
```

## Key management (envelope encryption)

1. Generate random **DEK** (AES-256) per document  
2. Encrypt content + embeddings with DEK + AAD=`document_id`  
3. **Wrap DEK** under the owner’s **user KEK** (derived via KMS HKDF-style material)  
4. Also wrap DEK under **KMS master** for enclave recovery / break-glass  
5. **Share** = re-wrap the same DEK under the grantee’s user KEK (`POST /v1/documents/{id}/share`)

Local KMS implements `GenerateDataKey` / `Decrypt` semantics; swap `LocalKMS` for AWS KMS (`boto3`) without changing call sites.

## Encrypted / searchable vectors

We do **encrypted vector search**, not plaintext pgvector ANN:

- Embeddings are float32 payloads sealed with AES-GCM  
- At query time the enclave decrypts **only authorized** docs’ embeddings into memory and ranks by cosine  
- Trade-off: honesty about scale — for huge corpora you’d add SIV/blind indexes or secure enclaves with sealed memory indexes; this design prioritizes **correct confidentiality** over billion-scale ANN

## API sketch

```bash
# Register / login → JWT
curl -X POST http://localhost:8200/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@encrypted.local","password":"demo-passphrase"}'

# Ingest (encrypted before persistence)
curl -X POST http://localhost:8200/v1/documents \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"title":"Secrets","content":"...","password":"demo-passphrase"}'

# Enclave query
curl -X POST http://localhost:8200/v1/query \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"question":"What is the hotline?","password":"demo-passphrase"}'
```

Client-shaped ciphertext upload: `POST /v1/documents/client-encrypted` (see `client/encrypt_upload.py`).

## Confidential computing

`ENCLAVE_MODE=simulate|nitro-stub|sgx-stub` controls attestation metadata returned with every answer.

- **simulate** — in-process boundary + HMAC “quote” (default, runs anywhere)  
- **nitro-stub / sgx-stub** — same crypto path with labeled attestation for architecture diagrams  
- Production: move `EnclaveRuntime.secure_query` into an AWS Nitro Enclave or SGX enclave; pass only wrapped DEKs + ciphertext; verify attestation before the client accepts answers

## Layout

```
encrypted-rag/
  docker-compose.yml
  backend/app/
    crypto/          # AES-GCM, envelope, embedding seal
    kms/             # LocalKMS (+ interface for AWS KMS)
    ingestion/       # chunk + encrypt pipeline
    enclave/         # attestation + secure query + LLM
    api/             # auth, docs, share, query
  client/            # encrypt-before-upload helper
  frontend/          # private chatbot UI
  scripts/demo.sh
```

## Tests

```bash
cd backend
python -m venv .venv && source .venv/Scripts/activate  # Windows Git Bash
pip install -r requirements.txt
pytest -q
```

## Production checklist

- [ ] Replace `LocalKMS` with AWS KMS CMK / Cloud HSM  
- [ ] Run query path in a real Nitro/SGX enclave; verify quotes client-side  
- [ ] Turn on TLS everywhere; never log decrypted chunks  
- [ ] Rotate user KEKs and re-wrap DEKs on password change  
- [ ] Add client-side WebCrypto so browsers encrypt before upload  

Apache-2.0
