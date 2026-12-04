from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from app.config import ensure_master_key, get_settings


@dataclass
class AttestationReport:
    """Simulated Nitro/SGX attestation quote for the confidential LLM step."""

    mode: str
    measurement: str
    timestamp: float
    nonce: str
    signature: str

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "measurement": self.measurement,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "signature": self.signature,
            "note": (
                "Simulated attestation. Replace with AWS Nitro NSM or Intel SGX quote "
                "verification in production."
            ),
        }


def issue_attestation(nonce: str = "query") -> AttestationReport:
    settings = get_settings()
    mode = settings.enclave_mode
    # Fake PCR/measurement of enclave code identity
    measurement = hashlib.sha256(f"encrypted-rag-enclave:{mode}:v1".encode()).hexdigest()
    ts = time.time()
    msg = f"{mode}|{measurement}|{ts}|{nonce}".encode()
    sig = hmac.new(ensure_master_key(), msg, hashlib.sha256).hexdigest()
    return AttestationReport(
        mode=mode,
        measurement=measurement,
        timestamp=ts,
        nonce=nonce,
        signature=sig,
    )


def verify_attestation(report: AttestationReport) -> bool:
    msg = f"{report.mode}|{report.measurement}|{report.timestamp}|{report.nonce}".encode()
    expected = hmac.new(ensure_master_key(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, report.signature)
