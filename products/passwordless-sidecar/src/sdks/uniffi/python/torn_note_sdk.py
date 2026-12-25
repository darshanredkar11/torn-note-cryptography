import ctypes
import json
from pathlib import Path
from typing import Any, Dict, Optional


class TornBuffer(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
        ("status", ctypes.c_int32),
    ]


class TornNoteSdk:
    """Python ctypes wrapper over the canonical `torn_note_sdk_core` C-ABI."""

    def __init__(self, lib_path: str | Path) -> None:
        self._lib = ctypes.CDLL(str(lib_path))
        self._lib.torn_note_sdk_enroll_device.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint8,
        ]
        self._lib.torn_note_sdk_enroll_device.restype = TornBuffer

        self._lib.torn_note_sdk_advance_epoch.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
        self._lib.torn_note_sdk_advance_epoch.restype = TornBuffer

        self._lib.torn_note_sdk_mint_single_pass_vp.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
        self._lib.torn_note_sdk_mint_single_pass_vp.restype = TornBuffer

        self._lib.torn_note_sdk_build_rfc8693_token_exchange_body.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        ]
        self._lib.torn_note_sdk_build_rfc8693_token_exchange_body.restype = TornBuffer

        self._lib.torn_note_sdk_free_buffer.argtypes = [TornBuffer]
        self._lib.torn_note_sdk_free_buffer.restype = None

    def _consume(self, buf: TornBuffer) -> bytes:
        try:
            raw = ctypes.string_at(buf.ptr, buf.len) if (buf.ptr and buf.len > 0) else b""
            if buf.status != 0:
                raise RuntimeError(f"torn_note_sdk_core error {buf.status}: {raw.decode('utf-8', 'replace')}")
            return raw
        finally:
            self._lib.torn_note_sdk_free_buffer(buf)

    def enroll_device(self, seed: bytes, t_max: int = 365, max_k: int = 16, shake256: bool = False) -> Dict[str, Any]:
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        arr = (ctypes.c_uint8 * 32).from_buffer_copy(seed)
        buf = self._lib.torn_note_sdk_enroll_device(arr, 32, t_max, max_k, 1 if shake256 else 0)
        return json.loads(self._consume(buf).decode("utf-8"))

    def advance_epoch(
        self,
        state: Dict[str, Any],
        hw_signing_key_hex: Optional[str] = None,
        hw_epoch_token_hex: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(state, dict) or not state:
            raise ValueError("state must be a non-empty DeviceState dict")
        req_obj: Any = state
        if hw_signing_key_hex is not None or hw_epoch_token_hex is not None:
            req_obj = {
                "state": state,
                "hw_signing_key_hex": hw_signing_key_hex,
                "hw_epoch_token_hex": hw_epoch_token_hex,
            }
        payload = json.dumps(req_obj).encode("utf-8")
        arr = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload)
        buf = self._lib.torn_note_sdk_advance_epoch(arr, len(payload))
        return json.loads(self._consume(buf).decode("utf-8"))

    def mint_single_pass_vp(self, req: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(req, dict) or not req:
            raise ValueError("req must be a non-empty dict")
        payload = json.dumps(req).encode("utf-8")
        arr = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload)
        buf = self._lib.torn_note_sdk_mint_single_pass_vp(arr, len(payload))
        return json.loads(self._consume(buf).decode("utf-8"))

    def build_rfc8693_token_exchange_body(
        self,
        vp_cose_hex: str,
        aud: str,
        nonce: str,
        channel_binding_hex: str,
        pqc_profile: str = "plonky3-blake3",
        leaf_context: Optional[Dict[str, Any]] = None,
        hw_epoch_token_hex: Optional[str] = None,
        pq_proof_hex: Optional[str] = None,
    ) -> bytes:
        if not vp_cose_hex or not aud or not nonce or not channel_binding_hex:
            raise ValueError("vp_cose_hex, aud, nonce, and channel_binding_hex must be non-empty")
        payload = json.dumps(
            {
                "vp_cose_hex": vp_cose_hex,
                "aud": aud,
                "nonce": nonce,
                "channel_binding_hex": channel_binding_hex,
                "pqc_profile": pqc_profile,
                "leaf_context": leaf_context,
                "hw_epoch_token_hex": hw_epoch_token_hex,
                "pq_proof_hex": pq_proof_hex,
            }
        ).encode("utf-8")
        arr = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload)
        buf = self._lib.torn_note_sdk_build_rfc8693_token_exchange_body(arr, len(payload))
        return self._consume(buf)
