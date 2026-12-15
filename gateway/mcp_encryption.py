import base64
import logging

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

logger = logging.getLogger("mcp.encryption")


class ChannelEncryption:
    ALGORITHM = "HKDF-SHA256+Fernet/AES-128-CBC+HMAC-SHA256"

    def __init__(self, master_key: bytes = None):
        self._master_key = master_key or Fernet.generate_key()
        self._channels: dict[str, Fernet] = {}
        self.enabled = True
        self.total_encryptions = 0
        self.total_decryptions = 0
        self.bytes_encrypted = 0
        self.bytes_decrypted = 0

    @property
    def master_key(self) -> bytes:
        return self._master_key

    def _channel_id(self, a: str, b: str) -> str:
        return "|".join(sorted([a, b]))

    def _get_channel(self, sender: str, receiver: str) -> Fernet:
        cid = self._channel_id(sender, receiver)
        if cid not in self._channels:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"mcp-channel-encryption-v1",
                info=cid.encode("utf-8"),
            )
            derived = hkdf.derive(self._master_key)
            self._channels[cid] = Fernet(base64.urlsafe_b64encode(derived))
        return self._channels[cid]

    def encrypt(self, sender: str, receiver: str, plaintext: str) -> bytes:
        if not self.enabled:
            return plaintext.encode()
        cipher = self._get_channel(sender, receiver)
        encrypted = cipher.encrypt(plaintext.encode())
        self.total_encryptions += 1
        self.bytes_encrypted += len(plaintext)
        return encrypted

    def decrypt(self, sender: str, receiver: str, ciphertext: bytes) -> str:
        if not self.enabled:
            return ciphertext.decode()
        cipher = self._get_channel(sender, receiver)
        try:
            decrypted = cipher.decrypt(ciphertext).decode()
        except InvalidToken:
            logger.error("Decryption failed on channel %s", self._channel_id(sender, receiver))
            raise ValueError(f"Decryption failed: corrupted or tampered payload on {sender}->{receiver}")
        self.total_decryptions += 1
        self.bytes_decrypted += len(decrypted)
        return decrypted

    def get_stats(self) -> dict:
        return {
            "algorithm": self.ALGORITHM,
            "enabled": self.enabled,
            "channels_active": len(self._channels),
            "total_encryptions": self.total_encryptions,
            "total_decryptions": self.total_decryptions,
            "bytes_encrypted": self.bytes_encrypted,
            "bytes_decrypted": self.bytes_decrypted,
        }
