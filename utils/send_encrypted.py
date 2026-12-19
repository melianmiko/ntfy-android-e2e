#!/usr/bin/env python3
"""
Send an end-to-end encrypted notification to an ntfy topic.

Encryption scheme (must match the modified ntfy Android app):
  - AES-256-GCM
  - AES key = SHA-256(passphrase entered in the app settings)
  - message payload = base64( nonce(12 bytes) || ciphertext || GCM tag(16 bytes) )

Usage examples:
  ./send_encrypted.py "Hello, encrypted world!"
  ./send_encrypted.py -k my-secret-key "Привет!" --title "Тест" --priority 4
  ./send_encrypted.py --plain "This is NOT encrypted"   # to test the "not encrypted" indicator
  ./send_encrypted.py --verify "Round-trip test"        # publish, then poll & decrypt to verify

Requirements: pip install cryptography requests
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import time

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_SERVER = "https://ntfy.mmk.pw"
DEFAULT_TOPIC = "test"
DEFAULT_KEY = "test"
NONCE_BYTES = 12


def derive_key(passphrase: str) -> bytes:
    """Same key derivation as the Android app: SHA-256 of the passphrase."""
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


def encrypt(message: str, passphrase: str) -> str:
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(derive_key(passphrase)).encrypt(nonce, message.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt(payload: str, passphrase: str) -> str:
    raw = base64.b64decode(payload)
    nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
    return AESGCM(derive_key(passphrase)).decrypt(nonce, ciphertext, None).decode("utf-8")


def publish(server: str, topic: str, message: str, title: str, priority: int, tags: str) -> dict:
    params = {}
    if title:
        params["title"] = title
    if priority:
        params["priority"] = str(priority)
    if tags:
        params["tags"] = tags
    resp = requests.post(f"{server}/{topic}", params=params, data=message.encode("utf-8"), timeout=30)
    resp.raise_for_status()
    return resp.json()


def poll_last(server: str, topic: str, message_id: str, attempts: int = 10) -> dict | None:
    # The server cache is written asynchronously, so retry for a few seconds
    for _ in range(attempts):
        resp = requests.get(f"{server}/{topic}/json", params={"poll": "1", "since": "all"}, timeout=30)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line)
            if msg.get("id") == message_id:
                return msg
        time.sleep(1)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Send an AES-256-GCM encrypted ntfy notification")
    parser.add_argument("message", nargs="?", default="Привет! Это зашифрованное сообщение 🔒",
                        help="message text to send (default: a Russian test message)")
    parser.add_argument("-k", "--key", default=DEFAULT_KEY,
                        help=f"shared secret passphrase (default: {DEFAULT_KEY!r}); "
                             "enter the SAME key in the app: Settings -> General -> Encryption key (E2E)")
    parser.add_argument("-t", "--topic", default=DEFAULT_TOPIC, help=f"ntfy topic (default: {DEFAULT_TOPIC})")
    parser.add_argument("-s", "--server", default=DEFAULT_SERVER, help=f"ntfy server (default: {DEFAULT_SERVER})")
    parser.add_argument("--title", default="", help="optional notification title (sent in plaintext)")
    parser.add_argument("--priority", type=int, default=0, choices=range(0, 6), help="priority 1-5 (0 = server default)")
    parser.add_argument("--tags", default="", help="comma-separated tags/emojis, e.g. 'lock,warning'")
    parser.add_argument("--plain", action="store_true", help="send the message unencrypted (tests the 'not encrypted' indicator)")
    parser.add_argument("--verify", action="store_true", help="after publishing, poll the message back and decrypt it")
    args = parser.parse_args()

    if args.plain:
        payload = args.message
        print("Sending UNENCRYPTED message (the app should show it with a 'not encrypted' indicator)")
    else:
        payload = encrypt(args.message, args.key)
        # Local round-trip sanity check before publishing
        assert decrypt(payload, args.key) == args.message, "local encrypt/decrypt round-trip failed"
        print(f"Encrypted with AES-256-GCM, key = SHA-256({args.key!r})")

    print(f"Server : {args.server}")
    print(f"Topic  : {args.topic}")
    print(f"Payload: {payload}")

    result = publish(args.server, args.topic, payload, args.title, args.priority, args.tags)
    print(f"Published, message id: {result.get('id')}")

    if args.verify and not args.plain:
        msg = poll_last(args.server, args.topic, result["id"])
        if msg is None:
            print("VERIFY FAILED: message not found when polling the topic", file=sys.stderr)
            return 1
        decrypted = decrypt(msg["message"], args.key)
        if decrypted != args.message:
            print(f"VERIFY FAILED: decrypted text does not match: {decrypted!r}", file=sys.stderr)
            return 1
        print(f"Verified round-trip via server, decrypted: {decrypted!r}")

    print()
    print(f"Make sure the app subscription uses server {args.server} and topic {args.topic},")
    print(f"and set the encryption key in the app settings to: {args.key}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
