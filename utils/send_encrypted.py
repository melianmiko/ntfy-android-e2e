#!/usr/bin/env python3
"""
Send an end-to-end encrypted notification to an ntfy topic.

Encryption scheme (must match the modified ntfy Android app):
  - AES-256-GCM
  - AES key = SHA-256(passphrase entered in the app settings)
  - encrypted field payload = base64( nonce(12 bytes) || ciphertext || GCM tag(16 bytes) )

Encrypted fields: message, title, click URL, and actions[].label / actions[].url.
Other fields (priority, tags, action type, etc.) are sent in plaintext.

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

DEFAULT_SERVER = "https://ntfy.sh"
DEFAULT_TOPIC = "im07861fqSgjAUR0nIQWhg2aB"
DEFAULT_KEY = "ntfy-e2e-test-key"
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


def encrypt_optional(value: str | None, passphrase: str, plain: bool) -> str | None:
    if plain or not value:
        return value
    return encrypt(value, passphrase)


def decrypt_optional(value: str | None, passphrase: str) -> str | None:
    if not value:
        return value
    return decrypt(value, passphrase)


def process_action_fields(raw_actions: str, transform) -> str:
    """Applies transform(value, label_or_url) to non-empty label and url fields."""
    actions = json.loads(raw_actions)
    if not isinstance(actions, list):
        raise ValueError("--actions must be a JSON array")
    processed = []
    for action in actions:
        if isinstance(action, dict):
            action = dict(action)
            if isinstance(action.get("label"), str) and action["label"]:
                action["label"] = transform(action["label"], "label")
            if isinstance(action.get("url"), str) and action["url"]:
                action["url"] = transform(action["url"], "url")
        processed.append(action)
    return json.dumps(processed, ensure_ascii=False, separators=(",", ":"))


def encrypt_actions(raw_actions: str, passphrase: str, plain: bool) -> str:
    if not raw_actions or plain:
        return raw_actions
    return process_action_fields(raw_actions, lambda value, _field: encrypt(value, passphrase))


def decrypt_actions(raw_actions, passphrase: str) -> list | None:
    if not raw_actions:
        return None
    actions = raw_actions
    if isinstance(raw_actions, str):
        actions = json.loads(raw_actions)
    if not isinstance(actions, list):
        raise ValueError("actions in message is not a JSON array")
    decrypted = []
    for action in actions:
        if isinstance(action, dict):
            action = dict(action)
            if isinstance(action.get("label"), str):
                action["label"] = decrypt_optional(action["label"], passphrase)
            if isinstance(action.get("url"), str):
                action["url"] = decrypt_optional(action["url"], passphrase)
        decrypted.append(action)
    return decrypted


def publish(server: str, topic: str, message: str, title: str, click: str, actions: str,
            priority: int, tags: str) -> dict:
    params = {}
    if title:
        params["title"] = title
    if click:
        params["click"] = click
    if actions:
        params["actions"] = actions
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
    parser.add_argument("--title", default="", help="optional notification title (encrypted with the key)")
    parser.add_argument("--click", default="", help="optional click URL (encrypted with the key)")
    parser.add_argument("--actions", default="",
                        help="optional actions JSON array; label and url are encrypted")
    parser.add_argument("--priority", type=int, default=0, choices=range(0, 6), help="priority 1-5 (0 = server default)")
    parser.add_argument("--tags", default="", help="comma-separated tags/emojis, e.g. 'lock,warning'")
    parser.add_argument("--plain", action="store_true", help="send all fields unencrypted (tests the 'not encrypted' indicator)")
    parser.add_argument("--verify", action="store_true", help="after publishing, poll the message back and decrypt it")
    args = parser.parse_args()

    if args.plain:
        payload = args.message
        title_to_send = args.title
        click_to_send = args.click
        actions_to_send = args.actions
        print("Sending UNENCRYPTED message (the app should show it with a 'not encrypted' indicator)")
    else:
        payload = encrypt(args.message, args.key)
        title_to_send = encrypt_optional(args.title, args.key, plain=False) or ""
        click_to_send = encrypt_optional(args.click, args.key, plain=False) or ""
        try:
            actions_to_send = encrypt_actions(args.actions, args.key, plain=False)
        except (ValueError, json.JSONDecodeError) as e:
            print(f"Invalid --actions JSON: {e}", file=sys.stderr)
            return 2
        # Local round-trip sanity check before publishing
        assert decrypt(payload, args.key) == args.message, "local encrypt/decrypt round-trip failed"
        print(f"Encrypted with AES-256-GCM, key = SHA-256({args.key!r})")

    print(f"Server : {args.server}")
    print(f"Topic  : {args.topic}")
    print(f"Payload: {payload}")

    result = publish(args.server, args.topic, payload, title_to_send, click_to_send, actions_to_send,
                     args.priority, args.tags)
    print(f"Published, message id: {result.get('id')}")

    if args.verify:
        msg = poll_last(args.server, args.topic, result["id"])
        if msg is None:
            print("VERIFY FAILED: message not found when polling the topic", file=sys.stderr)
            return 1
        if args.plain:
            decrypted = msg.get("message", "")
            decrypted_title = msg.get("title") or ""
            decrypted_click = msg.get("click") or ""
            decrypted_actions = msg.get("actions")
        else:
            try:
                decrypted = decrypt(msg["message"], args.key)
                decrypted_title = decrypt_optional(msg.get("title"), args.key) or ""
                decrypted_click = decrypt_optional(msg.get("click"), args.key) or ""
                decrypted_actions = decrypt_actions(msg.get("actions"), args.key)
            except Exception as e:
                print(f"VERIFY FAILED: unable to decrypt polled message: {e}", file=sys.stderr)
                return 1
        if decrypted != args.message:
            print(f"VERIFY FAILED: decrypted text does not match: {decrypted!r}", file=sys.stderr)
            return 1
        if decrypted_title != args.title:
            print(f"VERIFY FAILED: decrypted title does not match: {decrypted_title!r}", file=sys.stderr)
            return 1
        if decrypted_click != args.click:
            print(f"VERIFY FAILED: decrypted click URL does not match: {decrypted_click!r}", file=sys.stderr)
            return 1
        expected_actions = json.loads(args.actions) if args.actions else None
        if expected_actions is not None and decrypted_actions != expected_actions:
            print(f"VERIFY FAILED: decrypted actions do not match: {decrypted_actions!r}", file=sys.stderr)
            return 1
        print(f"Verified round-trip via server, decrypted: {decrypted!r}")
        if decrypted_title:
            print(f"Verified title: {decrypted_title!r}")
        if decrypted_click:
            print(f"Verified click URL: {decrypted_click!r}")
        if decrypted_actions is not None:
            print(f"Verified actions: {decrypted_actions!r}")

    print()
    print(f"Make sure the app subscription uses server {args.server} and topic {args.topic},")
    print(f"and set the encryption key in the app settings to: {args.key}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
