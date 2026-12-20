# Private message encryption

Secure Chat uses RSA-2048 with OAEP for private messages. Both OAEP and its MGF1 mask generation function use SHA-256. The client creates different payloads for live delivery and conversation history.

## From sign-in to delivery

1. **Sign-in.** [E2EEncryption](e2e_encryption.py) loads the user's local key pair or generates one. The default directory is `keys/`. Files use the names `{user_id}_private.pem` and `{user_id}_public.pem`.
2. **Key lookup.** The client publishes the public PEM in the user's Firebase profile. It checks the recipient's cached key before reading `users/{uid}/public_key`.
3. **Live delivery.** The sender encodes the message as UTF-8 and encrypts it with the recipient's public key. The socket payload uses `e2e:v1:` followed by the Base64-encoded ciphertext.
4. **History.** The client encrypts a copy for each participant so both can read their own conversation history. It encodes the two ciphertexts and user IDs in a `dbenc:v1:` envelope for Firebase.
5. **Display.** The receiving client selects the appropriate encrypted copy and decrypts it with the local private key.

For example, when Alice writes to Bob, Bob's public key protects the live message. Alice's copy of the stored message lets her reopen the conversation without Bob's private key.

## Try the module locally

This example creates temporary keys for two test users. It does not connect to Firebase.

```python
from tempfile import TemporaryDirectory
from e2e_encryption import E2EEncryption

with TemporaryDirectory() as directory:
    alice = E2EEncryption("alice", keys_dir=directory)
    bob = E2EEncryption("bob", keys_dir=directory)
    alice.cache_public_key("bob", bob.get_public_key_pem())
    recipient = alice.get_cached_public_key("bob")
    encrypted = alice.encrypt_message("Hello, Bob!", recipient)
    assert bob.decrypt_message(encrypted) == "Hello, Bob!"
```

## Client integration

| Method in [secure_chat.py](secure_chat.py) | Role |
| --- | --- |
| `_fetch_recipient_public_key` | Reads a profile and caches the public key. |
| `_encrypt_message_e2e` | Prepares a message for the recipient. |
| `_build_encrypted_storage_text` | Builds the sender and recipient copies. The send path stops if it cannot prepare an encrypted storage payload. |
| `_decrypt_message_e2e` | Recognizes the versioned live message format and decrypts it for display. |

See the [Firebase setup guide](FIREBASE_SETUP.md) for the profile and conversation paths. Firebase also stores sender and recipient IDs, timestamps and read status. These fields remain visible outside the encrypted message body.

## Key handling and limitations

The prototype writes private keys to local PEM files without a passphrase. Keep them out of source control and restrict access to the directory. Losing the original key can make older messages unreadable. Signing in on another machine does not automatically transfer local keys.

Before production use, plan protected key storage, authenticated public key verification, recovery and rotation. Preserve access to previous keys when migrating stored conversations. Audit key events without recording private keys or message text.

The implementation covers one-to-one messages. Forward secrecy, authenticated multi-device synchronization and group encryption remain future work. The code does not currently read `E2E_ENABLED`, `E2E_KEYS_DIR` or `E2E_KEY_SIZE` from the environment.

## Further reading

- [RSA operations in the cryptography library](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/)
- [OAEP overview](https://en.wikipedia.org/wiki/Optimal_asymmetric_encryption_padding)
- [Signal protocol specifications](https://signal.org/docs/)
