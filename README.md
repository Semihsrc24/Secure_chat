# Secure Chat

Secure Chat is a desktop messaging project built with Python and PySide6. A multithreaded TCP server routes messages, counts alerts and temporarily blocks clients that flood the chat or repeat messages. The desktop client encrypts private message content and can store message history in Firebase Realtime Database.

## Run locally

From the project root, create a virtual environment in PowerShell and install the pinned dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

For a local test, start the server with tunneling disabled.

```powershell
$env:USE_PYNGROK = "0"
.\.venv\Scripts\python.exe server.py
```

In a second PowerShell window, open the same directory and start the client. Setting the host and port explicitly overrides the saved socket endpoint.

```powershell
$env:CHAT_SOCKET_HOST = "127.0.0.1"
$env:CHAT_SOCKET_PORT = "5555"
.\.venv\Scripts\python.exe secure_chat.py
```

The Firebase helper falls back to demo mode if the service account or database URL is missing. For accounts and persistent conversations, follow the [Firebase setup guide](FIREBASE_SETUP.md). For a remote connection, set the two client variables to the server's reachable host and TCP port.

## What to explore

| Component | Responsibility |
| --- | --- |
| [Server](server.py) | TCP connections, message routing, abuse detection, monitoring and optional ngrok support |
| [Desktop client](secure_chat.py) | Sign-in, contact lookup, conversations and message delivery |
| [Encryption module](e2e_encryption.py) | RSA key pairs, public key cache and private message encryption |
| [Firebase helper](firebase_config.py) | Profiles, authentication and stored messages |
| [Admin client](admin_client.py) | Server monitoring and administration |

The server handles commands such as `/list`, `/nick <name>`, `/stats` and `/quit`. The [encryption guide](E2E_ENCRYPTION.md) explains how the TCP payload differs from the stored message and what metadata remains visible.

If the GUI reports a NumPy or PySide6 import error, run both the installer and the client with the same `.venv` interpreter shown above. Keep local keys, service credentials and `.env` out of version control.
