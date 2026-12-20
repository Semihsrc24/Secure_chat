# Firebase setup for Secure Chat

The client uses Firebase Authentication for accounts and Realtime Database for profiles and chat history. Use a separate development project and test accounts. The current prototype uses the Admin SDK on the machine running the client. Keep that environment private and never distribute service account credentials with the app.

## Configure a development project

1. Create a project in the [Firebase console](https://console.firebase.google.com/). Analytics is optional.
2. Enable email and password sign-in under Authentication.
3. Create a **Realtime Database**, choose a region and copy its full URL. Keep access restricted. A Firestore database uses a different API.
4. In the project's service account settings, obtain a private key for the development environment. Store the JSON file outside the repository.
5. Get the project's Web API key from the general project settings. The sign-in request uses this key.

## Connect the client

Install the packages from [requirements.txt](requirements.txt) as described in the [quick start](README.md#run-locally). Copy [.env.example](.env.example) to `.env` in the project root if you have not configured it yet.

```powershell
if (-not (Test-Path -LiteralPath .env)) {
    Copy-Item -LiteralPath .env.example -Destination .env
}
```

Replace the example values with settings from the same Firebase project.

```dotenv
FIREBASE_CREDENTIALS_PATH=C:/private/secure-chat/serviceAccountKey.json
FIREBASE_DATABASE_URL=https://your-project-default-rtdb.firebaseio.com
FIREBASE_WEB_API_KEY=your-web-api-key
```

[firebase_config.py](firebase_config.py) reads the local file at startup. Variables already set in the process take precedence. The default credentials filename is `serviceAccountKey.json`. Restart the client after changing the configuration.

## Verify a conversation

Start the [server and client](README.md#run-locally). Sign in with two development accounts so both clients can register their public keys. Send a short private message, reopen the conversation and check the following paths.

| Database path | Expected contents |
| --- | --- |
| `users/{uid}` | Profile fields such as username, email, status, tag and public key |
| `messages/{chat_id}/{message_id}` | Sender, receiver, timestamp, read status and the encrypted message payload in `text` |

The chat ID joins the two sorted user IDs with a hyphen. The [encryption guide](E2E_ENCRYPTION.md) describes the stored format.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Demo mode at startup | Confirm that `firebase-admin` is installed, the credentials file exists and the database URL is set. |
| Invalid Web API key or failed login | Check the project, sign-in provider and any environment variables overriding `.env`. |
| Database connection fails | Copy the exact Realtime Database URL, including the region when present. Verify that the service account has access. |
| A message is missing | Check the client logs, the recipient's registered key and database connectivity. Socket delivery and database storage are separate steps. |

Before distributing a client, move privileged database operations to a trusted backend and restrict conversation access to the participants.
