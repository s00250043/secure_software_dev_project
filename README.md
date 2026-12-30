# Rollbook

Rollbook is a local student account portal. Register a username and contact address, sign in to view your own record, and sign out. The project revises the five routes of [Majok-Bol’s Flask authentication exercise at commit 65f2d9f](https://github.com/Majok-Bol/flask-auth-basics/tree/65f2d9fafbf7066a8b4adad0bf89368d55737888). The original licence is in `LICENSE`.

## Run on Windows

Use Python 3.12 and open PowerShell in this folder. These commands create an isolated environment and start the local HTTPS service.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py serve
```

At the first prompt, choose a long, unique **operator passphrase** and confirm it. Keep it in a password manager. It unlocks the database on later starts. The default database is `%LOCALAPPDATA%\Rollbook\accounts.sqlite3`, outside the coursework folder. Losing the passphrase makes the encrypted profiles unrecoverable.

Open **https://127.0.0.1:5443/**. The default local certificate is temporary and self-signed, so the browser will show a certificate warning. For a trusted HTTPS session, supply a certificate for 127.0.0.1 or localhost issued by a CA your browser trusts, with its matching PEM key.

```powershell
.\.venv\Scripts\python.exe app.py serve --cert C:\certs\localhost.pem --key C:\certs\localhost-key.pem
```

Register a **separate student account** using a fictional address such as `rowan@example.edu`. Choose a username with 3–32 supported characters and a passphrase with 15–128 characters. Use the same username and passphrase to sign in. The dashboard displays that account’s record. After signing out, reopening the dashboard returns you to sign-in. Stop the server with Ctrl+C.

## Assessment materials

| File | Contents |
| --- | --- |
| [Threat model](assessment/Threat%20Model%20%28revised%29.docx) | Actors, boundaries, data-flow diagram, ten STRIDE findings, controls, evidence and residual risks |
| [Project report and change log](assessment/Project%20Report%20and%20Change%20Log%20%28revised%29.docx) | Before/after source excerpts, file inventory, PII encryption, additional controls, references and marking checklist |
| [Editable Microsoft model](assessment/Rollbook.tm7) | Online request path and ten reviewed threat instances |
| [Browser-readable model report](assessment/Threat%20Modeling%20Report.html) | The same reviewed findings, grouped by data flow |

The cover fields for student name, number, submission date and declaration are for the student to complete.

## Verify the release and tests

The expected SHA-256 fingerprint of the Ed25519 public key is also printed in the project report. For independent verification, obtain the fingerprint and verifier through a trusted channel. Run these commands before editing a release copy.

```powershell
.\.venv\Scripts\python.exe verify_release.py 84914c0964bd2e0ac7dba61513cb183057d3f821e2e7b4c90b421e64d101d093
.\.venv\Scripts\python.exe -m unittest -v
```

The signature covers the 13 files listed in `release.sha256`. It authenticates those bytes under the project release key. It does not certify a publisher’s legal identity, check additional files, or verify downloaded packages. Tests use disposable databases and synthetic records. For the static-analysis check used in the report, install `bandit==1.9.4` in a verification environment and run:

```powershell
.\.venv\Scripts\python.exe -m bandit app.py storage.py verify_release.py
```

## Audit, backup and import

```powershell
.\.venv\Scripts\python.exe app.py audit
.\.venv\Scripts\python.exe app.py --data "$env:LOCALAPPDATA\RollbookImport" import-legacy C:\records\legacy.sqlite3
.\.venv\Scripts\python.exe app.py --data "$env:LOCALAPPDATA\RollbookImport" serve
```

The audit command shows the 50 newest events from a 2,000-event history. Rows include a UTC timestamp, an event name and, where known, a random account ID. The operator unlocks the same database used by the server.

For migration, stop the original application. Use a protected copy of its SQLite database containing `Users(id, username, email, password)`. Import into an empty Rollbook database. A duplicate or invalid record aborts the whole batch and identifies the original row number. Resolve legacy data issues with the account owner, including a new passphrase where necessary, then retry. The import leaves the original plaintext source intact. Retire that source and old backups under the operator’s retention policy. The revised application has its own random account identifiers.

For a consistent backup, stop Rollbook first, copy the database to protected storage and keep the operator passphrase separately. Restore the copy to a separate `--data` directory and unlock it with the original passphrase. The local service is intended for a single workstation. The threat model records the remaining risks from host compromise, database write access, passphrase loss and resource exhaustion.



