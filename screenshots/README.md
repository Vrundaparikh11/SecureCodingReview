# Screenshots

This folder is a placeholder. When you run the project yourself, capture
the following screenshots and save them here using these exact filenames
so they line up with the references in the main README:

| Filename                          | What to capture                                                            |
|------------------------------------|------------------------------------------------------------------------------|
| `01_vulnerable_sql_injection.png`  | Running `vulnerable_app.py`, logging in with `' OR '1'='1` to bypass auth   |
| `02_vulnerable_plaintext_db.png`   | Opening `vulnerable_users.db` in a DB browser showing plain-text passwords |
| `03_vulnerable_exception_leak.png` | Triggering the file-read error and seeing the raw exception printed        |
| `04_secure_registration.png`       | Successful registration in `secure_app.py` with input validation messages  |
| `05_secure_login_hashed_db.png`    | Opening `secure_users.db` showing hashed passwords instead of plain text   |
| `06_secure_sql_injection_blocked.png` | Attempting the same SQL injection string against `secure_app.py` and failing |
| `07_secure_admin_access_denied.png`| A non-admin user being denied access to "view all users"                   |
| `08_security_log_output.png`       | Contents of `security.log` showing timestamped login/audit events          |

Tip: use your OS screenshot tool (Win+Shift+S on Windows, Cmd+Shift+4 on
macOS) while running each script in a terminal.
