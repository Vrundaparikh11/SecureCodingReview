# CodeAlpha Secure Coding Review

A hands-on cybersecurity project completed as part of the **CodeAlpha Cyber
Security Internship**. This project takes a small, realistic Python
application, deliberately riddled with common security vulnerabilities,
performs a manual security code review on it, and then rebuilds it as a
secure application using industry-standard secure coding practices.

---

## 📌 Project Overview

The project centers on a simple **User Management System** — a console
application that lets people register, log in, search for other users,
save personal notes, and lets an admin view/delete users. It is small
enough to fully understand in one sitting, but realistic enough to contain
the same category of bugs found in real-world breaches (SQL injection,
plaintext password storage, path traversal, and more).

Two versions of the app are provided side by side:

- **`vulnerable_app.py`** — intentionally insecure, for review practice
- **`secure_app.py`** — the same features, fully remediated

---

## 🎯 Objective

Review a small Python application to identify common security
vulnerabilities, explain why each one is dangerous, and implement secure
fixes that follow secure coding best practices — without changing the
application's functionality.

---

## ✨ Features

- User registration and login
- User search
- Per-user personal notes saved to disk
- Admin-only "view all users" and "delete user" functions
- Password reset token generation
- SQLite-backed persistent storage
- (Secure version) Full audit logging of security-relevant events

---

## 🗂️ Folder Structure

```
CodeAlpha_SecureCodingReview/
│
├── vulnerable_app.py                        # Intentionally insecure app
├── secure_app.py                             # Fixed, secure app
├── README.md                                 # This file
├── requirements.txt                          # Dependencies (stdlib only)
├── LICENSE                                    # MIT License
├── screenshots/                               # Evidence screenshots
│   └── README.md                              # What to capture & how
└── report/
    └── Secure_Coding_Review_Report.md         # Full formal write-up
```

---

## 🛠️ Technologies Used

| Technology            | Purpose                                             |
|------------------------|------------------------------------------------------|
| Python 3.11+           | Core language                                        |
| SQLite (`sqlite3`)     | Lightweight embedded database                        |
| `hashlib`               | Password hashing (secure version)                    |
| `secrets`                | Secure random tokens & safe comparisons              |
| `logging`                | Security event / audit logging                       |
| `re`, `os`               | Input validation and safe file-path handling          |

No third-party frameworks (no Flask/Django) and no external packages are
required — this keeps the project approachable for beginners and easy to
grade or run in any environment with Python 3.11+.

---

## 🐞 Vulnerabilities Identified (in `vulnerable_app.py`)

| # | Vulnerability | Where |
|---|----------------|--------|
| 1 | Hardcoded password | `ADMIN_PASSWORD` constant |
| 2 | Weak password storage (plain text) | `register_user()` |
| 3 | Poor input validation | `register_user()` |
| 4 | SQL Injection | `login()`, `search_user()`, `delete_user()` |
| 5 | Unsafe file handling (path traversal) | `save_user_note()` |
| 6 | Excessive exception disclosure | `get_user_note()` |
| 7 | Insecure random number generation | `generate_reset_token()` |
| 8 | Missing authentication checks | `view_all_users()` |
| 9 | Lack of logging | entire application |
| 10 | Missing parameter validation | `delete_user()` |

Full explanations of *why* each one is dangerous are in
[`report/Secure_Coding_Review_Report.md`](report/Secure_Coding_Review_Report.md).

---

## 🔒 Security Improvements (in `secure_app.py`)

- **Secrets management:** admin credentials read from environment
  variables instead of being hardcoded
- **Password hashing:** every password is salted and hashed with SHA-256
  before storage; plaintext passwords are never saved
- **Input validation:** usernames, passwords, note text, and IDs are all
  validated before use
- **Parameterized SQL queries:** all database queries use `?`
  placeholders, eliminating SQL injection
- **Safe file handling:** filenames are restricted to a safe character
  set and resolved paths are checked to stay inside the intended folder,
  preventing path traversal
- **Controlled exception handling:** users see safe, generic error
  messages; full technical detail goes only to the log file
- **Cryptographically secure randomness:** the `secrets` module replaces
  `random` for reset tokens
- **Authentication & authorization:** every sensitive action requires a
  logged-in user, and admin-only actions check the user's role
- **Logging:** every login attempt, registration, admin action, and error
  is written to `security.log` with a timestamp

---

## ⚙️ Installation

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/CodeAlpha_SecureCodingReview.git
cd CodeAlpha_SecureCodingReview

# 2. (Optional) create a virtual environment
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 3. No external packages are required (standard library only)
pip install -r requirements.txt   # confirms nothing extra is needed
```

---

## ▶️ Running the Project

**Run the vulnerable version (for review/demo purposes only):**

```bash
python3 vulnerable_app.py
```

**Run the secure version:**

```bash
python3 secure_app.py
```

Both apps present the same simple numbered menu. Try registering a user,
logging in, searching, saving a note, and (in the vulnerable version)
attempting a SQL injection login using a username like:

```
' OR '1'='1
```

— this works against `vulnerable_app.py` and is correctly blocked by
`secure_app.py`.

To run the optional admin/reset-password environment variable in the
secure version:

```bash
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD_HASH=<a sha256 hash you generate yourself>
python3 secure_app.py
```

---

## 🔁 Comparison: Vulnerable vs Secure

| Aspect | `vulnerable_app.py` | `secure_app.py` |
|--------|----------------------|-------------------|
| Admin password | Hardcoded string in source | Read from environment variable |
| Password storage | Plain text | Salted SHA-256 hash |
| SQL queries | Built with f-strings | Parameterized (`?`) queries |
| File paths | Raw user input, no checks | Validated + confined to a safe folder |
| Errors shown to user | Full exception text | Generic safe message |
| Random tokens | `random` module | `secrets` module |
| Admin functions | Callable by anyone | Require login + admin role |
| Security logging | None | Full audit trail in `security.log` |
| Input validation | Minimal / none | Enforced on every entry point |

---

## 📚 Learning Outcomes

- Practiced identifying vulnerabilities through **manual code review**
  rather than relying only on automated scanners
- Learned why parameterized queries fully eliminate SQL injection
- Understood the difference between encoding, hashing, and encryption in
  the context of password storage
- Learned the real risk of using `random` vs `secrets` for
  security-sensitive values
- Practiced writing safe error-handling that balances usability with
  not leaking system internals
- Understood how missing authorization checks alone (not just missing
  authentication) can expose sensitive data
- Learned to design an audit-logging strategy for a small application

---

## 🚀 Future Improvements

- Replace `hashlib` + manual salting with `bcrypt` or `argon2` for
  stronger, purpose-built password hashing
- Add rate limiting / account lockout after repeated failed logins
- Add multi-factor authentication (MFA) for admin accounts
- Add automated security testing (e.g. `bandit` static analysis) to CI
- Encrypt the SQLite database file at rest
- Add unit tests for both the vulnerable and secure implementations
- Add a `.env.example` file and `python-dotenv` support for local dev

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

## 🙋 About

Built for the **CodeAlpha Cyber Security Internship** — Secure Coding
Review task. This project is for educational purposes only; the
vulnerable code should never be used in a production system.
