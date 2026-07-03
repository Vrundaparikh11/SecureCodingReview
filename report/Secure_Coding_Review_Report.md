# Secure Coding Review Report

---

## Title Page

**Project Title:** Secure Coding Review — User Management System
**Internship:** CodeAlpha Cyber Security Internship
**Task:** Secure Coding Review
**Prepared By:** [Your Full Name]
**Date:** July 2026

---

## Abstract

This report documents a manual secure coding review conducted on a small,
intentionally vulnerable Python application (`vulnerable_app.py`), a
console-based User Management System. Ten distinct categories of common
security vulnerabilities were deliberately introduced into the
application, then identified through manual source code inspection. For
each vulnerability, this report explains the underlying weakness, its
potential real-world impact, and the specific secure coding fix applied
in the remediated version (`secure_app.py`). The exercise demonstrates
practical application of the OWASP secure coding principles — including
input validation, parameterized queries, secure secrets management,
proper error handling, and audit logging — to a realistic, beginner-level
codebase.

---

## Introduction

Secure coding review is one of the most effective ways to catch security
flaws before an application ever reaches production. Unlike automated
scanning tools, manual review allows a reviewer to understand the intent
of the code and reason about how an attacker might misuse it. This
project simulates that process on a small scale: a fictional company's
internal user management tool is reviewed line by line, its
vulnerabilities cataloged, and each one repaired.

The chosen application is intentionally simple — a console program backed
by a SQLite database — so that the focus stays on the security concepts
rather than on complex application logic. This makes the exercise
suitable both as an internship deliverable and as a teaching resource for
other students learning secure coding.

---

## Objective

To review a small Python application, identify common security
vulnerabilities through manual inspection, explain the impact of each
vulnerability, and implement secure, well-documented fixes that preserve
the application's original functionality.

---

## Tools Used

| Tool / Technology | Purpose |
|---------------------|-----------|
| Python 3.11+ | Application language |
| SQLite (`sqlite3`) | Application database |
| Manual code review | Primary vulnerability discovery method |
| `hashlib`, `secrets` | Secure hashing and random-value generation |
| `logging` | Security event audit trail |
| Text editor / IDE | Line-by-line source inspection |

---

## Review Methodology

The review followed a structured, line-by-line manual process:

1. **Read the application end to end** to understand intended
   functionality (registration, login, search, notes, admin actions).
2. **Trace every source of user input** (`input()` calls, function
   parameters) to see where it flows and whether it is validated.
3. **Trace every database query** to check whether it uses string
   concatenation/formatting or safe parameterization.
4. **Check secrets handling** — how passwords, admin credentials, and
   tokens are generated, stored, and compared.
5. **Check error handling** — what information is shown to the user when
   something fails.
6. **Check access control** — whether sensitive functions verify who is
   calling them and what role they hold.
7. **Check for logging** — whether security-relevant events are
   recorded anywhere.
8. **Document each finding** with a description, impact, and fix,
   then implement the fix in a parallel secure file.

This mirrors a simplified version of the OWASP Code Review Guide
approach: understanding data flow, then systematically checking each
class of common weakness (OWASP Top 10-style categories) against it.

---

## Detailed Vulnerability Analysis

### 1. Hardcoded Password
**Location:** `ADMIN_PASSWORD = "Admin123!"`
**Description:** The administrator password is written directly into the
source code as plain text.
**Impact:** Anyone with access to the source code — including a public
GitHub repository, a former employee, or a decompiled build — can read
the admin password directly. Hardcoded secrets are one of the most common
causes of real-world credential leaks.
**Fix:** The secure version reads admin configuration from environment
variables (`os.environ.get(...)`), which are supplied outside the source
code and can be safely excluded from version control.

### 2. Weak Password Storage (Plain Text)
**Location:** `register_user()` stores `password` directly.
**Description:** User passwords are saved to the database exactly as
typed, with no transformation at all.
**Impact:** If the database file is stolen, copied, or exposed (e.g. an
accidental public backup), every user's real password is immediately
visible, and because people frequently reuse passwords, this can lead to
account takeover on other, unrelated services.
**Fix:** The secure version generates a random salt per user and stores
`SHA-256(salt + password)` instead of the password itself, using the
`hashlib` module. Even a stolen database cannot be reversed back into
usable passwords.

### 3. Poor Input Validation
**Location:** `register_user()` accepts any string, including empty
values.
**Description:** No checks exist on username length, allowed characters,
or password strength.
**Impact:** Empty or malformed usernames can corrupt application logic,
create confusing duplicate-looking accounts, or be used to craft
usernames that interfere with the (also vulnerable) SQL queries.
**Fix:** `validate_username()` and `validate_password()` enforce length
limits and character restrictions using regular expressions before any
data is used.

### 4. SQL Injection
**Location:** `login()`, `search_user()`, and `delete_user()` build SQL
strings using f-strings.
**Description:** User-supplied text is inserted directly into the SQL
query text. An attacker can submit a username such as `' OR '1'='1` to
alter the query's logic.
**Impact:** This is one of the most severe and well-known web application
vulnerabilities. It can allow authentication bypass, unauthorized data
access, data modification, or full database compromise.
**Fix:** Every query in the secure version uses parameterized queries
with `?` placeholders, so user input is always treated strictly as data,
never as executable SQL.

### 5. Unsafe File Handling
**Location:** `save_user_note()` builds a file path by directly
concatenating a user-supplied filename.
**Description:** No validation is performed on the filename, allowing
values like `../../etc/passwd` (path traversal).
**Impact:** An attacker could write or overwrite files outside the
intended notes folder, potentially damaging the system or planting
malicious files.
**Fix:** `_safe_notes_path()` restricts filenames to a safe character
set, appends a fixed extension, and verifies the resolved absolute path
stays inside the intended folder before any file operation occurs.

### 6. Excessive Exception Disclosure
**Location:** `get_user_note()` prints the raw exception object to the
user.
**Description:** Any error — file not found, permission denied, or
something unexpected — is displayed with its full technical detail.
**Impact:** Detailed error messages can reveal file system structure,
library versions, or other internal details that help an attacker map
out the system for further attacks.
**Fix:** The secure version catches specific expected exceptions, shows
the user a short, generic message, and logs the full technical detail
privately to `security.log`.

### 7. Insecure Random Number Generation
**Location:** `generate_reset_token()` uses `random.randint()`.
**Description:** Python's `random` module is a general-purpose
pseudo-random generator, not designed to resist prediction.
**Impact:** An attacker who can observe patterns or knows the generator's
internal state could predict future "random" reset tokens, potentially
hijacking an account's password reset flow.
**Fix:** The secure version uses `secrets.token_hex()`, part of Python's
standard library specifically built for cryptographically secure,
unpredictable values.

### 8. Missing Authentication Checks
**Location:** `view_all_users()` returns all user data with no check on
who is calling it.
**Description:** There is no verification that the caller is logged in,
let alone that they hold an admin role.
**Impact:** Any part of the code — or a slightly modified copy of the
program — can dump every username, password, and role with no
restriction, a severe confidentiality breach.
**Fix:** The secure version requires a `current_user` object representing
a verified, logged-in session and checks that its role is `"admin"`
before returning any data; unauthorized attempts are logged.

### 9. Lack of Logging
**Location:** The entire vulnerable application has no logging of
security-relevant events.
**Description:** Login attempts, failures, admin actions, and errors are
never recorded anywhere durable.
**Impact:** Without logs, there is no way to investigate a suspected
breach, detect brute-force login attempts, or prove what happened after
an incident — a serious gap in incident response readiness.
**Fix:** The secure version configures Python's `logging` module to write
timestamped entries for registrations, logins (success and failure),
admin actions, unauthorized access attempts, and errors to
`security.log`.

### 10. Missing Parameter Validation
**Location:** `delete_user(user_id)` uses `user_id` with no type or
existence check.
**Description:** The function assumes `user_id` is always a valid,
well-formed integer belonging to an existing user.
**Impact:** Passing unexpected input (non-numeric text, for example)
could cause crashes or, combined with the SQL injection flaw in the same
function, be used to manipulate the query.
**Fix:** The secure version explicitly converts and validates `user_id`
with `int()` inside a `try/except`, rejects invalid input with a clear
message, and reports whether a matching row was actually deleted.

---

## Risk Assessment

| # | Vulnerability | Likelihood | Impact | Overall Risk |
|---|-----------------|------------|--------|----------------|
| 1 | Hardcoded password | High | High | **Critical** |
| 2 | Plain-text password storage | High | High | **Critical** |
| 3 | Poor input validation | High | Medium | **High** |
| 4 | SQL Injection | High | High | **Critical** |
| 5 | Unsafe file handling | Medium | High | **High** |
| 6 | Excessive exception disclosure | Medium | Medium | **Medium** |
| 7 | Insecure random generation | Medium | Medium | **Medium** |
| 8 | Missing authentication checks | High | High | **Critical** |
| 9 | Lack of logging | High | Medium | **High** |
| 10 | Missing parameter validation | Medium | Medium | **Medium** |

*Risk = combination of how easy the flaw is to exploit (likelihood) and
how much damage a successful exploit could cause (impact).*

---

## Secure Coding Recommendations

1. Never store secrets (passwords, API keys, admin credentials) directly
   in source code — use environment variables or a dedicated secrets
   manager.
2. Always hash passwords with a salt; prefer a purpose-built algorithm
   (bcrypt/argon2) over plain hashlib in production systems.
3. Always use parameterized queries — never build SQL with string
   formatting or concatenation.
4. Validate and sanitize every piece of user input at the point it
   enters the system, not just where it is later used.
5. Treat all file paths derived from user input as untrusted; confine
   file operations to a known-safe directory.
6. Show users generic, non-technical error messages; log full technical
   detail privately for developers/security teams only.
7. Use the `secrets` module (not `random`) for anything security-related.
8. Enforce both authentication (who are you?) and authorization (are you
   allowed to do this?) on every sensitive operation.
9. Log security-relevant events with timestamps to support auditing and
   incident response.
10. Validate the type, range, and existence of every parameter before
    acting on it, especially IDs used in database operations.

---

## Before vs After Comparison

| Vulnerability | Before (`vulnerable_app.py`) | After (`secure_app.py`) |
|-----------------|---------------------------------|-----------------------------|
| Admin password | Hardcoded in source | Loaded from environment variable |
| Password storage | Plain text | Salted SHA-256 hash |
| Input validation | None | Regex + length checks on all inputs |
| SQL queries | f-string concatenation | Parameterized `?` queries |
| File handling | Raw path concatenation | Sanitized filename + path confinement |
| Error handling | Raw exception shown to user | Generic message + private logging |
| Randomness | `random` module | `secrets` module |
| Admin access | No checks at all | Login + role check enforced |
| Logging | None | Full audit trail via `logging` module |
| Parameter validation | None | Explicit type/range checks |

---

## Conclusion

This review demonstrates that many of the most damaging and common
application vulnerabilities — including SQL injection, plaintext
password storage, and missing access control — are also among the
easiest to introduce accidentally when developers are unaware of secure
coding practices. By manually reviewing a small, realistic codebase and
implementing targeted fixes for each weakness, this project reinforces
both the *why* and the *how* of secure coding: understanding the risk
behind each flaw is just as important as knowing the technical fix.
The resulting `secure_app.py` preserves 100% of the original
functionality while closing every identified vulnerability, showing that
security and usability are not mutually exclusive.

---

## References

- OWASP Foundation. *OWASP Top Ten.* https://owasp.org/www-project-top-ten/
- OWASP Foundation. *OWASP Code Review Guide.* https://owasp.org/www-project-code-review-guide/
- OWASP Foundation. *Password Storage Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Foundation. *SQL Injection Prevention Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- Python Software Foundation. *`secrets` — Generate secure random numbers.* https://docs.python.org/3/library/secrets.html
- Python Software Foundation. *`logging` — Logging facility for Python.* https://docs.python.org/3/library/logging.html
- Python Software Foundation. *`sqlite3` — DB-API 2.0 interface for SQLite databases.* https://docs.python.org/3/library/sqlite3.html
