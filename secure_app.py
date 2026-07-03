"""
secure_app.py
--------------
CodeAlpha Cyber Security Internship - Secure Coding Review Project

This is the SECURE version of vulnerable_app.py. It provides the exact
same features (register, login, search, notes, admin view, delete,
reset token) but every vulnerability has been fixed using standard
secure coding practices. Each fix is explained in a comment directly
above the code that implements it, and is labelled "FIX" so it can be
matched against the corresponding "VULNERABILITY" in vulnerable_app.py.
"""

import sqlite3
import os
import re
import hashlib
import secrets          # FIX for VULNERABILITY 7: cryptographically secure
import logging

# ---------------------------------------------------------------------------
# FIX for VULNERABILITY 1 (Hardcoded password)
# The admin password is no longer written in the source code. It is read
# from an environment variable instead, with a safe fallback message if
# it hasn't been configured. In real deployments this would be set by the
# operating system, a secrets manager, or a .env file that is excluded
# from version control (see .gitignore).
# ---------------------------------------------------------------------------
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")  # store a HASH, not the password

DB_FILE = "secure_users.db"
NOTES_FOLDER = "user_notes_secure"
MAX_NOTE_SIZE = 2000  # characters, a simple sanity limit

# ---------------------------------------------------------------------------
# FIX for VULNERABILITY 9 (Lack of logging)
# We configure Python's built-in logging module once, at startup, so that
# every important security event (logins, failed logins, admin actions,
# errors) is written to a log file with a timestamp. This creates an audit
# trail that can be reviewed later if something suspicious happens.
# ---------------------------------------------------------------------------
logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


def init_db():
    """Create the users table if it does not already exist."""
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
            salt TEXT,
            role TEXT
        )
    """)
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# FIX for VULNERABILITY 2 (Weak password storage)
# Passwords are never stored as-is. Instead we generate a random salt per
# user and store a SHA-256 hash of (salt + password). Even if the database
# leaks, the real passwords cannot be recovered directly. (In production,
# a slower, purpose-built algorithm like bcrypt/argon2 is preferred over
# plain hashlib because it resists brute-force attacks better - noted in
# the report - but hashlib + salt is a solid, dependency-free teaching
# example and a big improvement over plain text.)
# ---------------------------------------------------------------------------
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return digest, salt


# ---------------------------------------------------------------------------
# FIX for VULNERABILITY 3 (Poor input validation) and
# FIX for VULNERABILITY 10 (Missing parameter validation)
# A single reusable helper enforces sensible rules for usernames and
# passwords before they ever reach the database or business logic.
# ---------------------------------------------------------------------------
def validate_username(username):
    if not isinstance(username, str):
        return False
    if not (3 <= len(username) <= 20):
        return False
    # only letters, numbers and underscores allowed
    return re.fullmatch(r"[A-Za-z0-9_]+", username) is not None


def validate_password(password):
    if not isinstance(password, str):
        return False
    # require a reasonable minimum length; real systems may add more rules
    return len(password) >= 8


def register_user(username, password):
    """Register a new user with validated input and a hashed password."""
    if not validate_username(username):
        print("Registration failed: username must be 3-20 characters, "
              "letters/numbers/underscores only.")
        return False
    if not validate_password(password):
        print("Registration failed: password must be at least 8 characters.")
        return False

    password_hash, salt = hash_password(password)

    try:
        conn = sqlite3.connect(DB_FILE)
        cur = conn.cursor()
        # FIX for VULNERABILITY 4 (SQL Injection)
        # A parameterized query is used: the '?' placeholders are filled
        # in safely by the sqlite3 driver, so user input can never be
        # interpreted as SQL code.
        cur.execute(
            "INSERT INTO users (username, password_hash, salt, role) "
            "VALUES (?, ?, ?, ?)",
            (username, password_hash, salt, "user"),
        )
        conn.commit()
        conn.close()
        logging.info(f"New user registered: {username}")
        print(f"User '{username}' registered successfully.")
        return True
    except sqlite3.IntegrityError:
        # FIX for VULNERABILITY 6 (Excessive exception disclosure)
        # We catch specific, expected exceptions and show the user a safe,
        # generic message. The full technical detail only goes to the log
        # file, never to the screen.
        logging.warning(f"Registration failed - username already exists: {username}")
        print("Registration failed: that username is already taken.")
        return False
    except Exception as e:
        logging.error(f"Unexpected error during registration: {e}")
        print("Registration failed due to an internal error. Please try again.")
        return False


def login(username, password):
    """
    Log a user in using a parameterized query and hashed password
    comparison. Also logs every attempt (success or failure) for auditing.
    """
    if not validate_username(username) or not isinstance(password, str):
        logging.warning("Login attempt with malformed input.")
        print("Login failed.")
        return None

    try:
        conn = sqlite3.connect(DB_FILE)
        cur = conn.cursor()
        # FIX for VULNERABILITY 4 (SQL Injection): parameterized query
        cur.execute(
            "SELECT id, username, password_hash, salt, role FROM users WHERE username = ?",
            (username,),
        )
        row = cur.fetchone()
        conn.close()

        if row is None:
            logging.info(f"Failed login attempt for unknown user: {username}")
            print("Login failed.")
            return None

        user_id, db_username, stored_hash, salt, role = row
        candidate_hash, _ = hash_password(password, salt)

        # secrets.compare_digest avoids leaking timing information that
        # could help an attacker guess the correct hash character by character
        if secrets.compare_digest(candidate_hash, stored_hash):
            logging.info(f"Successful login: {username}")
            print("Login successful!")
            return {"id": user_id, "username": db_username, "role": role}
        else:
            logging.info(f"Failed login attempt (wrong password) for: {username}")
            print("Login failed.")
            return None
    except Exception as e:
        logging.error(f"Unexpected error during login: {e}")
        print("Login failed due to an internal error.")
        return None


def search_user(keyword, current_user):
    """
    Search for users whose username contains 'keyword'.
    FIX for VULNERABILITY 8 (Missing authentication): requires a logged-in
    user to be passed in before performing the search.
    """
    if current_user is None:
        print("You must be logged in to search users.")
        return []

    if not isinstance(keyword, str) or len(keyword) > 50:
        print("Invalid search keyword.")
        return []

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    # FIX for VULNERABILITY 4 (SQL Injection): parameterized LIKE query
    cur.execute(
        "SELECT username, role FROM users WHERE username LIKE ?",
        (f"%{keyword}%",),
    )
    results = cur.fetchall()
    conn.close()
    return results


def _safe_notes_path(filename):
    """
    FIX for VULNERABILITY 5 (Unsafe file handling)
    Builds a path that is guaranteed to stay inside NOTES_FOLDER, rejecting
    any filename that tries to escape it (e.g. '../secret.txt') and only
    allowing a safe set of characters and a fixed extension.
    """
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", filename):
        raise ValueError("Filename may only contain letters, numbers, "
                          "underscores and hyphens.")
    safe_name = filename + ".txt"
    base = os.path.abspath(NOTES_FOLDER)
    full_path = os.path.abspath(os.path.join(base, safe_name))

    # Double-check the resolved path really is inside the notes folder
    if not full_path.startswith(base + os.sep):
        raise ValueError("Invalid filename.")
    return full_path


def save_user_note(username, filename, note_text, current_user):
    """Save a personal note, safely, for the currently logged-in user only."""
    if current_user is None or current_user["username"] != username:
        # FIX for VULNERABILITY 8: users may only write their own notes
        print("You are not authorized to save a note for this user.")
        logging.warning(f"Unauthorized note save attempt for user: {username}")
        return

    if not isinstance(note_text, str) or len(note_text) > MAX_NOTE_SIZE:
        print(f"Note text must be a string under {MAX_NOTE_SIZE} characters.")
        return

    try:
        if not os.path.exists(NOTES_FOLDER):
            os.makedirs(NOTES_FOLDER)
        path = _safe_notes_path(filename)
        # 'with' guarantees the file is always closed, even if an error occurs
        with open(path, "w", encoding="utf-8") as file:
            file.write(note_text)
        logging.info(f"Note saved for user {username}: {os.path.basename(path)}")
        print("Note saved successfully.")
    except ValueError as e:
        print(f"Could not save note: {e}")
    except Exception as e:
        # FIX for VULNERABILITY 6: generic message to user, full detail to log
        logging.error(f"Error saving note for {username}: {e}")
        print("An internal error occurred while saving your note.")


def get_user_note(username, filename, current_user):
    """Read back a note file, safely, for the currently logged-in user only."""
    if current_user is None or current_user["username"] != username:
        print("You are not authorized to read this note.")
        logging.warning(f"Unauthorized note read attempt for user: {username}")
        return None

    try:
        path = _safe_notes_path(filename)
        with open(path, "r", encoding="utf-8") as file:
            return file.read()
    except FileNotFoundError:
        print("Note not found.")
        return None
    except ValueError as e:
        print(f"Could not read note: {e}")
        return None
    except Exception as e:
        logging.error(f"Error reading note for {username}: {e}")
        print("An internal error occurred while reading your note.")
        return None


def generate_reset_token():
    """
    FIX for VULNERABILITY 7 (Insecure random number generation)
    Uses the 'secrets' module, which is designed for security-sensitive
    purposes such as tokens, passwords, and session keys. It cannot be
    predicted the way the 'random' module can.
    """
    return secrets.token_hex(4)  # 8 hex characters, unpredictable


def view_all_users(current_user):
    """
    Admin-only feature: list every user in the system (without passwords).

    FIX for VULNERABILITY 8 (Missing authentication checks)
    This function now checks that the caller is logged in AND has the
    'admin' role before returning any data.
    """
    if current_user is None or current_user.get("role") != "admin":
        print("Access denied: admin privileges required.")
        logging.warning(
            f"Unauthorized attempt to view all users by: "
            f"{current_user['username'] if current_user else 'anonymous'}"
        )
        return []

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    # Note: password_hash is intentionally excluded from what is displayed
    cur.execute("SELECT id, username, role FROM users")
    rows = cur.fetchall()
    conn.close()
    logging.info(f"Admin '{current_user['username']}' viewed all users.")
    return rows


def delete_user(user_id, current_user):
    """
    Delete a user by ID. Admin only, with full parameter validation.
    FIX for VULNERABILITY 10 (Missing parameter validation) and
    FIX for VULNERABILITY 8 (Missing authentication checks).
    """
    if current_user is None or current_user.get("role") != "admin":
        print("Access denied: admin privileges required.")
        logging.warning("Unauthorized delete_user attempt.")
        return

    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        print("Invalid user id: must be a whole number.")
        return

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    # FIX for VULNERABILITY 4 (SQL Injection): parameterized DELETE
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    deleted = cur.rowcount
    conn.close()

    if deleted:
        logging.info(f"Admin '{current_user['username']}' deleted user id {user_id}.")
        print(f"User with id {user_id} deleted.")
    else:
        print(f"No user found with id {user_id}.")


def main_menu():
    """Simple text menu to demonstrate the application end to end."""
    init_db()
    current_user = None
    print("=== Secure User Management System ===")

    while True:
        who = current_user["username"] if current_user else "not logged in"
        print(f"\n(Logged in as: {who})")
        print("1. Register\n2. Login\n3. Search users\n4. Save a note")
        print("5. Read a note\n6. Admin: view all users\n7. Admin: delete user")
        print("8. Generate reset token\n9. Logout\n10. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            u = input("Username: ")
            p = input("Password: ")
            register_user(u, p)

        elif choice == "2":
            u = input("Username: ")
            p = input("Password: ")
            current_user = login(u, p)

        elif choice == "3":
            k = input("Search keyword: ")
            print(search_user(k, current_user))

        elif choice == "4":
            f = input("Filename (letters/numbers/_/- only): ")
            note = input("Note text: ")
            if current_user:
                save_user_note(current_user["username"], f, note, current_user)
            else:
                print("Please log in first.")

        elif choice == "5":
            f = input("Filename: ")
            if current_user:
                print(get_user_note(current_user["username"], f, current_user))
            else:
                print("Please log in first.")

        elif choice == "6":
            for row in view_all_users(current_user):
                print(row)

        elif choice == "7":
            uid = input("User id to delete: ")
            delete_user(uid, current_user)

        elif choice == "8":
            print("Your reset token:", generate_reset_token())

        elif choice == "9":
            logging.info(f"User logged out: {who}")
            current_user = None
            print("Logged out.")

        elif choice == "10":
            break

        else:
            print("Invalid option.")


if __name__ == "__main__":
    main_menu()
