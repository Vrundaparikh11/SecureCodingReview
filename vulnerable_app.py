"""
vulnerable_app.py
------------------
CodeAlpha Cyber Security Internship - Secure Coding Review Project

WARNING: This file is INTENTIONALLY INSECURE.
It is a teaching example that demonstrates common Python security
mistakes so they can be identified, explained, and fixed in
secure_app.py. DO NOT use this code in any real project.

The application is a small "User Management System" for a fictional
company. It lets people register, log in, search for other users,
save a personal note to a file, and lets an "admin" view all users.

Every vulnerability below is labelled with a comment tag like:
    # VULNERABILITY 1: <name>
so it can be cross-referenced with the security review report.
"""

import sqlite3
import random          # VULNERABILITY 7 will use this insecurely
import os

# ---------------------------------------------------------------------------
# VULNERABILITY 1: Hardcoded password
# The admin password is written directly into the source code. Anyone who
# reads the code (or finds it on GitHub) instantly knows the admin password.
# ---------------------------------------------------------------------------
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "Admin123!"          # <-- hardcoded secret, bad practice

DB_FILE = "vulnerable_users.db"
NOTES_FOLDER = "user_notes"


def init_db():
    """Create the users table if it does not already exist."""
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            password TEXT,
            role TEXT
        )
    """)
    conn.commit()
    conn.close()


def register_user(username, password):
    """
    Register a new user.

    VULNERABILITY 2: Weak password storage (plain text)
    The password is stored exactly as the user typed it, with no hashing
    at all. If the database is ever leaked, every password is exposed.

    VULNERABILITY 3: Poor input validation
    There is no check for empty values, minimum length, or unwanted
    characters before the data is written to the database.
    """
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        (username, password, "user"),
    )
    conn.commit()
    conn.close()
    print(f"User '{username}' registered successfully.")


def login(username, password):
    """
    Log a user in.

    VULNERABILITY 4: SQL Injection
    The username and password are inserted straight into the SQL string
    using an f-string. An attacker can type something like:
        ' OR '1'='1
    as the username to bypass the password check completely.
    """
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    query = f"""
        SELECT * FROM users
        WHERE username = '{username}' AND password = '{password}'
    """                       # <-- string built by hand = SQL injection risk
    cur.execute(query)
    result = cur.fetchone()
    conn.close()
    return result


def search_user(keyword):
    """
    Search for users whose username contains 'keyword'.

    VULNERABILITY 4 (again): SQL Injection
    Same mistake as login() - the search term is inserted directly into
    the SQL text instead of using a parameterized query.
    """
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    query = f"SELECT username, role FROM users WHERE username LIKE '%{keyword}%'"
    cur.execute(query)
    results = cur.fetchall()
    conn.close()
    return results


def save_user_note(username, filename, note_text):
    """
    Save a short personal note for a user to a text file.

    VULNERABILITY 5: Unsafe file handling
    The filename comes straight from the user and is joined onto a path
    with no sanitization. An attacker could supply something like
    '../../etc/passwd' or an absolute path to write files outside the
    intended notes folder (a "path traversal" attack). There is also no
    check on file size or extension.
    """
    if not os.path.exists(NOTES_FOLDER):
        os.makedirs(NOTES_FOLDER)

    path = NOTES_FOLDER + "/" + filename   # <-- no sanitization at all
    file = open(path, "w")                 # <-- no use of a safe 'with' + checks
    file.write(note_text)
    file.close()
    print(f"Note saved to {path}")


def get_user_note(username, filename):
    """
    Read back a note file.

    VULNERABILITY 6: Excessive exception disclosure
    If anything goes wrong, the full exception (including internal file
    paths and system details) is printed straight to the user. This
    leaks information that can help an attacker understand the system.
    """
    try:
        path = NOTES_FOLDER + "/" + filename
        file = open(path, "r")
        content = file.read()
        file.close()
        return content
    except Exception as e:
        print(f"ERROR: {e}")     # <-- leaks raw exception / stack details
        return None


def generate_reset_token():
    """
    Generate a password reset token.

    VULNERABILITY 7: Insecure random number generation
    The 'random' module is NOT cryptographically secure. It is meant for
    simulations and games, not for anything security related like reset
    tokens or session IDs. Its output can be predicted by an attacker.
    """
    token = ""
    for _ in range(6):
        token += str(random.randint(0, 9))   # <-- predictable token
    return token


def view_all_users():
    """
    Admin-only feature: list every user in the system.

    VULNERABILITY 8: Missing authentication checks
    This function is supposed to be for admins only, but it never checks
    who is calling it or whether they are logged in as admin at all.
    Any part of the program (or a modified copy of it) can call this and
    see every username, password, and role in the database.
    """
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT id, username, password, role FROM users")
    rows = cur.fetchall()
    conn.close()
    return rows

    # VULNERABILITY 9: Lack of logging
    # No security-relevant event in this entire program is ever logged
    # (login attempts, failed logins, admin actions, errors). If something
    # goes wrong, there is no audit trail to investigate what happened.


def delete_user(user_id):
    """
    Delete a user by ID.

    VULNERABILITY 10: Missing parameter validation
    'user_id' is used directly with no check that it is actually a number,
    that it exists, or that the caller is allowed to delete it.
    """
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(f"DELETE FROM users WHERE id = {user_id}")  # also SQL injection!
    conn.commit()
    conn.close()
    print(f"User with id {user_id} deleted.")


def main_menu():
    """Simple text menu to demonstrate the application end to end."""
    init_db()
    print("=== Vulnerable User Management System (FOR TRAINING ONLY) ===")

    while True:
        print("\n1. Register\n2. Login\n3. Search users\n4. Save a note")
        print("5. Read a note\n6. Admin: view all users\n7. Admin: delete user")
        print("8. Generate reset token\n9. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            u = input("Username: ")
            p = input("Password: ")
            register_user(u, p)

        elif choice == "2":
            u = input("Username: ")
            p = input("Password: ")
            user = login(u, p)
            print("Login successful!" if user else "Login failed.")

        elif choice == "3":
            k = input("Search keyword: ")
            print(search_user(k))

        elif choice == "4":
            u = input("Username: ")
            f = input("Filename: ")
            note = input("Note text: ")
            save_user_note(u, f, note)

        elif choice == "5":
            u = input("Username: ")
            f = input("Filename: ")
            print(get_user_note(u, f))

        elif choice == "6":
            # No login/admin check before showing sensitive data!
            for row in view_all_users():
                print(row)

        elif choice == "7":
            uid = input("User id to delete: ")
            delete_user(uid)

        elif choice == "8":
            print("Your reset token:", generate_reset_token())

        elif choice == "9":
            break

        else:
            print("Invalid option.")


if __name__ == "__main__":
    main_menu()
