import sqlite3
import re
from datetime import datetime

# Common weak passwords list
COMMON_PASSWORDS = [
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "iloveyou"
]

def create_connection():
    conn = sqlite3.connect("password_logs.db")
    return conn

def create_table():
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            length INTEGER NOT NULL,
            has_uppercase INTEGER NOT NULL,
            has_lowercase INTEGER NOT NULL,
            has_number INTEGER NOT NULL,
            has_special INTEGER NOT NULL,
            is_common INTEGER NOT NULL,
            strength TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def check_strength(password):
    length = len(password)
    has_uppercase = bool(re.search(r'[A-Z]', password))
    has_lowercase = bool(re.search(r'[a-z]', password))
    has_number = bool(re.search(r'[0-9]', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
    is_common = password.lower() in COMMON_PASSWORDS

    score = 0
    if length >= 8: score += 1
    if length >= 12: score += 1
    if has_uppercase: score += 1
    if has_lowercase: score += 1
    if has_number: score += 1
    if has_special: score += 1
    if is_common: score = 0

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    else:
        strength = "Strong"

    return {
        "length": length,
        "has_uppercase": has_uppercase,
        "has_lowercase": has_lowercase,
        "has_number": has_number,
        "has_special": has_special,
        "is_common": is_common,
        "strength": strength,
        "score": score
    }

def log_result(result):
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO password_logs 
        (timestamp, length, has_uppercase, has_lowercase, has_number, has_special, is_common, strength)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        result["length"],
        int(result["has_uppercase"]),
        int(result["has_lowercase"]),
        int(result["has_number"]),
        int(result["has_special"]),
        int(result["is_common"]),
        result["strength"]
    ))
    conn.commit()
    conn.close()

def show_report():
    conn = create_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT strength, COUNT(*) as count 
        FROM password_logs 
        GROUP BY strength
    """)
    rows = cursor.fetchall()
    conn.close()
    print("\n--- Password Check Report ---")
    for row in rows:
        print(f"{row[0]}: {row[1]} password(s) checked")

def main():
    create_table()
    while True:
        print("\n--- Password Strength Checker ---")
        print("1. Check a password")
        print("2. View report")
        print("3. Exit")

        choice = input("Choose an option (1-3): ")

        if choice == "1":
            password = input("Enter password to check (it will NOT be stored): ")
            result = check_strength(password)
            log_result(result)

            print(f"\nStrength: {result['strength']} ({result['score']}/6)")
            print(f"Length: {result['length']} characters")
            print(f"Has uppercase: {result['has_uppercase']}")
            print(f"Has lowercase: {result['has_lowercase']}")
            print(f"Has number: {result['has_number']}")
            print(f"Has special character: {result['has_special']}")
            if result['is_common']:
                print("WARNING: This is a very common password!")

        elif choice == "2":
            show_report()

        elif choice == "3":
            print("Goodbye!")
            break

        else:
            print("Invalid option, try again.")

main()