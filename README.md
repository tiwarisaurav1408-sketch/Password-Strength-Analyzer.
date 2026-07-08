# Password-Strength-Analyzer.
Password-Strength-Analyzer.
import re
import hashlib
import random
import string
import os

# File to store password hashes
DATABASE = "password_history.txt"


def hash_password(password):
    """Returns SHA-256 hash of the password"""
    return hashlib.sha256(password.encode()).hexdigest()


def check_reuse(password):
    """Checks whether password has been used before"""
    if not os.path.exists(DATABASE):
        return False

    with open(DATABASE, "r") as file:
        hashes = file.read().splitlines()

    return hash_password(password) in hashes


def save_password(password):
    """Saves password hash"""
    with open(DATABASE, "a") as file:
        file.write(hash_password(password) + "\n")


def generate_strong_password(length=16):
    """Generates a strong random password"""
    characters = (
        string.ascii_letters +
        string.digits +
        "!@#$%^&*()_+-="
    )

    while True:
        password = ''.join(random.choice(characters) for _ in range(length))

        if (re.search(r"[A-Z]", password) and
            re.search(r"[a-z]", password) and
            re.search(r"\d", password) and
            re.search(r"[!@#$%^&*()_+\-=]", password)):
            return password


def analyze_password(password):
    score = 0
    suggestions = []

    # Length
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        suggestions.append("Increase password length to at least 12 characters.")

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        suggestions.append("Add uppercase letters.")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        suggestions.append("Add lowercase letters.")

    # Numbers
    if re.search(r"\d", password):
        score += 1
    else:
        suggestions.append("Add numbers.")

    # Special characters
    if re.search(r"[!@#$%^&*()_+\-=]", password):
        score += 2
    else:
        suggestions.append("Add special characters.")

    # Reuse check
    if check_reuse(password):
        suggestions.append("Password has been used before.")
        return "Weak", suggestions

    # Strength Rating
    if score >= 7:
        strength = "Strong"
    elif score >= 4:
        strength = "Medium"
    else:
        strength = "Weak"

    if strength == "Strong":
        save_password(password)

    return strength, suggestions


# ---------------- MAIN ----------------

password = input("Enter Password: ")

strength, suggestions = analyze_password(password)

print("\nPassword Strength:", strength)

if suggestions:
    print("\nSuggestions:")
    for s in suggestions:
        print("-", s)

if strength != "Strong":
    print("\nSuggested Strong Password:")
    print(generate_strong_password())
