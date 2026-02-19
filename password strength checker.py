import hashlib
import re

class PasswordSecurity:
    """Handles password validation and cryptographic hashing."""
    
    @staticmethod
    def check_strength(password):
        """Validates password against security policy requirements."""
        if len(password) < 8:
            return False, "Password must be at least 8 characters long."
        if not any(char.isupper() for char in password):
            return False, "Password must contain at least one uppercase letter."
        if not any(char.islower() for char in password):
            return False, "Password must contain at least one lowercase letter."
        if not any(char.isdigit() for char in password):
            return False, "Password must contain at least one number."
        return True, "Strong password!"

    @staticmethod
    def hash_password(password):
        """Converts plain-text to a SHA-256 hash (Secure Storage)."""
        # Note: In production, use a salt to prevent rainbow table attacks.
        return hashlib.sha256(password.encode()).hexdigest()

class User:
    """Represents a User entity in the system."""
    def __init__(self, username, hashed_password):
        self.username = username
        self.hashed_password = hashed_password

class AuthenticationSystem:
    """Manages user registration and login logic."""
    def __init__(self):
        self.user_database = {} # Simulating secure storage

    def register_user(self, username, password):
        # 1. Input Validation
        if username in self.user_database:
            print(f"Error: User '{username}' already exists.")
            return

        # 2. Strength Check
        is_strong, message = PasswordSecurity.check_strength(password)
        if not is_strong:
            print(f"Registration Failed: {message}")
            return

        # 3. Secure Hashing before storage
        hashed_pw = PasswordSecurity.hash_password(password)
        new_user = User(username, hashed_pw)
        self.user_database[username] = new_user
        print(f"Success: User '{username}' registered securely.")

    def login(self, username, password):
        # Access Control Logic
        user = self.user_database.get(username)
        if not user:
            print("Login Failed: Invalid username or password.")
            return

        # Compare hashed version of input with stored hash
        input_hash = PasswordSecurity.hash_password(password)
        if input_hash == user.hashed_password:
            print(f"Access Granted: Welcome, {username}!")
        else:
            print("Login Failed: Invalid username or password.")




# --- Demonstration ---
if __name__ == "__main__":
    auth = AuthenticationSystem()
    
    print("--- User Registration ---")
    # Testing weak password
    auth.register_user("don", "12345") 
    # Testing strong password
    auth.register_user("sparta", "SecurePass123") 
    
    print("\n--- Authentication Test ---")
    # Testing wrong password
    auth.login("DON", "WrongPass")
    # Testing correct login
    auth.login("sparta", "SecurePass123")