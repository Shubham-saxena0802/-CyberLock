# 🔐 CyberLock
### A Secure Password Analyser & Encrypted Message Sharing System

CyberLock is an educational cybersecurity web application designed to demonstrate password security, cryptographic techniques, and secure message sharing.

It combines a password strength analyser, a cryptographically secure password generator, and an encrypted messaging system with a C++ backend and SQLite database.

The project demonstrates how frontend technologies, browser-based cryptography, backend programming, and database management can work together in a practical cybersecurity application.

---

## 🚀 Features

### 🛡️ 1. Password Strength Analyser
- Analyses passwords using five security criteria.
- Checks minimum length (12 characters).
- Checks uppercase and lowercase letters.
- Checks numbers and special characters.
- Provides a live score out of 5.

### 🔑 2. Secure Password Generator
- Generates random passwords between 8 and 32 characters.
- Supports uppercase, lowercase, numbers, and symbols.
- Uses the browser's cryptographic random number generator.
- Includes a copy-to-clipboard feature.
- Uses rejection sampling and Fisher–Yates shuffling.

### 🔒 3. Secure Message Encryption
- Encrypts messages directly in the browser.
- Uses AES-256-GCM authenticated encryption.
- Derives encryption keys using PBKDF2-HMAC-SHA256.
- Uses 310,000 PBKDF2 iterations.
- Generates random salt and initialization vector (IV).
- Stores encrypted message packages through the backend.

### 📥 4. Message Retrieval & Decryption
- Retrieves encrypted messages using a unique Message ID.
- Decrypts messages using the original encryption password.
- Rejects incorrect passwords.
- Detects modifications to encrypted data through authenticated decryption.

### 🗑️ 5. Message Deletion
- Deletes saved encrypted messages using their Message ID.
- Communicates with the C++ backend for database operations.

---

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| HTML5 | Web page structure |
| CSS3 | Styling and responsive design |
| JavaScript | Frontend functionality |
| Web Crypto API | Browser-side cryptography |
| AES-256-GCM | Authenticated encryption |
| PBKDF2 | Cryptographic key derivation |
| C++ | Backend server |
| Winsock | Network communication |
| SQLite | Database management |
| Git & GitHub | Version control |

---

## ⚙️ How It Works

CyberLock uses a three-part architecture:

**1. Frontend (Browser)**

HTML, CSS, and JavaScript handle the user interface, password tools, encryption, and decryption.

**2. Backend (C++)**

A C++ HTTP server built using Winsock handles incoming requests and database operations.

**3. Database (SQLite)**

Stores encrypted message packages and supports message retrieval and deletion.

### Encryption Workflow

1. The user enters a message and an encryption password.
2. The browser generates a random salt and IV.
3. PBKDF2-HMAC-SHA256 derives a 256-bit encryption key.
4. AES-256-GCM encrypts the message.
5. The encrypted package is sent to the C++ backend.
6. SQLite stores the encrypted package.

The backend is intended to receive encrypted data rather than the original plaintext
