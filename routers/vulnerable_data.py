"""
OWASP A02:2021 - Cryptographic Failures
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel
import hashlib
import base64
import json
import os

router = APIRouter(prefix="/vulnerable/data", tags=["vulnerable-data"])

class UserCredentials(BaseModel):
    username: str
    password: str

class CreditCard(BaseModel):
    number: str
    cvv: str
    expiry: str

# VULNERABILITY: Storing passwords in plain text
passwords_db = {
    "admin": "Admin123!",
    "user1": "password123",
    "user2": "qwerty"
}

# VULNERABILITY: Using weak hashing algorithm (MD5)
@router.post("/register")
async def register_user(credentials: UserCredentials):
    """
    VULNERABILITY: Using MD5 for password hashing
    MD5 is cryptographically broken and vulnerable to rainbow table attacks
    """
    # Using MD5 (weak algorithm)
    hashed_password = hashlib.md5(credentials.password.encode()).hexdigest()

    passwords_db[credentials.username] = hashed_password
    return {"message": "User registered", "hash": hashed_password}

# VULNERABILITY: Storing credit card data without encryption
credit_cards = []

@router.post("/payment/card")
async def store_credit_card(card: CreditCard):
    """
    VULNERABILITY: Storing credit card data in plain text
    PCI-DSS violation - sensitive payment data should be encrypted
    """
    credit_cards.append({
        "number": card.number,
        "cvv": card.cvv,
        "expiry": card.expiry
    })
    return {"message": "Card stored", "last_four": card.number[-4:]}

# VULNERABILITY: Exposing sensitive data in response
@router.get("/payment/cards")
async def get_all_cards():
    """
    VULNERABILITY: Exposing full credit card details
    Should never return full card numbers, CVV, etc.
    """
    return {"cards": credit_cards}

# VULNERABILITY: Weak encryption (XOR)
def weak_encrypt(data: str, key: str = "secret") -> str:
    """Simple XOR encryption - very weak"""
    return base64.b64encode(
        bytes([ord(c) ^ ord(key[i % len(key)]) for i, c in enumerate(data)])
    ).decode()

@router.post("/encrypt")
async def encrypt_data(data: str):
    """
    VULNERABILITY: Using weak encryption algorithm (XOR)
    XOR encryption is trivially breakable
    """
    encrypted = weak_encrypt(data)
    return {"encrypted": encrypted, "algorithm": "XOR"}

# VULNERABILITY: Hardcoded encryption key
ENCRYPTION_KEY = "MySecretKey123"

@router.post("/secure-encrypt")
async def secure_encrypt(data: str):
    """
    VULNERABILITY: Hardcoded encryption key in source code
    Keys should be stored in secure key management systems
    """
    encrypted = weak_encrypt(data, ENCRYPTION_KEY)
    return {"encrypted": encrypted, "key_hint": "Check the source code"}

@router.post("/deserialize")
async def deserialize_object(data: str):
    """
    Deserialize JSON data safely.

    SECURITY FIX: This endpoint previously used pickle.loads() which is inherently
    unsafe for untrusted data and can lead to arbitrary code execution. There is
    no secure way to use pickle on untrusted input.

    BREAKING CHANGE: The serialization format has changed from pickle to JSON.
    - Before: Expected base64-encoded pickle data (Python objects, classes, etc.)
    - After: Expects base64-encoded JSON data (basic types only: dict, list, str, int, float, bool, None)

    This breaking change is necessary because pickle deserialization on untrusted
    data cannot be made secure. Clients must update to send JSON-serialized data
    instead of pickle-serialized data.

    Args:
        data: Base64-encoded JSON string

    Returns:
        dict: {"result": str} - String representation of the deserialized object

    Raises:
        HTTPException(400): If data is not valid base64 or valid JSON
    """
    try:
        decoded = base64.b64decode(data)
        obj = json.loads(decoded)
        return {"result": str(obj)}
    except json.JSONDecodeError as e:
        # Provide helpful error message for clients still sending pickle data
        raise HTTPException(
            status_code=400,
            detail=f"Invalid JSON data. This endpoint now requires JSON-serialized data (not pickle) for security reasons. JSON error: {str(e)}"
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Deserialization error: {str(e)}")

# VULNERABILITY: Exposing sensitive data in error messages
@router.get("/config")
async def get_config():
    """
    VULNERABILITY: Exposing sensitive configuration in API response
    Includes database credentials, API keys, etc.
    """
    return {
        "database": {
            "host": "db.example.com",
            "username": "admin",
            "password": "DbPassword123!",
            "connection_string": "postgresql://admin:DbPassword123!@db.example.com:5432/prod"
        },
        "api_keys": {
            "stripe": "sk_live_51234567890abcdef",
            "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        },
        "secrets": {
            "jwt_secret": "super_secret_jwt_key_12345",
            "session_secret": "session_secret_key_67890"
        }
    }

# VULNERABILITY: Sensitive data in logs
import logging
logger = logging.getLogger(__name__)

@router.post("/login")
async def login(credentials: UserCredentials):
    """
    VULNERABILITY: Logging sensitive data (passwords)
    Passwords should never be logged
    """
    logger.info(f"Login attempt - Username: {credentials.username}, Password: {credentials.password}")

    if credentials.username in passwords_db:
        if passwords_db[credentials.username] == credentials.password:
            logger.info(f"Successful login for {credentials.username}")
            return {"message": "Login successful"}

    logger.warning(f"Failed login - User: {credentials.username}, Pass: {credentials.password}")
    raise HTTPException(status_code=401, detail="Invalid credentials")

# VULNERABILITY: Exposing sensitive data in URL
@router.get("/reset-password/{email}/{token}/{new_password}")
async def reset_password(email: str, token: str, new_password: str):
    """
    VULNERABILITY: Sensitive data in URL parameters
    URLs are logged in web servers, proxies, browser history
    """
    passwords_db[email] = new_password
    return {"message": "Password reset successful"}
