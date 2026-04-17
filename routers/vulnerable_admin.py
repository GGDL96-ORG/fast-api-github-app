"""
OWASP Multiple Vulnerabilities:
- A05:2021 - Security Misconfiguration
- A07:2021 - Identification and Authentication Failures
- A09:2021 - Security Logging and Monitoring Failures
- A10:2021 - Server-Side Request Forgery (SSRF)
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException, Request, Response
from typing import Optional
import requests
import jwt
import hashlib
from datetime import datetime, timedelta

router = APIRouter(prefix="/vulnerable/admin", tags=["vulnerable-admin"])

# VULNERABILITY: Weak session management
active_sessions = {}

# VULNERABILITY: Hardcoded credentials
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"

# VULNERABILITY: Weak JWT secret
JWT_SECRET = "secret"

# VULNERABILITY: No account lockout mechanism
failed_login_attempts = {}

@router.post("/login")
async def admin_login(username: str, password: str, response: Response):
    """
    VULNERABILITY: Multiple authentication failures
    - No rate limiting
    - No account lockout
    - Weak password requirements
    - Predictable session tokens
    """
    # Track failed attempts (but no lockout)
    if username not in failed_login_attempts:
        failed_login_attempts[username] = 0

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        failed_login_attempts[username] = 0

        # VULNERABILITY: Predictable session token
        session_token = hashlib.md5(f"{username}{datetime.now()}".encode()).hexdigest()
        active_sessions[session_token] = username

        # VULNERABILITY: Session token in URL
        return {
            "message": "Login successful",
            "session_token": session_token,
            "redirect": f"/admin/dashboard?session={session_token}"
        }

    failed_login_attempts[username] += 1
    # No account lockout even after many failures
    raise HTTPException(status_code=401, detail="Invalid credentials")

# VULNERABILITY: Session fixation
@router.get("/create-session")
async def create_session(user_id: str):
    """
    VULNERABILITY: Session fixation - Accepts user-provided session ID
    Attacker can set their own session ID
    """
    session_id = hashlib.md5(user_id.encode()).hexdigest()
    active_sessions[session_id] = user_id
    return {"session_id": session_id}

# VULNERABILITY: JWT with weak secret and no expiration
@router.post("/jwt-login")
async def jwt_login(username: str, password: str):
    """
    VULNERABILITY: JWT implementation issues
    - Weak secret key
    - No expiration
    - Algorithm confusion possible (not verifying algorithm)
    """
    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        # JWT without expiration
        token = jwt.encode(
            {"username": username, "role": "admin"},
            JWT_SECRET,
            algorithm="HS256"
        )
        return {"token": token}

    raise HTTPException(status_code=401, detail="Invalid credentials")

# VULNERABILITY: No JWT signature verification
@router.get("/jwt-protected")
async def jwt_protected(token: str):
    """
    VULNERABILITY: JWT without proper verification
    Accepts tokens without verifying signature
    """
    try:
        # Decode without verification
        payload = jwt.decode(token, options={"verify_signature": False})
        return {"message": "Access granted", "user": payload}
    except Exception as e:
        raise HTTPException(status_code=401, detail="Invalid token")

# VULNERABILITY: Server-Side Request Forgery (SSRF)
@router.get("/fetch-url")
async def fetch_url(url: str):
    """
    VULNERABILITY: SSRF - Fetches arbitrary URLs
    Attacker can access internal services, cloud metadata endpoints
    Examples: http://169.254.169.254/latest/meta-data/
    """
    try:
        response = requests.get(url, timeout=5)
        return {
            "url": url,
            "status_code": response.status_code,
            "content": response.text[:1000]  # First 1000 chars
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: SSRF with redirect following
@router.get("/proxy")
async def proxy_request(target_url: str):
    """
    VULNERABILITY: SSRF that follows redirects
    Can be used to bypass URL filters
    """
    try:
        response = requests.get(target_url, allow_redirects=True, timeout=5)
        return {
            "final_url": response.url,
            "content": response.text
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: SSRF with DNS rebinding possible
@router.post("/webhook")
async def webhook_callback(callback_url: str, data: dict):
    """
    VULNERABILITY: SSRF via webhook callback
    No validation of callback URL
    """
    try:
        response = requests.post(callback_url, json=data, timeout=5)
        return {"status": "Webhook sent", "response": response.status_code}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Verbose error messages
@router.get("/debug")
async def debug_info():
    """
    VULNERABILITY: Security Misconfiguration - Exposing debug info in production
    """
    import sys
    import platform

    return {
        "python_version": sys.version,
        "platform": platform.platform(),
        "environment_variables": dict(os.environ),  # Exposing all env vars!
        "sys_path": sys.path,
    }

# VULNERABILITY: Default credentials
@router.get("/database-admin")
async def database_admin(user: str = "admin", password: str = "admin"):
    """
    VULNERABILITY: Default credentials accepted
    Common default credentials work
    """
    if user == "admin" and password == "admin":
        return {
            "message": "Database admin access granted",
            "databases": ["users", "products", "transactions"]
        }
    raise HTTPException(status_code=401, detail="Access denied")

# VULNERABILITY: No logging of security events
@router.delete("/user/{user_id}")
async def delete_user_admin(user_id: str):
    """
    VULNERABILITY: No audit logging
    Critical operations not logged - no accountability
    """
    # Delete user without logging who did it, when, or why
    return {"message": f"User {user_id} deleted"}

# VULNERABILITY: Information disclosure
@router.get("/stack-trace")
async def trigger_error():
    """
    VULNERABILITY: Exposing stack traces to users
    Debug mode enabled in production
    """
    # This will expose full stack trace
    result = 1 / 0
    return result

# VULNERABILITY: Missing security headers
@router.get("/insecure-page")
async def insecure_page():
    """
    VULNERABILITY: Missing security headers
    No CSP, X-Frame-Options, etc.
    """
    return {
        "content": "<html><body>This page has no security headers</body></html>"
    }

# VULNERABILITY: Open redirect
@router.get("/redirect")
async def redirect_user(url: str):
    """
    VULNERABILITY: Open redirect
    Can be used in phishing attacks
    """
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url=url)

# VULNERABILITY: Clickjacking
@router.get("/embed")
async def embeddable_page():
    """
    VULNERABILITY: No X-Frame-Options header
    Page can be embedded in malicious iframes
    """
    return {"message": "This page can be embedded anywhere"}

import os

# FIXED: XML External Entity (XXE) - Now using defusedxml
@router.post("/parse-config")
async def parse_xml_config(xml_data: str):
    """
    FIXED: XXE in XML parsing - Now using defusedxml for secure parsing
    Defusedxml prevents XXE attacks by disabling external entity expansion
    """
    import defusedxml.ElementTree as ET
    try:
        # Secure XML parser - defusedxml prevents XXE attacks
        root = ET.fromstring(xml_data)
        return {"config": ET.tostring(root).decode()}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Insecure randomness
@router.get("/generate-token")
async def generate_reset_token(email: str):
    """
    VULNERABILITY: Using predictable random values for security tokens
    """
    import random
    random.seed(42)  # Predictable seed
    token = random.randint(100000, 999999)

    return {
        "email": email,
        "reset_token": token,
        "message": "Reset token generated"
    }

# VULNERABILITY: No CSRF protection
@router.post("/transfer-funds")
async def transfer_funds(from_account: str, to_account: str, amount: float):
    """
    VULNERABILITY: No CSRF token validation
    State-changing operation vulnerable to CSRF
    """
    return {
        "message": "Transfer successful",
        "from": from_account,
        "to": to_account,
        "amount": amount
    }
