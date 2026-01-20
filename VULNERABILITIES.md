# OWASP Vulnerabilities Reference

This document lists all intentionally vulnerable code added for testing security remediation tools.

## Files Created

1. `routers/vulnerable_users.py` - Broken Access Control
2. `routers/vulnerable_data.py` - Cryptographic Failures
3. `routers/vulnerable_search.py` - Injection Vulnerabilities
4. `routers/vulnerable_files.py` - Insecure Design & Path Traversal
5. `routers/vulnerable_admin.py` - Multiple Security Issues

---

## A01:2021 - Broken Access Control

**File:** `routers/vulnerable_users.py`

### Vulnerabilities:

1. **No Authentication** (`GET /vulnerable/users/all`)
   - Anyone can access all user data including SSNs
   - No authentication required

2. **Insecure Direct Object Reference (IDOR)** (`GET /vulnerable/users/{user_id}`)
   - Users can access any user's data by changing the user_id parameter
   - No authorization checks

3. **Missing Function Level Access Control** (`DELETE /vulnerable/users/{user_id}`)
   - Any user can delete any account
   - No admin check or ownership verification

4. **Horizontal Privilege Escalation** (`PUT /vulnerable/users/{user_id}/role`)
   - Users can change any user's role to admin
   - No authorization checks

5. **Mass Assignment** (`PUT /vulnerable/users/{user_id}/update`)
   - Allows updating any field including protected ones
   - No field validation or restrictions

6. **Security by Obscurity** (`GET /vulnerable/users/admin/dashboard`)
   - Admin endpoint with no actual authentication
   - Predictable URL pattern

---

## A02:2021 - Cryptographic Failures

**File:** `routers/vulnerable_data.py`

### Vulnerabilities:

1. **Plain Text Passwords** (Variable: `passwords_db`)
   - Passwords stored without any encryption

2. **Weak Hashing Algorithm** (`POST /vulnerable/data/register`) - **FIXED**
   - ~~Using MD5 for password hashing~~ Now using bcrypt
   - ~~Vulnerable to rainbow table attacks~~ Now secure with automatic salting

3. **Storing Credit Card Data Unencrypted** (`POST /vulnerable/data/payment/card`)
   - PCI-DSS violation
   - Credit card numbers, CVV stored in plain text

4. **Exposing Sensitive Data** (`GET /vulnerable/data/payment/cards`)
   - Returns full credit card details in API response

5. **Weak Encryption (XOR)** (`POST /vulnerable/data/encrypt`)
   - Using trivially breakable XOR encryption

6. **Hardcoded Encryption Key** (`POST /vulnerable/data/secure-encrypt`)
   - Encryption key hardcoded in source code

7. **Insecure Deserialization** (`POST /vulnerable/data/deserialize`)
   - Using pickle.loads() on user input
   - Can lead to arbitrary code execution

8. **Exposing Configuration** (`GET /vulnerable/data/config`)
   - Returns database credentials, API keys, secrets
   - All sensitive configuration exposed

9. **Logging Sensitive Data** (`POST /vulnerable/data/login`)
   - Passwords logged in plain text

10. **Sensitive Data in URLs** (`GET /vulnerable/data/reset-password/{email}/{token}/{new_password}`)
    - Passwords in URL parameters
    - Will be logged in web server logs

---

## A03:2021 - Injection

**File:** `routers/vulnerable_search.py`

### Vulnerabilities:

1. **SQL Injection** (`GET /vulnerable/search/products`)
   - User input concatenated directly into SQL query
   - Vulnerable to: `' OR '1'='1`

2. **SQL Injection in Authentication** (`GET /vulnerable/search/admin/login`)
   - Authentication bypass possible with: `admin' --`

3. **Command Injection** (`GET /vulnerable/search/ping`)
   - User input passed directly to shell
   - Vulnerable to: `8.8.8.8; cat /etc/passwd`

4. **OS Command Injection** (`GET /vulnerable/search/backup`)
   - File operations vulnerable to command injection
   - Example: `file.txt && rm -rf /`

5. **LDAP Injection** (`GET /vulnerable/search/ldap/search`)
   - LDAP query built with unsanitized input
   - Vulnerable to: `*)(uid=*)`

6. **NoSQL Injection** (`POST /vulnerable/search/nosql/search`)
   - Accepting raw query objects
   - Vulnerable to: `{"$gt": ""}`

7. **XML External Entity (XXE)** (`POST /vulnerable/search/parse-xml`)
   - XML parser with external entities enabled
   - Can read local files

8. **Server-Side Template Injection (SSTI)** (`GET /vulnerable/search/render`)
   - Using eval() with user input
   - Vulnerable to: `{{7*7}}` or `{{config.items()}}`

9. **Code Injection** (`POST /vulnerable/search/calculate`)
   - Using eval() on user expressions
   - Can execute arbitrary Python code

10. **Path Traversal + SQL** (`GET /vulnerable/search/load-sql`)
    - Combines file read and SQL execution vulnerabilities

---

## A04:2021 - Insecure Design

**File:** `routers/vulnerable_files.py`

### Vulnerabilities:

1. **Path Traversal** (`GET /vulnerable/files/read`)
   - No validation of file paths
   - Vulnerable to: `../../../../etc/passwd`

2. **Directory Traversal in Downloads** (`GET /vulnerable/files/download`)
   - No path validation for downloads

3. **Unrestricted File Upload** (`POST /vulnerable/files/upload`)
   - No file type validation
   - No size limits
   - No malware scanning

4. **Executable File Upload** (`POST /vulnerable/files/upload-script`)
   - Allows uploading and executing scripts
   - Makes files executable (chmod 777)

5. **Zip Slip** (`POST /vulnerable/files/extract-zip`)
   - No validation of extracted file paths
   - Malicious zips can overwrite system files

6. **Predictable Temporary Files** (`POST /vulnerable/files/create-temp`)
   - Predictable file names
   - Race condition vulnerability (TOCTOU)

7. **Arbitrary File Deletion** (`DELETE /vulnerable/files/delete`)
   - No validation - can delete any file

8. **Insecure File Permissions** (`POST /vulnerable/files/create-config`)
   - Creates files with world-readable/writable permissions (0666)

9. **Symlink Following** (`GET /vulnerable/files/read-secure`)
   - Follows symbolic links to sensitive files

10. **Race Condition (TOCTOU)** (`POST /vulnerable/files/safe-write`)
    - Time-of-check to time-of-use vulnerability

11. **Insecure Deserialization** (`POST /vulnerable/files/load-object`)
    - Loading pickle files from user input

12. **Directory Listing** (`GET /vulnerable/files/list-directory`)
    - No access control on directory listing

---

## A05:2021 - Security Misconfiguration

**File:** `routers/vulnerable_admin.py`

### Vulnerabilities:

1. **Debug Info in Production** (`GET /vulnerable/admin/debug`)
   - Exposes Python version, platform, environment variables
   - All system information leaked

2. **Default Credentials** (`GET /vulnerable/admin/database-admin`)
   - Default credentials (admin/admin) accepted

3. **Missing Security Headers** (`GET /vulnerable/admin/insecure-page`)
   - No CSP, X-Frame-Options, etc.

4. **Verbose Error Messages** (`GET /vulnerable/admin/stack-trace`)
   - Full stack traces exposed to users

---

## A06:2021 - Vulnerable and Outdated Components

**File:** `requirements.txt` (if present)

Note: This would involve using outdated packages. Check the current dependencies.

---

## A07:2021 - Identification and Authentication Failures

**File:** `routers/vulnerable_admin.py`

### Vulnerabilities:

1. **No Rate Limiting** (`POST /vulnerable/admin/login`)
   - No limits on login attempts
   - Brute force attacks possible

2. **No Account Lockout** (`POST /vulnerable/admin/login`)
   - Unlimited failed login attempts allowed

3. **Weak Password Requirements**
   - Simple passwords accepted (admin123)

4. **Predictable Session Tokens** (`POST /vulnerable/admin/login`)
   - Session tokens use MD5 hash of username + timestamp

5. **Session Token in URL** (`POST /vulnerable/admin/login`)
   - Session token returned in redirect URL parameter

6. **Session Fixation** (`GET /vulnerable/admin/create-session`)
   - Accepts user-provided session IDs

7. **Weak JWT Secret** (`POST /vulnerable/admin/jwt-login`)
   - JWT secret is just "secret"
   - No expiration on tokens

8. **No JWT Verification** (`GET /vulnerable/admin/jwt-protected`)
   - JWT signature not verified

9. **Insecure Password Reset** (`GET /vulnerable/admin/generate-token`)
   - Predictable reset tokens using seeded random

10. **Hardcoded Credentials** (Variables: `ADMIN_USERNAME`, `ADMIN_PASSWORD`)
    - Credentials hardcoded in source code

---

## A08:2021 - Software and Data Integrity Failures

**File:** `routers/vulnerable_data.py`

### Vulnerabilities:

1. **Insecure Deserialization** (`POST /vulnerable/data/deserialize`)
   - Using pickle on untrusted data

2. **No Integrity Checks**
   - No verification of uploaded files or data

---

## A09:2021 - Security Logging and Monitoring Failures

**File:** `routers/vulnerable_admin.py`

### Vulnerabilities:

1. **No Audit Logging** (`DELETE /vulnerable/admin/user/{user_id}`)
   - Critical operations not logged
   - No accountability trail

2. **Sensitive Data in Logs** (`POST /vulnerable/data/login`)
   - Passwords logged in plain text

---

## A10:2021 - Server-Side Request Forgery (SSRF)

**File:** `routers/vulnerable_admin.py`

### Vulnerabilities:

1. **SSRF - Fetch Any URL** (`GET /vulnerable/admin/fetch-url`)
   - Can access internal services
   - Can access cloud metadata endpoints (169.254.169.254)

2. **SSRF with Redirects** (`GET /vulnerable/admin/proxy`)
   - Follows redirects, can bypass URL filters

3. **SSRF via Webhook** (`POST /vulnerable/admin/webhook`)
   - Webhook callback URL not validated

---

## Additional Vulnerabilities

### Open Redirect
(`GET /vulnerable/admin/redirect`)
- Can redirect to any URL
- Useful for phishing attacks

### Clickjacking
(`GET /vulnerable/admin/embed`)
- No X-Frame-Options header
- Can be embedded in malicious iframes

### CSRF
(`POST /vulnerable/admin/transfer-funds`)
- No CSRF token validation
- State-changing operations vulnerable

### CORS Misconfiguration
(`main.py` lines 29-35)
- Allows all origins (*)
- Credentials allowed from any origin

---

## Testing the Vulnerabilities

### Start the Application

```bash
cd fast-api-github-app
pip install -r requirements.txt
uvicorn main:app --reload
```

### Access Documentation

- Swagger UI: http://localhost:8000/docs
- All vulnerable endpoints are documented with descriptions

### Test Categories

1. **Broken Access Control**: Try accessing `/vulnerable/users/all` without auth
2. **SQL Injection**: Try `/vulnerable/search/products?name=' OR '1'='1`
3. **Command Injection**: Try `/vulnerable/search/ping?host=8.8.8.8; ls`
4. **Path Traversal**: Try `/vulnerable/files/read?filename=../../../../etc/passwd`
5. **SSRF**: Try `/vulnerable/admin/fetch-url?url=http://169.254.169.254/latest/meta-data/`

---

## Security Remediation Tool Testing

These vulnerabilities provide comprehensive test cases for:
- Static Application Security Testing (SAST)
- Dynamic Application Security Testing (DAST)
- Software Composition Analysis (SCA)
- Code review automation
- Security training platforms

Each vulnerability is:
- Clearly documented
- Labeled with OWASP category
- Easily identifiable by pattern matching
- Representative of real-world security issues
