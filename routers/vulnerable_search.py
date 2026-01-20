"""
OWASP A03:2021 - Injection
This module contains secure code with proper input validation and sanitization.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import defusedxml.ElementTree as ET
import re
import ast

router = APIRouter(prefix="/vulnerable/search", tags=["vulnerable-search"])

# Initialize SQLite database
def init_db():
    conn = sqlite3.connect(':memory:')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            price REAL,
            category TEXT
        )
    ''')
    cursor.executemany('''
        INSERT INTO products (name, price, category) VALUES (?, ?, ?)
    ''', [
        ('Laptop', 999.99, 'Electronics'),
        ('Phone', 699.99, 'Electronics'),
        ('Desk', 299.99, 'Furniture'),
        ('Chair', 149.99, 'Furniture'),
    ])
    conn.commit()
    return conn

db_conn = init_db()

# FIXED: SQL Injection via parameterized queries
@router.get("/products")
async def search_products(name: str):
    """
    FIXED: SQL Injection prevented using parameterized queries
    User input is properly sanitized through parameterized queries
    """
    cursor = db_conn.cursor()
    # Secure query using parameterized query with placeholders
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{name}%',))
    results = cursor.fetchall()
    return {"query": query, "results": results}

# FIXED: SQL Injection with parameterized queries
@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    FIXED: SQL Injection in authentication prevented using parameterized queries
    User input is properly sanitized through parameterized queries
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# FIXED: Command Injection prevented using subprocess with list arguments
@router.get("/ping")
async def ping_host(host: str):
    """
    FIXED: Command Injection prevented by validating input and using subprocess safely
    Host is validated and passed as a list argument without shell=True
    """
    # Validate host input (basic hostname/IP validation)
    if not re.match(r'^[a-zA-Z0-9._-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Using list arguments without shell=True prevents command injection
    command = ["ping", "-c", "4", host]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        return {
            "command": " ".join(command),
            "output": result.stdout,
            "errors": result.stderr
        }
    except Exception as e:
        return {"error": str(e)}

# FIXED: Command Injection prevented using subprocess with list arguments
@router.get("/backup")
async def backup_file(filename: str):
    """
    FIXED: Command Injection prevented by validating filename and using subprocess safely
    Filename is validated and passed as a list argument without shell=True
    """
    # Validate filename (only alphanumeric, dots, hyphens, underscores, forward slashes)
    if not re.match(r'^[a-zA-Z0-9._/-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Using list arguments without shell=True prevents command injection
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# FIXED: LDAP Injection prevented by escaping special characters
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    FIXED: LDAP Injection prevented by escaping special LDAP characters
    User input is sanitized by escaping special characters
    """
    # Escape special LDAP characters to prevent injection
    def escape_ldap(s: str) -> str:
        """Escape special characters for LDAP queries"""
        escape_chars = {
            '*': r'\2a',
            '(': r'\28',
            ')': r'\29',
            '\\': r'\5c',
            '\x00': r'\00',
            '/': r'\2f'
        }
        return ''.join(escape_chars.get(c, c) for c in s)

    # Simulated LDAP query with escaped username
    escaped_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={escaped_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# FIXED: NoSQL Injection prevented by validating query structure
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    FIXED: NoSQL Injection prevented by validating query structure
    Query is validated to prevent MongoDB operator injection
    """
    # Validate query structure - reject queries with $ operators
    def contains_operators(obj):
        """Check if object contains MongoDB operators"""
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.startswith('$'):
                    return True
                if contains_operators(value):
                    return True
        elif isinstance(obj, list):
            for item in obj:
                if contains_operators(item):
                    return True
        return False

    if contains_operators(query):
        raise HTTPException(status_code=400, detail="Query contains disallowed operators")

    # In a real MongoDB scenario, this would be safe:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

# FIXED: XXE Injection prevented using defusedxml
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    FIXED: XML External Entity (XXE) Injection prevented using defusedxml
    defusedxml library disables external entity resolution by default
    """
    try:
        # Parser with XXE protection (defusedxml disables external entities)
        root = ET.fromstring(xml_data)
        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# FIXED: Template Injection prevented by removing eval
@router.get("/render")
async def render_template(template: str):
    """
    FIXED: Server-Side Template Injection (SSTI) prevented by removing eval
    Template is returned as-is without execution for safe display
    """
    # Return template without execution to prevent injection
    # In a real application, use a safe templating engine like Jinja2 with autoescaping
    return {"rendered": template}

# FIXED: Code Injection prevented using ast.literal_eval
@router.post("/calculate")
async def calculate(expression: str):
    """
    FIXED: Code Injection prevented using ast.literal_eval for safe evaluation
    Only literal expressions (numbers, strings, lists, etc.) are allowed
    """
    try:
        # ast.literal_eval only evaluates literal structures, not arbitrary code
        result = ast.literal_eval(expression)
        return {"expression": expression, "result": result}
    except (ValueError, SyntaxError) as e:
        raise HTTPException(status_code=400, detail=f"Invalid expression: {str(e)}")

# FIXED: Path Traversal and SQL Injection prevented
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    FIXED: Path Traversal + SQL Injection prevented by validation and parameterization
    File path is validated and SQL content is restricted
    """
    # Validate filepath to prevent path traversal
    # Only allow alphanumeric, dots, hyphens, underscores (no slashes)
    if not re.match(r'^[a-zA-Z0-9._-]+$', filepath):
        raise HTTPException(status_code=400, detail="Invalid filepath format")

    # Check if file exists in a safe directory
    safe_dir = "/tmp/sql_files"  # Use a restricted directory
    full_path = os.path.join(safe_dir, filepath)

    # Ensure the resolved path is still within safe_dir (prevent traversal)
    if not os.path.abspath(full_path).startswith(os.path.abspath(safe_dir)):
        raise HTTPException(status_code=400, detail="Path traversal detected")

    # Check if file exists before rejecting
    if not os.path.exists(full_path):
        raise HTTPException(status_code=404, detail="File not found")

    # Don't execute arbitrary SQL - only allow specific operations
    # In a real application, parse and validate SQL or use stored procedures
    raise HTTPException(
        status_code=403,
        detail="Direct SQL execution from files is not allowed for security reasons"
    )
