"""
OWASP A03:2021 - Injection
This module has been remediated to prevent injection vulnerabilities.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import re
from defusedxml import ElementTree as ET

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

@router.get("/products")
async def search_products(name: str):
    """
    Fixed: SQL Injection prevented using parameterized query
    """
    cursor = db_conn.cursor()
    # Secure query using parameterized statement
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{name}%',))
    results = cursor.fetchall()
    return {"query": query, "results": results}

@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    Fixed: SQL Injection prevented using parameterized query
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

@router.get("/ping")
async def ping_host(host: str):
    """
    Fixed: Command Injection prevented by validating input and using subprocess without shell
    """
    # Validate hostname/IP to prevent injection
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Use subprocess without shell=True and pass arguments as list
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

@router.get("/backup")
async def backup_file(filename: str):
    """
    Fixed: Command Injection prevented by validating filename and using subprocess without shell
    """
    # Validate filename to prevent path traversal and command injection
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use subprocess without shell=True and pass arguments as list
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    Fixed: LDAP Injection prevented by escaping special characters
    """
    # Escape special LDAP characters
    def escape_ldap(value: str) -> str:
        """Escape LDAP special characters"""
        escape_chars = {
            '\\': '\\5c',
            '*': '\\2a',
            '(': '\\28',
            ')': '\\29',
            '\x00': '\\00',
        }
        for char, escaped in escape_chars.items():
            value = value.replace(char, escaped)
        return value

    # Simulated LDAP query with escaped input
    safe_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={safe_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    Fixed: NoSQL Injection prevented by validating query structure
    """
    # Validate query structure - only allow specific fields and no operators
    allowed_fields = {'name', 'category', 'price'}

    # Check for MongoDB operators which could be malicious
    for key in query.keys():
        if key.startswith('$'):
            raise HTTPException(status_code=400, detail="Query operators not allowed")
        if key not in allowed_fields:
            raise HTTPException(status_code=400, detail=f"Field '{key}' not allowed")
        # Ensure values are not dict (no nested operators)
        if isinstance(query[key], dict):
            raise HTTPException(status_code=400, detail="Nested query objects not allowed")

    return {
        "query": query,
        "message": "Query would be executed safely in MongoDB with validated fields"
    }

@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Fixed: XXE Injection prevented by using defusedxml library
    defusedxml disables external entity processing by default
    """
    try:
        # Safe parser using defusedxml (external entities disabled)
        root = ET.fromstring(xml_data)
        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/render")
async def render_template(template: str):
    """
    Fixed: Template Injection prevented by removing eval and treating input as plain text
    """
    # Simply return the template as-is without evaluation
    # In a real application, use a safe templating engine like Jinja2 with auto-escaping
    return {"rendered": template}

@router.post("/calculate")
async def calculate(expression: str):
    """
    Fixed: Code Injection prevented by using safe expression evaluation
    Only allows basic arithmetic operations
    """
    # Whitelist only safe characters for arithmetic expressions
    if not re.match(r'^[0-9+\-*/(). ]+$', expression):
        raise HTTPException(status_code=400, detail="Invalid expression format")

    try:
        # Use a safe evaluation approach with restricted builtins
        # Only allow basic math operations
        allowed_names = {"__builtins__": {}}
        result = eval(expression, allowed_names, {})
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Fixed: Path Traversal and SQL Injection prevented by validating file path and using safe SQL execution
    """
    # Validate filename to prevent path traversal
    if not re.match(r'^[a-zA-Z0-9_-]+\.sql$', filepath):
        raise HTTPException(status_code=400, detail="Invalid file path format")

    # Use a safe base directory
    safe_base_dir = "/app/sql_files"
    full_path = os.path.join(safe_base_dir, os.path.basename(filepath))

    # Verify the path is within the safe directory
    if not os.path.abspath(full_path).startswith(safe_base_dir):
        raise HTTPException(status_code=400, detail="Access denied")

    try:
        with open(full_path, 'r') as f:
            sql_content = f.read()

        # Validate SQL content (basic check - in production use SQL parser)
        # Only allow SELECT statements for safety
        if not sql_content.strip().upper().startswith('SELECT'):
            raise HTTPException(status_code=400, detail="Only SELECT statements allowed")

        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": filepath}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found")
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
