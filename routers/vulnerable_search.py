"""
OWASP A03:2021 - Injection
This module demonstrates secure coding practices to prevent injection attacks.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import xml.etree.ElementTree as ET
import re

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

# Fixed: SQL Injection via parameterized queries
@router.get("/products")
async def search_products(name: str):
    """
    Fixed: SQL Injection prevented using parameterized queries
    User input is treated as data, not executable SQL code
    """
    cursor = db_conn.cursor()
    # Secure query - parameterized
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{name}%',))
    results = cursor.fetchall()
    return {"query": query, "results": results}

# Fixed: SQL Injection with parameterized queries
@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    Fixed: SQL Injection prevented using parameterized queries
    User input is safely bound as parameters
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# Fixed: Command Injection prevented
@router.get("/ping")
async def ping_host(host: str):
    """
    Fixed: Command Injection prevented by input validation and safe subprocess usage
    Validates hostname/IP format and uses command list instead of shell
    """
    # Validate host input (hostname or IP address)
    if not re.match(r'^[a-zA-Z0-9\.\-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Use command list instead of shell string
    command = ["ping", "-c", "4", host]
    try:
        result = subprocess.run(command, shell=False, capture_output=True, text=True, timeout=5)
        return {
            "command": " ".join(command),
            "output": result.stdout,
            "errors": result.stderr
        }
    except Exception as e:
        return {"error": str(e)}

# Fixed: OS Command Injection prevented
@router.get("/backup")
async def backup_file(filename: str):
    """
    Fixed: Command Injection prevented by input validation and safe subprocess usage
    Validates filename format and uses command list instead of shell
    """
    # Validate filename (alphanumeric, dots, hyphens, underscores only)
    if not re.match(r'^[a-zA-Z0-9\._\-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use command list instead of shell string
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, shell=False, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# Fixed: LDAP Injection prevented
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    Fixed: LDAP Injection prevented by escaping special characters
    Sanitizes user input before constructing LDAP query
    """
    # Escape LDAP special characters
    ldap_escape_chars = {
        '*': '\\2a',
        '(': '\\28',
        ')': '\\29',
        '\\': '\\5c',
        '\0': '\\00',
        '/': '\\2f'
    }
    sanitized_username = ''.join(ldap_escape_chars.get(c, c) for c in username)

    # Simulated LDAP query with sanitized input
    ldap_query = f"(&(objectClass=person)(uid={sanitized_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# Fixed: NoSQL Injection prevented
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    Fixed: NoSQL Injection prevented by validating query structure
    Rejects queries with MongoDB operators that could be used maliciously
    """
    # Validate query structure - reject MongoDB operators
    def contains_operators(obj):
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
        raise HTTPException(status_code=400, detail="Query operators not allowed")

    # In a real MongoDB scenario, this would now be safer
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

# Fixed: XML Injection (XXE) prevented
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Fixed: XXE prevented by using defusedxml or disabling external entity processing
    Parser configured to reject external entities and DTDs
    """
    try:
        # Try to use defusedxml if available, otherwise use safe parsing
        try:
            from defusedxml import ElementTree as DefusedET
            root = DefusedET.fromstring(xml_data)
        except ImportError:
            # Fallback: Use standard parser but validate no DTD/entities present
            if '<!ENTITY' in xml_data or '<!DOCTYPE' in xml_data:
                raise HTTPException(status_code=400, detail="DTD and external entities not allowed")
            root = ET.fromstring(xml_data)

        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Template Injection prevented
@router.get("/render")
async def render_template(template: str):
    """
    Fixed: Template Injection prevented by removing eval() and using safe string operations
    Returns the template as-is without executing any code
    """
    # Safe approach: Don't execute template code, just return sanitized version
    # In a real app, use a safe templating engine with sandboxing (e.g., Jinja2 with autoescape)
    sanitized = template.replace('{', '{{').replace('}', '}}')
    return {"rendered": sanitized}

# Fixed: Code Injection prevented
@router.post("/calculate")
async def calculate(expression: str):
    """
    Fixed: Code Injection prevented by using safe expression evaluation
    Validates input and uses ast.literal_eval for safe mathematical operations
    """
    import ast
    import operator

    # Define allowed operators for safe calculation
    allowed_operators = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
    }

    def safe_eval(node):
        if isinstance(node, ast.Num):
            return node.n
        elif isinstance(node, ast.BinOp):
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Operator not allowed: {op_type.__name__}")
            return allowed_operators[op_type](left, right)
        elif isinstance(node, ast.UnaryOp):
            operand = safe_eval(node.operand)
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Operator not allowed: {op_type.__name__}")
            return allowed_operators[op_type](operand)
        else:
            raise ValueError(f"Unsupported operation: {type(node).__name__}")

    try:
        # Parse the expression safely
        tree = ast.parse(expression, mode='eval')
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Path Traversal and SQL Injection prevented
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Fixed: Path Traversal and SQL Injection prevented
    Validates file path, restricts to safe directory, and uses parameterized queries
    """
    import pathlib

    try:
        # Define allowed directory for SQL files
        allowed_dir = pathlib.Path("/app/sql_files").resolve()

        # Resolve the requested path and ensure it's within allowed directory
        requested_path = (allowed_dir / filepath).resolve()

        # Prevent path traversal by checking if resolved path is within allowed directory
        if not str(requested_path).startswith(str(allowed_dir)):
            raise HTTPException(status_code=403, detail="Access to this path is not allowed")

        # Validate file extension
        if not str(requested_path).endswith('.sql'):
            raise HTTPException(status_code=400, detail="Only .sql files are allowed")

        # Check if file exists
        if not requested_path.exists() or not requested_path.is_file():
            raise HTTPException(status_code=404, detail="File not found")

        # For safety: In production, validate/sanitize SQL content or use stored procedures
        # Never execute arbitrary SQL. This is a demonstration only.
        # Better approach: Use parameterized queries or stored procedures
        raise HTTPException(
            status_code=501,
            detail="Direct SQL execution disabled for security. Use parameterized queries or stored procedures."
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
