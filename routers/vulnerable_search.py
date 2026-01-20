"""
OWASP A03:2021 - Injection
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import re
try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET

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
    Search products by name using parameterized queries to prevent SQL injection.
    """
    cursor = db_conn.cursor()
    # Secure query - parameterized
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{name}%',))
    results = cursor.fetchall()
    return {"query": query, "results": results}

@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    Admin login using parameterized queries to prevent SQL injection.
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
    Ping a host using secure subprocess execution to prevent command injection.
    """
    # Validate host input (allow only valid domain/IP characters)
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Use array form without shell=True to prevent injection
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
    Create a backup file using secure subprocess execution to prevent command injection.
    """
    # Validate filename (allow only alphanumeric, dash, underscore, dot)
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use array form without shell=True to prevent injection
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    LDAP search with input sanitization to prevent LDAP injection.
    """
    # Escape special LDAP characters
    def escape_ldap(s):
        """Escape LDAP special characters"""
        return (s.replace('\\', '\\5c')
                .replace('*', '\\2a')
                .replace('(', '\\28')
                .replace(')', '\\29')
                .replace('\x00', '\\00'))

    # Simulated LDAP query with escaped input
    escaped_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={escaped_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    NoSQL search with query validation to prevent NoSQL injection.
    """
    # Validate query structure - reject MongoDB operators
    def validate_nosql_query(q):
        """Check for dangerous MongoDB operators"""
        if isinstance(q, dict):
            for key in q.keys():
                if key.startswith('$'):
                    raise HTTPException(
                        status_code=400,
                        detail=f"Dangerous operator not allowed: {key}"
                    )
                if isinstance(q[key], dict):
                    validate_nosql_query(q[key])
        elif isinstance(q, list):
            for item in q:
                validate_nosql_query(item)

    validate_nosql_query(query)
    # In a real MongoDB scenario, this would now be safer:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Parse XML safely to prevent XXE (XML External Entity) attacks.
    Uses defusedxml library when available.
    """
    try:
        # Safe XML parser (defusedxml prevents XXE attacks)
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
    Render template safely without code execution to prevent SSTI attacks.
    """
    try:
        # Return template as-is without evaluation to prevent code execution
        # In production, use a safe templating engine with auto-escaping
        result = template
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

@router.post("/calculate")
async def calculate(expression: str):
    """
    Calculate mathematical expressions safely to prevent code injection.
    Only allows basic arithmetic operations.
    """
    try:
        # Validate expression contains only safe characters
        if not re.match(r'^[0-9+\-*/().\s]+$', expression):
            raise HTTPException(
                status_code=400,
                detail="Expression contains invalid characters. Only numbers and basic operators allowed."
            )

        # Use ast.literal_eval for safer evaluation (only allows literals)
        # For math operations, we can use a restricted eval with limited namespace
        import ast
        import operator

        # Define safe operations
        safe_operators = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
            ast.USub: operator.neg,
        }

        def safe_eval(node):
            if isinstance(node, ast.Num):
                return node.n
            elif isinstance(node, ast.BinOp):
                left = safe_eval(node.left)
                right = safe_eval(node.right)
                return safe_operators[type(node.op)](left, right)
            elif isinstance(node, ast.UnaryOp):
                operand = safe_eval(node.operand)
                return safe_operators[type(node.op)](operand)
            else:
                raise ValueError("Unsupported operation")

        tree = ast.parse(expression, mode='eval')
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Load and execute SQL file safely to prevent path traversal and SQL injection.
    Only allows files from a designated safe directory.
    """
    import pathlib

    try:
        # Define safe directory for SQL files
        safe_directory = pathlib.Path("/var/sql_files").resolve()

        # Resolve the requested filepath and check if it's within safe directory
        requested_path = pathlib.Path(filepath).resolve()

        # Prevent path traversal by ensuring file is within safe directory
        if not str(requested_path).startswith(str(safe_directory)):
            raise HTTPException(
                status_code=403,
                detail="Access denied: File must be in authorized directory"
            )

        # Additional validation: only allow .sql files
        if requested_path.suffix.lower() != '.sql':
            raise HTTPException(status_code=400, detail="Only .sql files allowed")

        with open(requested_path, 'r') as f:
            sql_content = f.read()

        # Validate SQL content doesn't contain dangerous commands
        dangerous_keywords = ['DROP', 'DELETE', 'TRUNCATE', 'ALTER', 'CREATE', 'GRANT']
        sql_upper = sql_content.upper()
        for keyword in dangerous_keywords:
            if keyword in sql_upper:
                raise HTTPException(
                    status_code=403,
                    detail=f"Dangerous SQL command not allowed: {keyword}"
                )

        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": str(requested_path)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
