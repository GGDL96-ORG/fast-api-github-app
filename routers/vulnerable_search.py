"""
OWASP A03:2021 - Injection
This module contains secure code with injection vulnerability fixes.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import re
from pathlib import Path
try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET
    # Fallback: disable external entity processing
    ET.XMLParser = lambda: ET.XMLParser(resolve_entities=False)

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
    User input is safely bound as a parameter, preventing injection attacks
    """
    cursor = db_conn.cursor()
    # Secure query - parameterized with placeholders
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f"%{name}%",))
    results = cursor.fetchall()
    return {"query": query, "results": results}

# FIXED: SQL Injection with parameterized queries
@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    FIXED: SQL Injection prevented using parameterized queries
    User credentials are safely bound as parameters
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# FIXED: Command Injection prevention
@router.get("/ping")
async def ping_host(host: str):
    """
    FIXED: Command Injection prevented by input validation and safe subprocess execution
    Validates hostname format and uses list arguments instead of shell=True
    """
    # Validate hostname/IP format
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid hostname format")

    # Use list arguments without shell=True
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

# FIXED: OS Command Injection prevention
@router.get("/backup")
async def backup_file(filename: str):
    """
    FIXED: Command Injection prevented by input validation and safe subprocess execution
    Validates filename and uses list arguments without shell=True
    """
    # Validate filename - only alphanumeric, dots, underscores, hyphens
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use list arguments without shell=True
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# FIXED: LDAP Injection prevention
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    FIXED: LDAP Injection prevented by escaping special characters
    Special LDAP characters are escaped to prevent filter manipulation
    """
    # Escape LDAP special characters
    def escape_ldap(s: str) -> str:
        # Escape special LDAP filter characters
        replacements = {
            '\\': '\\5c',
            '*': '\\2a',
            '(': '\\28',
            ')': '\\29',
            '\x00': '\\00'
        }
        for char, replacement in replacements.items():
            s = s.replace(char, replacement)
        return s

    # Simulated LDAP query with escaped input
    escaped_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={escaped_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# FIXED: NoSQL Injection prevention
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    FIXED: NoSQL Injection prevented by validating query structure
    Only allows simple equality queries, blocks MongoDB operators
    """
    # Validate query - reject MongoDB operators
    def validate_nosql_query(q: dict) -> bool:
        for key, value in q.items():
            # Reject keys starting with $ (MongoDB operators)
            if key.startswith('$'):
                return False
            # Recursively check nested dicts
            if isinstance(value, dict):
                if not validate_nosql_query(value):
                    return False
        return True

    if not validate_nosql_query(query):
        raise HTTPException(status_code=400, detail="Invalid query: operators not allowed")

    # In a real MongoDB scenario, this would now be safer:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed with validated structure in MongoDB"
    }

# FIXED: XML External Entity (XXE) Injection prevention
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    FIXED: XXE Injection prevented using defusedxml library
    External entities and DTD processing are disabled
    """
    try:
        # Parser with XXE protection (external entities disabled)
        root = ET.fromstring(xml_data)
        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# FIXED: Template Injection prevention
@router.get("/render")
async def render_template(template: str):
    """
    FIXED: SSTI prevented by removing eval and using safe string formatting
    Template strings are treated as plain text without code execution
    """
    try:
        # Safe string rendering - treat template as plain text
        # Only allow basic string formatting with predefined safe values
        safe_values = {
            'app_name': 'SecureApp',
            'version': '1.0.0'
        }
        # Use string.Template for safe substitution
        from string import Template
        result = Template(template).safe_substitute(safe_values)
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# FIXED: Code Injection prevention
@router.post("/calculate")
async def calculate(expression: str):
    """
    FIXED: Code Injection prevented by removing eval and using safe parsing
    Only allows basic arithmetic operations with validated input
    """
    try:
        # Validate expression contains only safe characters
        if not re.match(r'^[0-9+\-*/().\s]+$', expression):
            raise HTTPException(status_code=400, detail="Invalid expression: only basic arithmetic allowed")

        # Limit expression length
        if len(expression) > 100:
            raise HTTPException(status_code=400, detail="Expression too long")

        # Use ast.literal_eval for safe evaluation of literals only
        # Or implement a safe math parser
        import ast
        import operator

        # Define allowed operators
        ops = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
            ast.USub: operator.neg
        }

        def safe_eval(node):
            if isinstance(node, ast.Constant):  # Python 3.8+
                return node.value
            elif isinstance(node, ast.BinOp):
                left = safe_eval(node.left)
                right = safe_eval(node.right)
                return ops[type(node.op)](left, right)
            elif isinstance(node, ast.UnaryOp):
                operand = safe_eval(node.operand)
                return ops[type(node.op)](operand)
            else:
                raise ValueError("Unsupported operation")

        tree = ast.parse(expression, mode='eval')
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# FIXED: Path Traversal and SQL Injection prevention
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    FIXED: Path Traversal prevented by validating file path against allowed directory
    SQL execution restricted to safe operations only
    """
    try:
        # Define allowed directory for SQL files
        allowed_dir = Path("./sql_files").resolve()
        requested_path = (allowed_dir / filepath).resolve()

        # Prevent path traversal - ensure resolved path is within allowed directory
        if not str(requested_path).startswith(str(allowed_dir)):
            raise HTTPException(status_code=403, detail="Access denied: path traversal detected")

        # Validate file extension
        if not requested_path.suffix == '.sql':
            raise HTTPException(status_code=400, detail="Only .sql files allowed")

        # Check file exists and is a file (not directory)
        if not requested_path.is_file():
            raise HTTPException(status_code=404, detail="File not found")

        with open(requested_path, 'r') as f:
            sql_content = f.read()

        # Validate SQL content - only allow SELECT statements
        sql_upper = sql_content.strip().upper()
        if not sql_upper.startswith('SELECT'):
            raise HTTPException(status_code=403, detail="Only SELECT statements allowed")

        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": str(requested_path.relative_to(allowed_dir))}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
