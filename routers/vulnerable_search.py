"""
OWASP A03:2021 - Injection
This module contains secure code that prevents injection attacks.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import re
import ast
import operator
import defusedxml.ElementTree as ET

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
    Fixed: SQL Injection - Uses parameterized queries to prevent injection
    """
    cursor = db_conn.cursor()
    # Secure query - parameterized
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f"%{name}%",))
    results = cursor.fetchall()
    return {"query": query, "results": results}

# Fixed: SQL Injection with parameterized queries
@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    Fixed: SQL Injection in authentication - Uses parameterized queries
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# Fixed: Command Injection prevention with input validation
@router.get("/ping")
async def ping_host(host: str):
    """
    Fixed: Command Injection - Validates input and uses subprocess safely
    """
    # Validate host input (alphanumeric, dots, hyphens only)
    if not re.match(r'^[a-zA-Z0-9\.\-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Use subprocess without shell=True and with list of arguments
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

# Fixed: OS Command Injection prevention with validation
@router.get("/backup")
async def backup_file(filename: str):
    """
    Fixed: Command Injection - Validates filename and uses subprocess safely
    """
    # Validate filename (alphanumeric, underscores, dots, hyphens only)
    if not re.match(r'^[a-zA-Z0-9_\.\-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use subprocess without shell=True
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# Fixed: LDAP Injection prevention with input sanitization
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    Fixed: LDAP Injection - Sanitizes special LDAP characters
    """
    # Escape LDAP special characters
    ldap_escape_chars = {
        '*': r'\2a',
        '(': r'\28',
        ')': r'\29',
        '\\': r'\5c',
        '\x00': r'\00',
        '/': r'\2f'
    }
    sanitized_username = username
    for char, escaped in ldap_escape_chars.items():
        sanitized_username = sanitized_username.replace(char, escaped)

    # Simulated LDAP query with sanitized input
    ldap_query = f"(&(objectClass=person)(uid={sanitized_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# Fixed: NoSQL Injection prevention with query validation
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    Fixed: NoSQL Injection - Validates query structure and rejects operator injection
    """
    # Validate that query doesn't contain MongoDB operators
    def contains_operators(obj):
        if isinstance(obj, dict):
            for key in obj.keys():
                if key.startswith('$'):
                    return True
                if contains_operators(obj[key]):
                    return True
        elif isinstance(obj, list):
            for item in obj:
                if contains_operators(item):
                    return True
        return False

    if contains_operators(query):
        raise HTTPException(status_code=400, detail="Query contains invalid operators")

    # In a real MongoDB scenario, this would now be safe:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed safely in MongoDB"
    }

# Fixed: XXE prevention with defusedxml
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Fixed: XML External Entity (XXE) Injection - Uses defusedxml to prevent XXE attacks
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

# Fixed: Template Injection prevention by removing eval
@router.get("/render")
async def render_template(template: str):
    """
    Fixed: Server-Side Template Injection (SSTI) - Returns template as-is without evaluation
    """
    try:
        # Safe: Return template without evaluation
        # In production, use a proper templating engine with sandboxing (e.g., Jinja2 with autoescaping)
        result = template
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# Fixed: Code Injection prevention with safe expression evaluator
@router.post("/calculate")
async def calculate(expression: str):
    """
    Fixed: Code Injection - Uses safe AST-based expression evaluator
    """
    # Safe operators for arithmetic expressions
    allowed_operators = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
    }

    def safe_eval(node):
        if isinstance(node, ast.Constant):  # Python 3.8+
            return node.value
        elif isinstance(node, ast.BinOp):
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            if type(node.op) in allowed_operators:
                return allowed_operators[type(node.op)](left, right)
            else:
                raise ValueError(f"Operator {type(node.op).__name__} not allowed")
        elif isinstance(node, ast.UnaryOp):
            operand = safe_eval(node.operand)
            if type(node.op) in allowed_operators:
                return allowed_operators[type(node.op)](operand)
            else:
                raise ValueError(f"Operator {type(node.op).__name__} not allowed")
        else:
            raise ValueError(f"Node type {type(node).__name__} not allowed")

    try:
        tree = ast.parse(expression, mode='eval')
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Path Traversal and SQL Injection prevention
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Fixed: Path Traversal + SQL Injection - Validates file path and SQL content before execution
    """
    # Prevent path traversal by checking for directory traversal patterns
    if '..' in filepath or filepath.startswith('/') or '\\' in filepath:
        raise HTTPException(status_code=400, detail="Invalid file path")

    # Validate filename format (alphanumeric, underscores, dots, hyphens only)
    if not re.match(r'^[a-zA-Z0-9_\.\-]+$', os.path.basename(filepath)):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Define allowed directory (whitelist approach)
    allowed_dir = os.path.abspath("./sql_files")
    requested_path = os.path.abspath(filepath)

    # Ensure the resolved path is within the allowed directory
    if not requested_path.startswith(allowed_dir):
        raise HTTPException(status_code=403, detail="Access to file path denied")

    try:
        with open(requested_path, 'r') as f:
            sql_content = f.read()

        # Validate SQL content to prevent injection attacks
        # Remove comments and normalize whitespace
        sql_normalized = re.sub(r'--.*$', '', sql_content, flags=re.MULTILINE)
        sql_normalized = re.sub(r'/\*.*?\*/', '', sql_normalized, flags=re.DOTALL)
        sql_normalized = sql_normalized.strip().upper()

        # Check for dangerous SQL operations
        dangerous_patterns = [
            r'\bDROP\s+',
            r'\bDELETE\s+',
            r'\bTRUNCATE\s+',
            r'\bALTER\s+',
            r'\bEXEC\s*\(',
            r'\bEXECUTE\s*\(',
            r';\s*DROP\s+',
            r';\s*DELETE\s+',
            r'--',
            r'/\*',
            r'xp_',
            r'sp_',
        ]

        for pattern in dangerous_patterns:
            if re.search(pattern, sql_normalized):
                raise HTTPException(
                    status_code=400,
                    detail="SQL file contains potentially dangerous operations"
                )

        # Execute validated SQL
        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": filepath}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
