"""
OWASP A03:2021 - Injection
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException
from typing import Optional
import sqlite3
import subprocess
import os
import xml.etree.ElementTree as ET
import re
from pathlib import Path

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
    search_pattern = f"%{name}%"
    cursor.execute(query, (search_pattern,))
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

# Fixed: Command Injection
@router.get("/ping")
async def ping_host(host: str):
    """
    Fixed: Command Injection - Uses subprocess with argument list and shell=False
    Validates hostname/IP format before execution
    """
    # Validate hostname/IP format
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid hostname format")

    # Use argument list instead of shell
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

# Fixed: OS Command Injection via file operations
@router.get("/backup")
async def backup_file(filename: str):
    """
    Fixed: Command Injection - Uses subprocess with argument list and validates filename
    """
    # Validate filename to prevent directory traversal and injection
    if not re.match(r'^[a-zA-Z0-9_.-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use argument list instead of shell
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, shell=False, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# Fixed: LDAP Injection
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    Fixed: LDAP Injection - Escapes special LDAP characters
    """
    # Escape special LDAP characters
    def escape_ldap(s: str) -> str:
        """Escape special characters for LDAP filter"""
        escape_chars = {
            '*': r'\2a',
            '(': r'\28',
            ')': r'\29',
            '\\': r'\5c',
            '\x00': r'\00',
        }
        for char, escaped in escape_chars.items():
            s = s.replace(char, escaped)
        return s

    # Simulated LDAP query with sanitized input
    sanitized_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={sanitized_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# Fixed: NoSQL Injection
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    Fixed: NoSQL Injection - Validates query structure and rejects operator injections
    """
    # Validate query structure - reject queries with MongoDB operators
    def validate_query(q: dict) -> bool:
        """Recursively validate query to prevent operator injection"""
        for key, value in q.items():
            # Reject MongoDB operators
            if isinstance(key, str) and key.startswith('$'):
                return False
            # Recursively check nested dicts
            if isinstance(value, dict):
                if not validate_query(value):
                    return False
        return True

    if not validate_query(query):
        raise HTTPException(status_code=400, detail="Invalid query: operators not allowed")

    # In a real MongoDB scenario, this would now be safer:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

# Fixed: XML Injection (XXE)
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Fixed: XML External Entity (XXE) Injection - Uses defusedxml for safe parsing
    """
    try:
        # Use defusedxml to prevent XXE attacks
        # If defusedxml is not available, manually disable external entities
        try:
            from defusedxml import ElementTree as DefusedET
            root = DefusedET.fromstring(xml_data)
        except ImportError:
            # Fallback: Configure parser to disallow external entities
            parser = ET.XMLParser()
            parser.entity = {}  # Disable entity expansion
            # Note: Standard library ET doesn't fully prevent XXE
            # defusedxml is strongly recommended
            root = ET.fromstring(xml_data, parser=parser)

        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Template Injection
@router.get("/render")
async def render_template(template: str):
    """
    Fixed: Server-Side Template Injection (SSTI) - Returns template as-is without evaluation
    For real template rendering, use a safe template engine like Jinja2 with autoescaping
    """
    # Return template without evaluation to prevent code injection
    # In production, use a proper template engine with sandboxing (e.g., Jinja2)
    return {"rendered": template}

# Fixed: Code Injection
@router.post("/calculate")
async def calculate(expression: str):
    """
    Fixed: Code Injection - Uses safe mathematical expression parsing
    Only allows basic arithmetic operations, no code execution
    """
    import ast
    import operator

    # Safe operators mapping
    safe_operators = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
    }

    def safe_eval(node):
        """Safely evaluate mathematical expressions"""
        if isinstance(node, ast.Num):
            return node.n
        elif isinstance(node, ast.BinOp):
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            op_type = type(node.op)
            if op_type not in safe_operators:
                raise ValueError(f"Unsupported operation: {op_type.__name__}")
            return safe_operators[op_type](left, right)
        elif isinstance(node, ast.UnaryOp):
            operand = safe_eval(node.operand)
            op_type = type(node.op)
            if op_type not in safe_operators:
                raise ValueError(f"Unsupported operation: {op_type.__name__}")
            return safe_operators[op_type](operand)
        else:
            raise ValueError(f"Unsupported expression type: {type(node).__name__}")

    try:
        # Parse the expression into an AST
        tree = ast.parse(expression, mode='eval')
        # Evaluate only safe mathematical operations
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Path Traversal in SQL
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Fixed: Path Traversal + SQL Injection
    Validates file path to prevent directory traversal
    Restricts SQL execution to safe directory
    """
    try:
        # Define a safe base directory for SQL files
        safe_base_dir = Path("/var/app/sql_scripts").resolve()

        # Resolve the requested file path
        requested_path = Path(filepath).resolve()

        # Ensure the requested path is within the safe directory
        if not str(requested_path).startswith(str(safe_base_dir)):
            raise HTTPException(
                status_code=403,
                detail="Access denied: Path traversal detected"
            )

        # Validate file extension
        if requested_path.suffix.lower() != '.sql':
            raise HTTPException(
                status_code=400,
                detail="Invalid file type: only .sql files allowed"
            )

        # Check if file exists and is a file (not directory)
        if not requested_path.is_file():
            raise HTTPException(status_code=404, detail="File not found")

        with open(requested_path, 'r') as f:
            sql_content = f.read()

        # Note: Executing arbitrary SQL is still dangerous even with path validation
        # In production, use parameterized queries or limit to specific safe operations
        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": str(requested_path)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
