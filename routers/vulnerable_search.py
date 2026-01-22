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
    Fixed: SQL Injection - User input used with parameterized query
    Uses ? placeholder to prevent SQL injection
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
    Fixed: SQL Injection in authentication
    Uses parameterized query to prevent SQL injection
    """
    cursor = db_conn.cursor()
    query = "SELECT * FROM products WHERE name=? AND price=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# Fixed: Command Injection with input validation
@router.get("/ping")
async def ping_host(host: str):
    """
    Fixed: Command Injection - Validates input and uses argument list
    Input validated against allowed hostname/IP format
    """
    # Validate hostname/IP format
    if not re.match(r'^[a-zA-Z0-9.-]+$', host):
        raise HTTPException(status_code=400, detail="Invalid host format")

    # Use argument list instead of shell=True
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

# Fixed: Command Injection with input validation
@router.get("/backup")
async def backup_file(filename: str):
    """
    Fixed: Command Injection through file operations
    Validates filename and uses argument list
    """
    # Validate filename (alphanumeric, dots, underscores, hyphens only)
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        raise HTTPException(status_code=400, detail="Invalid filename format")

    # Use argument list instead of shell=True
    command = ["tar", "-czf", "backup.tar.gz", filename]
    result = subprocess.run(command, capture_output=True, text=True)
    return {"command": " ".join(command), "status": result.returncode}

# Fixed: LDAP Injection with input sanitization
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    Fixed: LDAP Injection - User input sanitized to escape special characters
    Escapes LDAP special characters to prevent filter injection
    """
    # Escape LDAP special characters
    def escape_ldap(s: str) -> str:
        """Escape special LDAP filter characters"""
        replacements = {
            '\\': '\\5c',
            '*': '\\2a',
            '(': '\\28',
            ')': '\\29',
            '\x00': '\\00'
        }
        for char, escape in replacements.items():
            s = s.replace(char, escape)
        return s

    # Simulated LDAP query with sanitized input
    sanitized_username = escape_ldap(username)
    ldap_query = f"(&(objectClass=person)(uid={sanitized_username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# Fixed: NoSQL Injection with query validation
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    Fixed: NoSQL Injection - Validates query structure to prevent operator injection
    Only allows specific safe fields, rejects MongoDB operators
    """
    # Validate query structure - reject MongoDB operators
    def validate_nosql_query(q: dict) -> bool:
        """Reject queries containing MongoDB operators"""
        for key in q.keys():
            if key.startswith('$'):
                return False
            if isinstance(q[key], dict):
                if not validate_nosql_query(q[key]):
                    return False
        return True

    if not validate_nosql_query(query):
        raise HTTPException(status_code=400, detail="Invalid query: operators not allowed")

    # In a real MongoDB scenario, query is now validated
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

# Fixed: XML Injection (XXE) with defusedxml
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    Fixed: XML External Entity (XXE) Injection
    Uses defusedxml library which disables external entity processing
    Prevents XXE attacks by default
    """
    try:
        # Parser with XXE protection using defusedxml
        root = ET.fromstring(xml_data)
        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Template Injection removed eval
@router.get("/render")
async def render_template(template: str):
    """
    Fixed: Server-Side Template Injection (SSTI)
    Removed dangerous eval, returns template as-is for safe processing
    In production, use a safe templating engine like Jinja2 with autoescaping
    """
    # Removed dangerous eval - return template string safely
    # In production, use Jinja2 or similar with proper sandboxing
    return {"rendered": template}

# Fixed: Code Injection with safe math evaluation
@router.post("/calculate")
async def calculate(expression: str):
    """
    Fixed: Code Injection via eval
    Uses ast.parse to safely evaluate mathematical expressions only
    Allows only safe operators: +, -, *, /, //, %, **
    """
    # Safe operators for math expressions
    safe_operators = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
        ast.UAdd: operator.pos,
    }

    def safe_eval(node):
        """Safely evaluate AST node with only math operations"""
        if isinstance(node, ast.Constant):  # Python 3.8+
            return node.value
        elif isinstance(node, ast.BinOp):
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            op_type = type(node.op)
            if op_type not in safe_operators:
                raise ValueError(f"Unsafe operator: {op_type.__name__}")
            return safe_operators[op_type](left, right)
        elif isinstance(node, ast.UnaryOp):
            operand = safe_eval(node.operand)
            op_type = type(node.op)
            if op_type not in safe_operators:
                raise ValueError(f"Unsafe operator: {op_type.__name__}")
            return safe_operators[op_type](operand)
        else:
            raise ValueError(f"Unsafe expression type: {type(node).__name__}")

    try:
        # Parse expression into AST
        tree = ast.parse(expression, mode='eval')
        result = safe_eval(tree.body)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Fixed: Path Traversal and SQL Injection with validation
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Fixed: Path Traversal + SQL Injection
    Validates file path to prevent directory traversal
    Validates SQL content to only allow safe SELECT queries
    """
    # Validate filepath - only allow safe characters, no path traversal
    if '..' in filepath or filepath.startswith('/'):
        raise HTTPException(status_code=400, detail="Invalid file path")

    # Only allow specific filename format
    if not re.match(r'^[a-zA-Z0-9_-]+\.sql$', filepath):
        raise HTTPException(status_code=400, detail="Invalid SQL file name")

    try:
        # Restrict to a specific safe directory
        safe_dir = "./sql_files"
        safe_path = os.path.join(safe_dir, filepath)

        # Verify the resolved path is still within safe_dir
        if not os.path.abspath(safe_path).startswith(os.path.abspath(safe_dir)):
            raise HTTPException(status_code=400, detail="Path traversal detected")

        with open(safe_path, 'r') as f:
            sql_content = f.read()

        # Validate SQL content to prevent SQL injection
        def validate_sql_content(sql: str) -> bool:
            """
            Validate SQL content to only allow safe SELECT queries.
            Rejects dangerous operations: DROP, DELETE, UPDATE, INSERT, ALTER, etc.
            """
            # Normalize SQL: remove comments and convert to uppercase for checking
            sql_normalized = re.sub(r'--[^\n]*', '', sql)  # Remove single-line comments
            sql_normalized = re.sub(r'/\*.*?\*/', '', sql_normalized, flags=re.DOTALL)  # Remove multi-line comments
            sql_normalized = sql_normalized.strip().upper()

            # Check for multiple statements (semicolons not at end)
            statements = [s.strip() for s in sql_normalized.split(';') if s.strip()]
            if len(statements) > 1:
                return False

            # Only allow SELECT statements
            if not sql_normalized.startswith('SELECT'):
                return False

            # Reject dangerous keywords even in SELECT statements
            dangerous_keywords = [
                'DROP', 'DELETE', 'UPDATE', 'INSERT', 'ALTER', 'CREATE',
                'EXEC', 'EXECUTE', 'PRAGMA', 'ATTACH', 'DETACH'
            ]
            for keyword in dangerous_keywords:
                # Use word boundaries to avoid false positives
                if re.search(rf'\b{keyword}\b', sql_normalized):
                    return False

            return True

        if not validate_sql_content(sql_content):
            raise HTTPException(
                status_code=400,
                detail="SQL validation failed: only safe SELECT queries are allowed"
            )

        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        results = cursor.fetchall()
        return {"message": "SQL executed", "file": filepath, "results": results}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
