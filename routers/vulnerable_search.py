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
import ast
import operator
from string import Template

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

# VULNERABILITY: SQL Injection via string concatenation
@router.get("/products")
async def search_products(name: str):
    """
    VULNERABILITY: SQL Injection - User input directly concatenated into SQL query
    Attacker can use: ' OR '1'='1 to bypass filters
    """
    cursor = db_conn.cursor()
    # Vulnerable query - string concatenation
    query = f"SELECT * FROM products WHERE name LIKE '%{name}%'"
    cursor.execute(query)
    results = cursor.fetchall()
    return {"query": query, "results": results}

# VULNERABILITY: SQL Injection with authentication bypass
@router.get("/admin/login")
async def admin_login(username: str, password: str):
    """
    VULNERABILITY: SQL Injection in authentication
    Attacker can use: admin' -- to bypass password check
    """
    cursor = db_conn.cursor()
    query = f"SELECT * FROM products WHERE name='{username}' AND price='{password}'"
    cursor.execute(query)
    result = cursor.fetchone()

    if result:
        return {"message": "Login successful", "user": username}
    raise HTTPException(status_code=401, detail="Invalid credentials")

# VULNERABILITY: Command Injection
@router.get("/ping")
async def ping_host(host: str):
    """
    VULNERABILITY: Command Injection - User input passed directly to shell
    Attacker can use: 8.8.8.8; cat /etc/passwd
    """
    # Directly using user input in shell command
    command = f"ping -c 4 {host}"
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
        return {
            "command": command,
            "output": result.stdout,
            "errors": result.stderr
        }
    except Exception as e:
        return {"error": str(e)}

# VULNERABILITY: OS Command Injection via file operations
@router.get("/backup")
async def backup_file(filename: str):
    """
    VULNERABILITY: Command Injection through file operations
    Attacker can inject: file.txt && rm -rf /
    """
    command = f"tar -czf backup.tar.gz {filename}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return {"command": command, "status": result.returncode}

# VULNERABILITY: LDAP Injection
@router.get("/ldap/search")
async def ldap_search(username: str):
    """
    VULNERABILITY: LDAP Injection - User input not sanitized
    Attacker can use: *)(uid=*) to retrieve all users
    """
    # Simulated LDAP query
    ldap_query = f"(&(objectClass=person)(uid={username}))"
    return {
        "query": ldap_query,
        "message": "In real app, this would execute LDAP query"
    }

# VULNERABILITY: NoSQL Injection
@router.post("/nosql/search")
async def nosql_search(query: dict):
    """
    VULNERABILITY: NoSQL Injection - Accepting raw query objects
    Attacker can use: {"$gt": ""} to bypass filters
    """
    # In a real MongoDB scenario, this would be dangerous:
    # db.users.find(query)
    return {
        "query": query,
        "message": "Query would be executed directly in MongoDB"
    }

# VULNERABILITY: XML Injection (XXE)
@router.post("/parse-xml")
async def parse_xml(xml_data: str):
    """
    VULNERABILITY: XML External Entity (XXE) Injection
    Attacker can include external entities to read local files
    Example: <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    """
    try:
        # Parser with XXE vulnerability (external entities enabled)
        root = ET.fromstring(xml_data)
        result = []
        for child in root:
            result.append({"tag": child.tag, "text": child.text})
        return {"parsed": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Safe expression evaluator for mathematical operations
def safe_eval_expr(expr: str):
    """
    Safely evaluate mathematical expressions using AST parsing.
    Only allows basic arithmetic operations: +, -, *, /, **, %.
    Prevents arbitrary code execution.
    """
    # Whitelist of allowed operations
    allowed_operators = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.Mod: operator.mod,
        ast.USub: operator.neg,
        ast.UAdd: operator.pos,
    }

    def eval_node(node):
        if isinstance(node, ast.Constant):  # Python 3.8+
            return node.value
        elif isinstance(node, ast.Num):  # Fallback for older Python
            return node.n
        elif isinstance(node, ast.BinOp):
            left = eval_node(node.left)
            right = eval_node(node.right)
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Operator {op_type.__name__} not allowed")
            return allowed_operators[op_type](left, right)
        elif isinstance(node, ast.UnaryOp):
            operand = eval_node(node.operand)
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Operator {op_type.__name__} not allowed")
            return allowed_operators[op_type](operand)
        else:
            raise ValueError(f"Unsupported expression type: {type(node).__name__}")

    try:
        tree = ast.parse(expr, mode='eval')
        return eval_node(tree.body)
    except SyntaxError as e:
        raise ValueError(f"Invalid expression syntax: {e}")

# FIXED: Template Injection
@router.get("/render")
async def render_template(template: str):
    """
    FIXED: Server-Side Template Injection (SSTI)
    Uses string.Template for safe template rendering.
    Only supports variable substitution ($var or ${var}), no code execution.
    Previous vulnerability allowed arbitrary code execution via eval().
    """
    try:
        # Using string.Template for safe template rendering
        # This only allows variable substitution, no code execution
        tmpl = Template(template)
        # Render with empty context - user can only use template syntax, not execute code
        result = tmpl.safe_substitute()
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# FIXED: Code Injection
@router.post("/calculate")
async def calculate(expression: str):
    """
    FIXED: Code Injection via eval
    Uses safe expression evaluator that only allows mathematical operations.
    Supports: +, -, *, /, **, % and numbers.
    Previous vulnerability allowed arbitrary code execution via eval().
    """
    try:
        result = safe_eval_expr(expression)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Path Traversal in SQL
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    VULNERABILITY: Path Traversal + SQL Injection
    Attacker can read arbitrary files and execute SQL
    """
    try:
        with open(filepath, 'r') as f:
            sql_content = f.read()

        cursor = db_conn.cursor()
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": filepath}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
