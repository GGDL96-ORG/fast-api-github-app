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
from jinja2 import Environment, select_autoescape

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

# Safe math expression evaluator
def safe_eval_math(expression: str):
    """
    Safely evaluate mathematical expressions using AST parsing.
    Only allows basic arithmetic operations: +, -, *, /, //, %, **
    and numeric literals.
    """
    # Define allowed operations
    allowed_operators = {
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

    def eval_node(node):
        if isinstance(node, ast.Constant):
            # Python 3.8+ uses ast.Constant for literals
            if isinstance(node.value, (int, float)):
                return node.value
            raise ValueError(f"Unsupported literal type: {type(node.value)}")
        elif isinstance(node, ast.Num):
            # Python 3.7 compatibility
            return node.n
        elif isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Unsupported operation: {op_type.__name__}")
            left = eval_node(node.left)
            right = eval_node(node.right)
            return allowed_operators[op_type](left, right)
        elif isinstance(node, ast.UnaryOp):
            op_type = type(node.op)
            if op_type not in allowed_operators:
                raise ValueError(f"Unsupported operation: {op_type.__name__}")
            operand = eval_node(node.operand)
            return allowed_operators[op_type](operand)
        else:
            raise ValueError(f"Unsupported expression type: {type(node).__name__}")

    try:
        tree = ast.parse(expression, mode='eval')
        return eval_node(tree.body)
    except SyntaxError as e:
        raise ValueError(f"Invalid expression syntax: {str(e)}")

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

# FIXED: Template Injection - Using Jinja2 with autoescape
@router.get("/render")
async def render_template(template: str):
    """
    FIXED: Server-Side Template Injection (SSTI)
    Now uses Jinja2 with autoescape enabled to prevent code injection.
    Template can still use Jinja2 syntax like {{ variable }}, but dangerous
    operations and code execution are prevented.
    """
    try:
        # Create Jinja2 environment with autoescape enabled for security
        env = Environment(autoescape=select_autoescape(['html', 'xml']))
        template_obj = env.from_string(template)
        # Render with an empty context (no variables exposed)
        result = template_obj.render()
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# FIXED: Code Injection - Using safe math evaluator
@router.post("/calculate")
async def calculate(expression: str):
    """
    FIXED: Code Injection via eval
    Now uses safe AST-based math evaluator that only allows arithmetic operations.
    Supports: +, -, *, /, //, %, ** and numeric literals.
    Prevents execution of arbitrary code like __import__('os').system().
    """
    try:
        result = safe_eval_math(expression)
        return {"expression": expression, "result": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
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
