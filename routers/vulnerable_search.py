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
import math

router = APIRouter(prefix="/vulnerable/search", tags=["vulnerable-search"])

# Safe math expression evaluator
def safe_eval_expression(expr: str):
    """
    Safely evaluate mathematical expressions by parsing AST and allowing only safe operations.
    Prevents code injection while supporting arithmetic, comparison, and common math functions.
    """
    # Define allowed operations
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

    # Define allowed comparison operations
    safe_comparisons = {
        ast.Eq: operator.eq,
        ast.NotEq: operator.ne,
        ast.Lt: operator.lt,
        ast.LtE: operator.le,
        ast.Gt: operator.gt,
        ast.GtE: operator.ge,
    }

    # Define allowed functions
    safe_functions = {
        'abs': abs,
        'max': max,
        'min': min,
        'round': round,
        'sum': sum,
        'pow': pow,
        'sqrt': math.sqrt,
        'ceil': math.ceil,
        'floor': math.floor,
    }

    def eval_node(node):
        if isinstance(node, ast.Num):  # Number (Python 3.7 and earlier)
            return node.n
        elif isinstance(node, ast.Constant):  # Constant (Python 3.8+)
            if isinstance(node.value, (int, float)):
                return node.value
            raise ValueError(f"Unsupported constant type: {type(node.value)}")
        elif isinstance(node, ast.BinOp):  # Binary operation
            if type(node.op) not in safe_operators:
                raise ValueError(f"Unsupported operator: {type(node.op).__name__}")
            left = eval_node(node.left)
            right = eval_node(node.right)
            return safe_operators[type(node.op)](left, right)
        elif isinstance(node, ast.UnaryOp):  # Unary operation
            if type(node.op) not in safe_operators:
                raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
            operand = eval_node(node.operand)
            return safe_operators[type(node.op)](operand)
        elif isinstance(node, ast.Compare):  # Comparison
            if len(node.ops) != 1 or len(node.comparators) != 1:
                raise ValueError("Only simple comparisons are supported")
            if type(node.ops[0]) not in safe_comparisons:
                raise ValueError(f"Unsupported comparison: {type(node.ops[0]).__name__}")
            left = eval_node(node.left)
            right = eval_node(node.comparators[0])
            return safe_comparisons[type(node.ops[0])](left, right)
        elif isinstance(node, ast.Call):  # Function call
            if not isinstance(node.func, ast.Name):
                raise ValueError("Only simple function calls are supported")
            func_name = node.func.id
            if func_name not in safe_functions:
                raise ValueError(f"Function '{func_name}' is not allowed")
            args = [eval_node(arg) for arg in node.args]
            return safe_functions[func_name](*args)
        elif isinstance(node, ast.List):  # List literal
            return [eval_node(item) for item in node.elts]
        elif isinstance(node, ast.Tuple):  # Tuple literal
            return tuple(eval_node(item) for item in node.elts)
        else:
            raise ValueError(f"Unsupported expression type: {type(node).__name__}")

    try:
        parsed = ast.parse(expr, mode='eval')
        return eval_node(parsed.body)
    except SyntaxError as e:
        raise ValueError(f"Invalid expression syntax: {e}")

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

# VULNERABILITY: Template Injection
@router.get("/render")
async def render_template(template: str):
    """
    VULNERABILITY: Server-Side Template Injection (SSTI)
    Attacker can use: {{7*7}} or {{config.items()}}
    """
    try:
        # Using eval is extremely dangerous
        result = eval(f"f'{template}'")
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# VULNERABILITY: Code Injection
@router.post("/calculate")
async def calculate(expression: str):
    """
    VULNERABILITY: Code Injection via eval
    Attacker can execute arbitrary Python code
    Example: __import__('os').system('cat /etc/passwd')
    """
    try:
        result = safe_eval_expression(expression)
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
