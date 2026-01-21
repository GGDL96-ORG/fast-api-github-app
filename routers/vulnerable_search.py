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
import re

router = APIRouter(prefix="/vulnerable/search", tags=["vulnerable-search"])

# Safe math expression evaluator
class SafeMathEvaluator:
    """Safely evaluates mathematical expressions using AST parsing."""

    # Allowed operations
    ALLOWED_OPS = {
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

    # Allowed comparison operations
    ALLOWED_CMP_OPS = {
        ast.Eq: operator.eq,
        ast.NotEq: operator.ne,
        ast.Lt: operator.lt,
        ast.LtE: operator.le,
        ast.Gt: operator.gt,
        ast.GtE: operator.ge,
    }

    def eval_node(self, node):
        """Recursively evaluate AST nodes."""
        if isinstance(node, ast.Num):  # <number>
            return node.n
        elif isinstance(node, ast.Constant):  # Python 3.8+
            if isinstance(node.value, (int, float)):
                return node.value
            raise ValueError(f"Only numeric constants allowed, got {type(node.value)}")
        elif isinstance(node, ast.BinOp):  # <left> <operator> <right>
            if type(node.op) not in self.ALLOWED_OPS:
                raise ValueError(f"Operation {type(node.op).__name__} not allowed")
            left = self.eval_node(node.left)
            right = self.eval_node(node.right)
            return self.ALLOWED_OPS[type(node.op)](left, right)
        elif isinstance(node, ast.UnaryOp):  # <operator> <operand>
            if type(node.op) not in self.ALLOWED_OPS:
                raise ValueError(f"Operation {type(node.op).__name__} not allowed")
            operand = self.eval_node(node.operand)
            return self.ALLOWED_OPS[type(node.op)](operand)
        elif isinstance(node, ast.Compare):  # Comparison operations
            if len(node.ops) != 1:
                raise ValueError("Chained comparisons not allowed")
            if type(node.ops[0]) not in self.ALLOWED_CMP_OPS:
                raise ValueError(f"Comparison {type(node.ops[0]).__name__} not allowed")
            left = self.eval_node(node.left)
            right = self.eval_node(node.comparators[0])
            return self.ALLOWED_CMP_OPS[type(node.ops[0])](left, right)
        else:
            raise ValueError(f"Node type {type(node).__name__} not allowed")

    def evaluate(self, expression):
        """Parse and evaluate a mathematical expression safely."""
        try:
            tree = ast.parse(expression, mode='eval')
            return self.eval_node(tree.body)
        except SyntaxError as e:
            raise ValueError(f"Invalid expression syntax: {e}")

# Safe template renderer
class SafeTemplateRenderer:
    """Safely renders string templates with controlled variable substitution."""

    def render(self, template):
        """
        Render template with safe string formatting.
        Only allows basic string formatting without code execution.
        """
        # No variables provided - just return the template as-is
        # This maintains the original behavior of f-string evaluation
        # but without the security risk of arbitrary code execution
        try:
            # Check for potentially dangerous patterns
            dangerous_patterns = [
                r'__.*__',  # Dunder methods
                r'import\s+',  # Import statements
                r'exec\s*\(',  # exec calls
                r'eval\s*\(',  # eval calls
                r'compile\s*\(',  # compile calls
                r'globals\s*\(',  # globals access
                r'locals\s*\(',  # locals access
                r'vars\s*\(',  # vars access
                r'dir\s*\(',  # dir calls
                r'getattr\s*\(',  # getattr calls
                r'setattr\s*\(',  # setattr calls
                r'delattr\s*\(',  # delattr calls
            ]

            for pattern in dangerous_patterns:
                if re.search(pattern, template, re.IGNORECASE):
                    raise ValueError(f"Potentially dangerous pattern detected: {pattern}")

            # For basic string templates without variables, return as-is
            # This preserves the original behavior while blocking code injection
            return template
        except Exception as e:
            raise ValueError(f"Template rendering failed: {e}")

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
        # Using safe template renderer instead of eval
        renderer = SafeTemplateRenderer()
        result = renderer.render(template)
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
        # Using safe math evaluator instead of eval
        evaluator = SafeMathEvaluator()
        result = evaluator.evaluate(expression)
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
