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
import re

router = APIRouter(prefix="/vulnerable/search", tags=["vulnerable-search"])

# Safe expression evaluator to prevent code injection
class SafeExpressionEvaluator(ast.NodeVisitor):
    """
    Safely evaluates mathematical expressions using AST parsing.
    Only allows safe operations: arithmetic, comparisons, and whitelisted functions.
    """
    # Whitelist of safe operators
    SAFE_OPERATORS = {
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

    # Whitelist of safe functions
    SAFE_FUNCTIONS = {
        'abs': abs,
        'min': min,
        'max': max,
        'sum': sum,
        'round': round,
        'len': len,
        'int': int,
        'float': float,
        'str': str,
        'bool': bool,
        # Safe math functions
        'sqrt': math.sqrt,
        'pow': pow,
        'ceil': math.ceil,
        'floor': math.floor,
    }

    def eval(self, expression):
        """Evaluate an expression string safely."""
        try:
            node = ast.parse(expression, mode='eval')
            return self.visit(node.body)
        except Exception as e:
            raise ValueError(f"Invalid expression: {e}")

    def visit_Constant(self, node):
        """Handle constant values (numbers, strings, etc.)."""
        return node.value

    def visit_Num(self, node):
        """Handle numeric literals (for Python < 3.8 compatibility)."""
        return node.n

    def visit_Str(self, node):
        """Handle string literals (for Python < 3.8 compatibility)."""
        return node.s

    def visit_BinOp(self, node):
        """Handle binary operations (e.g., addition, multiplication)."""
        if type(node.op) not in self.SAFE_OPERATORS:
            raise ValueError(f"Unsafe operator: {type(node.op).__name__}")
        left = self.visit(node.left)
        right = self.visit(node.right)
        return self.SAFE_OPERATORS[type(node.op)](left, right)

    def visit_UnaryOp(self, node):
        """Handle unary operations (e.g., negation)."""
        if type(node.op) not in self.SAFE_OPERATORS:
            raise ValueError(f"Unsafe unary operator: {type(node.op).__name__}")
        operand = self.visit(node.operand)
        return self.SAFE_OPERATORS[type(node.op)](operand)

    def visit_Call(self, node):
        """Handle function calls (only whitelisted functions)."""
        if not isinstance(node.func, ast.Name):
            raise ValueError("Only simple function calls are allowed")
        func_name = node.func.id
        if func_name not in self.SAFE_FUNCTIONS:
            raise ValueError(f"Unsafe function: {func_name}")
        func = self.SAFE_FUNCTIONS[func_name]
        args = [self.visit(arg) for arg in node.args]
        return func(*args)

    def visit_List(self, node):
        """Handle list literals."""
        return [self.visit(item) for item in node.elts]

    def visit_Tuple(self, node):
        """Handle tuple literals."""
        return tuple(self.visit(item) for item in node.elts)

    def generic_visit(self, node):
        """Reject any unsupported node types."""
        raise ValueError(f"Unsafe operation: {type(node).__name__}")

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

# FIXED: Template Injection
@router.get("/render")
async def render_template(template: str):
    """
    FIXED: Replaced eval() with safe expression evaluation to prevent code injection
    Uses AST-based evaluator that only allows safe operations (arithmetic, whitelisted functions)
    """
    try:
        # Parse and evaluate expressions within the template safely
        evaluator = SafeExpressionEvaluator()

        # Find all {{expression}} patterns in the template
        def safe_eval_match(match):
            expr = match.group(1).strip()
            try:
                result = evaluator.eval(expr)
                return str(result)
            except Exception:
                return match.group(0)  # Return original if evaluation fails

        # Replace {{expression}} with evaluated results
        result = re.sub(r'\{\{(.+?)\}\}', safe_eval_match, template)
        return {"rendered": result}
    except Exception as e:
        return {"error": str(e)}

# FIXED: Code Injection
@router.post("/calculate")
async def calculate(expression: str):
    """
    FIXED: Replaced eval() with safe expression evaluation to prevent code injection
    Uses AST-based evaluator that only allows safe operations (arithmetic, whitelisted functions)
    """
    try:
        evaluator = SafeExpressionEvaluator()
        result = evaluator.eval(expression)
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
