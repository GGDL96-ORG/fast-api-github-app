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
    # Parameterized query - safe from SQL injection
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f"%{name}%",))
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
        result = eval(expression)
        return {"expression": expression, "result": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    Load and execute SQL from file using parameterized queries to prevent SQL injection.
    Note: Path traversal protection should be added separately.
    """
    try:
        # Security: Only allow pre-defined safe query templates
        # This prevents arbitrary SQL execution from files
        allowed_queries = {
            'list_products': ('SELECT * FROM products', []),
            'list_electronics': ('SELECT * FROM products WHERE category = ?', ['Electronics']),
            'list_furniture': ('SELECT * FROM products WHERE category = ?', ['Furniture']),
        }

        # Extract query name from filepath (e.g., 'queries/list_products.sql' -> 'list_products')
        query_name = os.path.splitext(os.path.basename(filepath))[0]

        if query_name not in allowed_queries:
            raise HTTPException(
                status_code=403,
                detail=f"Query '{query_name}' not in allowed list. Allowed: {list(allowed_queries.keys())}"
            )

        query, params = allowed_queries[query_name]

        cursor = db_conn.cursor()
        cursor.execute(query, params)
        results = cursor.fetchall()
        return {
            "message": "SQL executed",
            "file": filepath,
            "query": query,
            "results": results
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
