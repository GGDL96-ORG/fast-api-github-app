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

# VULNERABILITY: SQL Injection via string concatenation
@router.get("/products")
async def search_products(name: str):
    """
    VULNERABILITY: SQL Injection - User input directly concatenated into SQL query
    Attacker can use: ' OR '1'='1 to bypass filters
    """
    cursor = db_conn.cursor()
    # Fixed: Using parameterized query to prevent SQL injection
    query = "SELECT * FROM products WHERE name LIKE ?"
    cursor.execute(query, (f'%{name}%',))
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
    # Fixed: Using parameterized query to prevent SQL injection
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

# VULNERABILITY: Path Traversal in SQL
@router.get("/load-sql")
async def load_sql_file(filepath: str):
    """
    VULNERABILITY: Path Traversal + SQL Injection
    Attacker can read arbitrary files and execute SQL
    """
    from pathlib import Path

    try:
        # Fixed: Validate filepath to prevent path traversal
        # Only allow files in sql_files directory with .sql extension
        safe_dir = Path("./sql_files").resolve()
        requested_path = Path(filepath).resolve()

        # Check if path is within safe directory
        try:
            requested_path.relative_to(safe_dir)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid file path")

        # Check file extension
        if requested_path.suffix != '.sql':
            raise HTTPException(status_code=400, detail="Only .sql files are allowed")

        with open(requested_path, 'r') as f:
            sql_content = f.read()

        # Fixed: Validate SQL content to prevent SQL injection
        # Only allow SELECT statements (read-only operations)
        sql_stripped = sql_content.strip().upper()
        if not sql_stripped.startswith('SELECT'):
            raise HTTPException(status_code=400, detail="Only SELECT statements are allowed")

        # Block dangerous keywords that could modify data or schema
        dangerous_keywords = ['DROP', 'DELETE', 'INSERT', 'UPDATE', 'ALTER', 'CREATE',
                              'EXEC', 'EXECUTE', 'GRANT', 'REVOKE', 'TRUNCATE', 'REPLACE']
        for keyword in dangerous_keywords:
            if keyword in sql_stripped:
                raise HTTPException(status_code=400, detail=f"SQL statement contains forbidden keyword: {keyword}")

        cursor = db_conn.cursor()
        # Fixed: Using execute() to maintain transaction control
        cursor.execute(sql_content)
        return {"message": "SQL executed", "file": filepath}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
