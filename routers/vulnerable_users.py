"""
OWASP A01:2021 - Broken Access Control
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException, Request
from typing import Optional
import sqlite3

router = APIRouter(prefix="/vulnerable/users", tags=["vulnerable-users"])

# Simulated database
users_db = {
    "1": {"id": "1", "username": "admin", "email": "admin@example.com", "role": "admin", "ssn": "123-45-6789"},
    "2": {"id": "2", "username": "user1", "email": "user1@example.com", "role": "user", "ssn": "987-65-4321"},
    "3": {"id": "3", "username": "user2", "email": "user2@example.com", "role": "user", "ssn": "555-12-3456"},
}

# VULNERABILITY: No authentication or authorization checks
@router.get("/all")
async def get_all_users():
    """
    VULNERABILITY: Broken Access Control - No authentication required to view all users
    Anyone can access sensitive user data including SSN
    """
    return {"users": list(users_db.values())}

# VULNERABILITY: Insecure Direct Object Reference (IDOR)
@router.get("/{user_id}")
async def get_user(user_id: str):
    """
    VULNERABILITY: IDOR - Users can access any user's data by changing the user_id
    No check if the requester should have access to this user's data
    """
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    return users_db[user_id]

# VULNERABILITY: Missing function level access control
@router.delete("/{user_id}")
async def delete_user(user_id: str):
    """
    VULNERABILITY: Missing authorization - Any user can delete any account
    Should check if user is admin or is deleting their own account
    """
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    deleted_user = users_db.pop(user_id)
    return {"message": f"User {deleted_user['username']} deleted"}

# VULNERABILITY: Horizontal privilege escalation
@router.put("/{user_id}/role")
async def change_user_role(user_id: str, new_role: str):
    """
    VULNERABILITY: Any user can change any user's role to admin
    No authorization check to verify if user should be able to change roles
    """
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")

    users_db[user_id]["role"] = new_role
    return {"message": f"Role changed to {new_role}", "user": users_db[user_id]}

# VULNERABILITY: Mass assignment
@router.put("/{user_id}/update")
async def update_user(user_id: str, updates: dict):
    """
    VULNERABILITY: Mass assignment - Allows updating any field including sensitive ones
    User could change their own role, ID, or other protected fields
    """
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")

    # Directly updating with any provided fields - no validation
    users_db[user_id].update(updates)
    return {"message": "User updated", "user": users_db[user_id]}

# VULNERABILITY: Predictable resource location
@router.get("/admin/dashboard")
async def admin_dashboard():
    """
    VULNERABILITY: Security by obscurity - Admin endpoint with no actual auth check
    Attacker can guess the URL and access admin functionality
    """
    return {
        "message": "Admin Dashboard",
        "total_users": len(users_db),
        "admin_users": [u for u in users_db.values() if u["role"] == "admin"]
    }
