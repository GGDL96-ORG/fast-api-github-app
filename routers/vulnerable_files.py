"""
OWASP A04:2021 - Insecure Design & Path Traversal
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
import os
import shutil
import tempfile
from typing import Optional

router = APIRouter(prefix="/vulnerable/files", tags=["vulnerable-files"])

# VULNERABILITY: Path Traversal
@router.get("/read")
async def read_file(filename: str):
    """
    VULNERABILITY: Path Traversal - No validation of file path
    Attacker can use: ../../../../etc/passwd
    """
    try:
        # Directly using user input without validation
        with open(filename, 'r') as f:
            content = f.read()
        return {"filename": filename, "content": content}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Directory Traversal in file download
@router.get("/download")
async def download_file(filepath: str):
    """
    VULNERABILITY: Path Traversal in file downloads
    No validation that file is within allowed directory
    """
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="File not found")

    return FileResponse(filepath)

# VULNERABILITY: Unrestricted File Upload
@router.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    """
    VULNERABILITY: Unrestricted File Upload
    - No file type validation
    - No size limits
    - No malware scanning
    - Files stored in web-accessible directory
    """
    upload_dir = os.path.join(tempfile.gettempdir(), "uploads")
    os.makedirs(upload_dir, exist_ok=True)

    file_path = os.path.join(upload_dir, file.filename)

    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)

    return {
        "filename": file.filename,
        "path": file_path,
        "message": "File uploaded successfully"
    }

# VULNERABILITY: File upload with arbitrary extension
@router.post("/upload-script")
async def upload_script(file: UploadFile = File(...)):
    """
    VULNERABILITY: Allows uploading executable files
    Attacker can upload .php, .py, .sh files and execute them
    """
    file_path = os.path.join(tempfile.gettempdir(), file.filename)

    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)

    # Make file executable
    os.chmod(file_path, 0o777)

    return {
        "message": "Script uploaded and made executable",
        "path": file_path
    }

# VULNERABILITY: Zip Slip
@router.post("/extract-zip")
async def extract_zip(filename: str, destination: str = None):
    """
    VULNERABILITY: Zip Slip - No validation of extracted file paths
    Malicious zip can contain files with paths like ../../etc/cron.d/malicious
    """
    import zipfile

    if destination is None:
        destination = tempfile.gettempdir()

    try:
        with zipfile.ZipFile(filename, 'r') as zip_ref:
            # Vulnerable extraction without path validation
            zip_ref.extractall(destination)

        return {"message": "Files extracted", "destination": destination}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# FIXED: Secure temporary file creation using tempfile.mkstemp()
@router.post("/create-temp")
async def create_temp_file(content: str):
    """
    FIXED: Uses tempfile.mkstemp() for secure temporary file creation
    - Generates cryptographically random file names (prevents predictability)
    - Creates files with 0600 permissions (owner read/write only)
    - Atomic creation prevents race conditions (TOCTOU)
    """
    # Use mkstemp() for secure random name, proper permissions (0600), and atomic creation
    fd, temp_file = tempfile.mkstemp(suffix=".txt", text=True)

    try:
        # Write content using the file descriptor
        os.write(fd, content.encode('utf-8'))
    finally:
        # Always close the file descriptor
        os.close(fd)

    return {"path": temp_file, "content": content}

# VULNERABILITY: File deletion without validation
@router.delete("/delete")
async def delete_file(filepath: str):
    """
    VULNERABILITY: Arbitrary file deletion
    No validation - attacker can delete any file
    """
    try:
        os.remove(filepath)
        return {"message": f"File {filepath} deleted"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Insecure file permissions
@router.post("/create-config")
async def create_config(filename: str, config_data: dict):
    """
    VULNERABILITY: Creates files with world-readable permissions
    Sensitive configuration files should have restricted permissions
    """
    import json

    with open(filename, 'w') as f:
        json.dump(config_data, f)

    # Setting insecure permissions (world readable and writable)
    os.chmod(filename, 0o666)

    return {"message": "Config created", "permissions": "0666"}

# VULNERABILITY: Symlink following
@router.get("/read-secure")
async def read_secure_file(filename: str):
    """
    VULNERABILITY: Follows symbolic links
    Attacker can create symlink to sensitive files
    """
    base_dir = os.path.join(tempfile.gettempdir(), "safe_files")
    file_path = os.path.join(base_dir, filename)

    # Vulnerable - follows symlinks
    if os.path.exists(file_path):
        with open(file_path, 'r') as f:
            return {"content": f.read()}

    raise HTTPException(status_code=404, detail="File not found")

# FIXED: Atomic file creation prevents TOCTOU race condition
@router.post("/safe-write")
async def safe_write(filename: str, content: str):
    """
    FIXED: Atomic file creation using os.open() with O_CREAT|O_EXCL flags
    - O_EXCL ensures file is created only if it doesn't exist
    - Atomic operation prevents race conditions (no TOCTOU window)
    - Fails immediately if file already exists
    """
    try:
        # Atomic file creation: fails if file exists, no race condition window
        fd = os.open(filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, content.encode('utf-8'))
        finally:
            os.close(fd)
    except FileExistsError:
        raise HTTPException(status_code=400, detail="File already exists")

    return {"message": "File written"}

# VULNERABILITY: Insecure deserialization via file
@router.post("/load-object")
async def load_pickle_file(filename: str):
    """
    VULNERABILITY: Insecure deserialization from user-controlled file
    Can lead to arbitrary code execution
    """
    import pickle

    try:
        with open(filename, 'rb') as f:
            obj = pickle.load(f)
        return {"object": str(obj)}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: No rate limiting on file operations
@router.get("/list-directory")
async def list_directory(path: str):
    """
    VULNERABILITY: Directory listing without access control
    Can be used to enumerate server filesystem
    """
    try:
        files = os.listdir(path)
        return {"path": path, "files": files}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
