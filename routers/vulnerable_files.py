"""
OWASP A04:2021 - Insecure Design & Path Traversal
This module contains intentionally vulnerable code for testing purposes.
"""
from fastapi import APIRouter, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
import os
import shutil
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
    upload_dir = "/tmp/uploads"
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
    file_path = f"/tmp/{file.filename}"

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
async def extract_zip(filename: str, destination: str = "/tmp"):
    """
    VULNERABILITY: Zip Slip - No validation of extracted file paths
    Malicious zip can contain files with paths like ../../etc/cron.d/malicious
    """
    import zipfile

    try:
        with zipfile.ZipFile(filename, 'r') as zip_ref:
            # Vulnerable extraction without path validation
            zip_ref.extractall(destination)

        return {"message": "Files extracted", "destination": destination}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# VULNERABILITY: Insecure temporary file creation
@router.post("/create-temp")
async def create_temp_file(content: str):
    """
    VULNERABILITY: Predictable temporary file names
    Race condition vulnerability (TOCTOU)
    """
    import tempfile

    # Predictable file name
    temp_file = f"/tmp/tempfile_{os.getpid()}.txt"

    with open(temp_file, 'w') as f:
        f.write(content)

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
    base_dir = "/tmp/safe_files"
    file_path = os.path.join(base_dir, filename)

    # Vulnerable - follows symlinks
    if os.path.exists(file_path):
        with open(file_path, 'r') as f:
            return {"content": f.read()}

    raise HTTPException(status_code=404, detail="File not found")

# VULNERABILITY: Race condition (TOCTOU)
@router.post("/safe-write")
async def safe_write(filename: str, content: str):
    """
    VULNERABILITY: Time-of-check to time-of-use (TOCTOU) race condition
    File could be swapped between check and write
    """
    # Check if file exists
    if os.path.exists(filename):
        raise HTTPException(status_code=400, detail="File already exists")

    # Race condition window here - file could be created/replaced

    # Write file
    with open(filename, 'w') as f:
        f.write(content)

    return {"message": "File written"}

@router.post("/load-object")
async def load_pickle_file(filename: str):
    """
    Loads a serialized object from a pickle file with restricted unpickling.
    Uses a restricted unpickler that only allows safe built-in types to prevent
    arbitrary code execution from malicious pickle data.
    """
    import pickle
    import io

    class RestrictedUnpickler(pickle.Unpickler):
        """
        Custom unpickler that restricts deserialization to safe built-in types only.
        Prevents arbitrary code execution by blocking custom class instantiation.
        """
        # Whitelist of safe built-in types that cannot execute arbitrary code
        SAFE_MODULES = {
            'builtins': {
                'dict', 'list', 'tuple', 'set', 'frozenset',
                'str', 'bytes', 'bytearray',
                'int', 'float', 'complex', 'bool',
                'NoneType', 'type(None)'
            }
        }

        def find_class(self, module, name):
            """
            Override find_class to only allow whitelisted safe types.
            Raises UnpicklingError for any non-whitelisted classes.
            """
            # Allow only whitelisted built-in types
            if module == 'builtins' and name in self.SAFE_MODULES['builtins']:
                return super().find_class(module, name)

            # Block all other classes to prevent code execution
            raise pickle.UnpicklingError(
                f"Attempted to load disallowed class: {module}.{name}. "
                f"Only safe built-in types are permitted."
            )

    try:
        with open(filename, 'rb') as f:
            # Use restricted unpickler instead of pickle.load()
            unpickler = RestrictedUnpickler(f)
            obj = unpickler.load()
        return {"object": str(obj)}
    except pickle.UnpicklingError as e:
        raise HTTPException(
            status_code=400,
            detail=f"Unsafe pickle data rejected: {str(e)}"
        )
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
