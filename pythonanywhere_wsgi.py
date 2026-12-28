# Copy everything in this file into the WSGI file on PythonAnywhere.
# Change only the username on the next line.
USERNAME = "yourusername"

import os
import sys

os.environ["VAULT_LIVE"] = "1"  # HTTPS-only cookies and headers
os.environ["VAULT_DATA_DIR"] = f"/home/{USERNAME}/vault-data"  # kept outside the code

sys.path.insert(0, f"/home/{USERNAME}/secure-file-vault")

from app import create_app

application = create_app()
