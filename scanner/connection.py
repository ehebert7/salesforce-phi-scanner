"""
Salesforce connection using SF CLI authentication.

Leverages existing `sf` CLI authentication - no credential storage needed.
"""

import json
import os
import platform
import shutil
import subprocess
import requests
from typing import Dict, Optional, Any
from dataclasses import dataclass


def _find_sf_cli() -> str:
    """Find the sf CLI executable path."""
    # Try to find sf in PATH
    sf_path = shutil.which("sf")
    if sf_path:
        return sf_path

    # Common Windows installation paths
    if platform.system() == "Windows":
        common_paths = [
            os.path.expandvars(r"%ProgramFiles%\sfdx\bin\sf.cmd"),
            os.path.expandvars(r"%ProgramFiles%\sfdx\bin\sf"),
            os.path.expandvars(r"%LOCALAPPDATA%\sfdx\bin\sf.cmd"),
            os.path.expandvars(r"%APPDATA%\npm\sf.cmd"),
            r"C:\Program Files\sfdx\bin\sf.cmd",
        ]
        for path in common_paths:
            if os.path.exists(path):
                return path

    # Common Unix paths
    else:
        common_paths = [
            "/usr/local/bin/sf",
            os.path.expanduser("~/.local/bin/sf"),
            "/opt/sfdx/bin/sf",
        ]
        for path in common_paths:
            if os.path.exists(path):
                return path

    raise FileNotFoundError(
        "SF CLI not found. Install it with: npm install -g @salesforce/cli"
    )


@dataclass
class OrgInfo:
    """Salesforce org connection information."""
    instance_url: str
    access_token: str
    username: str
    org_id: str
    alias: Optional[str] = None


class SalesforceConnection:
    """Salesforce API client using SF CLI for authentication."""

    def __init__(self, org_alias: Optional[str] = None, api_version: str = "v62.0"):
        """
        Initialize connection using SF CLI auth.

        Args:
            org_alias: SF CLI org alias (e.g., 'myorg'). If None, uses default org.
            api_version: Salesforce API version (e.g., 'v62.0')
        """
        self.api_version = api_version
        self.org_info: Optional[OrgInfo] = None
        self._session = requests.Session()

        # Get org info from SF CLI
        self.org_info = self._get_org_info(org_alias)
        self._setup_session()

    def _get_org_info(self, org_alias: Optional[str] = None) -> OrgInfo:
        """Get org information from SF CLI."""
        try:
            sf_path = _find_sf_cli()
        except FileNotFoundError as e:
            raise ConnectionError(str(e))

        cmd = [sf_path, "org", "display", "--json"]
        if org_alias:
            cmd.extend(["--target-org", org_alias])

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                shell=(platform.system() == "Windows")
            )

            if result.returncode != 0:
                error_msg = result.stderr or result.stdout
                raise ConnectionError(f"SF CLI error: {error_msg}")

            data = json.loads(result.stdout)

            if data.get("status") != 0:
                raise ConnectionError(f"SF CLI error: {data.get('message', 'Unknown error')}")

            org_data = data.get("result", {})

            return OrgInfo(
                instance_url=org_data.get("instanceUrl", "").rstrip("/"),
                access_token=org_data.get("accessToken", ""),
                username=org_data.get("username", ""),
                org_id=org_data.get("id", ""),
                alias=org_alias or org_data.get("alias")
            )

        except subprocess.TimeoutExpired:
            raise ConnectionError("SF CLI command timed out")
        except json.JSONDecodeError as e:
            raise ConnectionError(f"Failed to parse SF CLI output: {e}")
        except FileNotFoundError:
            raise ConnectionError(
                "SF CLI not found. Install it with: npm install -g @salesforce/cli"
            )

    def _setup_session(self):
        """Configure requests session with auth headers."""
        self._session.headers.update({
            "Authorization": f"Bearer {self.org_info.access_token}",
            "Content-Type": "application/json"
        })

    @property
    def base_url(self) -> str:
        """Get base URL for REST API calls."""
        return f"{self.org_info.instance_url}/services/data/{self.api_version}"

    def query(self, soql: str, timeout: int = 30) -> Dict[str, Any]:
        """
        Execute a SOQL query.

        Args:
            soql: SOQL query string
            timeout: Request timeout in seconds

        Returns:
            Query results as dict with 'records' key
        """
        url = f"{self.base_url}/query"
        params = {"q": soql}

        try:
            response = self._session.get(url, params=params, timeout=timeout)

            if response.status_code == 401:
                raise ConnectionError("Session expired. Re-authenticate with: sf org login web")

            if response.status_code != 200:
                return {
                    "error": f"HTTP {response.status_code}",
                    "message": response.text[:200],
                    "records": []
                }

            return response.json()

        except requests.exceptions.Timeout:
            return {"error": "Timeout", "message": f"Query timed out after {timeout}s", "records": []}
        except requests.exceptions.RequestException as e:
            return {"error": "Request failed", "message": str(e), "records": []}

    def describe_object(self, object_name: str) -> Dict[str, Any]:
        """
        Get object metadata via describe API.

        Args:
            object_name: API name of the object

        Returns:
            Object describe result with fields, etc.
        """
        url = f"{self.base_url}/sobjects/{object_name}/describe"

        try:
            response = self._session.get(url, timeout=30)

            if response.status_code == 404:
                return {"error": "Not found", "message": f"Object {object_name} not found"}

            if response.status_code != 200:
                return {"error": f"HTTP {response.status_code}", "message": response.text[:200]}

            return response.json()

        except requests.exceptions.RequestException as e:
            return {"error": "Request failed", "message": str(e)}

    def get_objects(self) -> Dict[str, Any]:
        """
        Get list of all objects in the org.

        Returns:
            Dict with 'sobjects' key containing list of objects
        """
        url = f"{self.base_url}/sobjects"

        try:
            response = self._session.get(url, timeout=30)

            if response.status_code != 200:
                return {"error": f"HTTP {response.status_code}", "sobjects": []}

            return response.json()

        except requests.exceptions.RequestException as e:
            return {"error": str(e), "sobjects": []}

    def test_connection(self) -> bool:
        """Test if connection is valid."""
        result = self.get_objects()
        return "error" not in result

    def get_org_display_name(self) -> str:
        """Get a display name for the org."""
        if self.org_info.alias:
            return f"{self.org_info.alias} ({self.org_info.username})"
        return self.org_info.username


def list_authenticated_orgs() -> list:
    """List all orgs authenticated via SF CLI."""
    try:
        sf_path = _find_sf_cli()
        result = subprocess.run(
            [sf_path, "org", "list", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            shell=(platform.system() == "Windows")
        )

        if result.returncode != 0:
            return []

        data = json.loads(result.stdout)
        orgs = []

        # Combine scratch orgs and non-scratch orgs
        for org_list in [
            data.get("result", {}).get("scratchOrgs", []),
            data.get("result", {}).get("nonScratchOrgs", []),
            data.get("result", {}).get("sandboxes", []),
            data.get("result", {}).get("other", []),
        ]:
            for org in org_list:
                orgs.append({
                    "alias": org.get("alias", ""),
                    "username": org.get("username", ""),
                    "orgId": org.get("orgId", ""),
                    "instanceUrl": org.get("instanceUrl", ""),
                    "isDefaultUsername": org.get("isDefaultUsername", False),
                })

        return orgs

    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return []
