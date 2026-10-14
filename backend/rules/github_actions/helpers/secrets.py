"""Locate credential material in a workflow file."""
from typing import Any, Dict, Optional

from rules.common.lines import find_line_number

CLOUD_CREDENTIAL_KEYS = (
    "AWS_ACCESS_KEY", "AZURE_CLIENT", "GOOGLE_APPLICATION", "GCP_SA_KEY", "aws_access_key",
    "aws_secret", "azure_client_secret", "gcp_key", "service_account_key",
)


def find_cloud_credential_line(issue: Dict[str, Any], content: str) -> Optional[int]:
    """The first line in the issue's job that names a cloud credential."""
    for key in CLOUD_CREDENTIAL_KEYS:
        line = find_line_number(content, key, issue.get("job", ""))
        if line:
            return line
    return None
