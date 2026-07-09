"""
Deployment script - command injection fixed, credentials from environment
"""

import os
import subprocess
import sys
import re
import shlex
from datetime import datetime

# Server configs from environment variables only
DEPLOY_SERVERS = {
    'staging': {
        'host': os.environ.get('STAGING_HOST', ''),
        'user': os.environ.get('STAGING_USER', 'deploy'),
        'key_file': os.environ.get('STAGING_SSH_KEY', '~/.ssh/id_rsa'),
    },
    'production': {
        'host': os.environ.get('PROD_HOST', ''),
        'user': os.environ.get('PROD_USER', 'prod_deploy'),
        'key_file': os.environ.get('PROD_SSH_KEY', '~/.ssh/id_rsa'),
    },
}

# Allowed semver-like version pattern (no shell metacharacters)
_VERSION_RE = re.compile(r'^[a-zA-Z0-9._\-]+$')
# Allowed environments
_ALLOWED_ENVS = {'staging', 'production'}


def _validate_version(version: str) -> bool:
    return bool(_VERSION_RE.match(version))


def _run_remote(server_config: dict, command: str) -> bool:
    """Run a single command on a remote host via SSH (no shell=True)."""
    ssh_args = [
        'ssh',
        '-i', server_config['key_file'],
        '-o', 'StrictHostKeyChecking=yes',
        f"{server_config['user']}@{server_config['host']}",
        command,
    ]
    result = subprocess.run(ssh_args, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Remote command failed: {result.stderr}", file=sys.stderr)
    return result.returncode == 0


def backup_database(server_config: dict, backup_name: str) -> bool:
    """Backup database - backup_name validated, no shell injection"""
    if not _VERSION_RE.match(backup_name):
        print("Invalid backup name", file=sys.stderr)
        return False
    return _run_remote(server_config, f"pg_dump myapp > /var/backups/{backup_name}")


def deploy_application(environment: str, version: str) -> bool:
    """Deploy application - inputs validated, no custom_command accepted"""
    if environment not in _ALLOWED_ENVS:
        print(f"Unknown environment: {environment}", file=sys.stderr)
        return False

    if not _validate_version(version):
        print(f"Invalid version string: {version}", file=sys.stderr)
        return False

    server_config = DEPLOY_SERVERS.get(environment)
    if not server_config or not server_config.get('host'):
        print(f"Server config missing for {environment}", file=sys.stderr)
        return False

    deploy_commands = [
        f"git checkout {shlex.quote(version)}",
        "pip install -r requirements.txt",
        "systemctl restart myapp",
    ]

    for cmd in deploy_commands:
        if not _run_remote(server_config, cmd):
            return False

    return True


def main():
    """Main deployment function"""
    if len(sys.argv) < 3:
        print("Usage: python deploy.py <environment> <version>")
        sys.exit(1)

    environment = sys.argv[1]
    version = sys.argv[2]

    success = deploy_application(environment, version)
    if not success:
        sys.exit(1)


if __name__ == "__main__":
    main()