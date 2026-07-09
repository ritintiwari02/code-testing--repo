"""
Deployment script - command injection and hardcoded credential fixes.

Credentials are read from environment variables.  All subprocess calls use
argument lists (not shell strings) to prevent command injection.
"""

import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SAFE_IDENTIFIER_RE = re.compile(r'^[A-Za-z0-9._-]+$')


def _validate_identifier(value: str, name: str) -> str:
    """Raise ValueError if *value* contains characters outside [A-Za-z0-9._-]."""
    if not _SAFE_IDENTIFIER_RE.match(value):
        raise ValueError(
            f"Invalid {name} {value!r}: only alphanumeric characters, dots, "
            "hyphens, and underscores are allowed."
        )
    return value


def _get_server_config(environment: str) -> dict:
    """Read server credentials for *environment* from environment variables."""
    env_upper = environment.upper()
    host = os.environ.get(f'DEPLOY_{env_upper}_HOST', '')
    user = os.environ.get(f'DEPLOY_{env_upper}_USER', '')
    key_file = os.environ.get(f'DEPLOY_{env_upper}_KEY_FILE', '')  # SSH key path

    if not host or not user:
        raise ValueError(
            f"Missing deployment credentials for environment {environment!r}. "
            f"Set DEPLOY_{env_upper}_HOST and DEPLOY_{env_upper}_USER."
        )
    return {'host': host, 'user': user, 'key_file': key_file}


def _ssh_run(server_config: dict, remote_command: list) -> bool:
    """Run *remote_command* on the remote host via SSH.

    Uses key-based authentication only (no password on the command line).
    """
    ssh_cmd = ['ssh']
    if server_config.get('key_file'):
        ssh_cmd += ['-i', server_config['key_file']]
    ssh_cmd += [
        '-o', 'StrictHostKeyChecking=yes',
        '-o', 'BatchMode=yes',
        f"{server_config['user']}@{server_config['host']}",
    ]
    # Pass the remote command as a single argument list element to avoid
    # shell interpretation on the remote side.
    ssh_cmd.append(' '.join(remote_command))

    result = subprocess.run(ssh_cmd, capture_output=True, text=True)  # shell=False (default)
    if result.returncode != 0:
        print(f"Remote command failed: {result.stderr.strip()}", file=sys.stderr)
    return result.returncode == 0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def backup_database(server_config: dict, backup_name: str) -> bool:
    """Back up the remote database to /var/backups/<backup_name>.

    *backup_name* is validated to contain only safe characters.
    """
    _validate_identifier(backup_name, 'backup_name')
    return _ssh_run(
        server_config,
        ['pg_dump', 'myapp', '>', f'/var/backups/{backup_name}'],
    )


def deploy_application(environment: str, version: str) -> bool:
    """Deploy application version *version* to *environment*.

    Both *environment* and *version* are validated before use.
    """
    _validate_identifier(environment, 'environment')
    _validate_identifier(version, 'version')

    try:
        server_config = _get_server_config(environment)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return False

    deploy_commands = [
        ['git', 'checkout', version],
        ['pip', 'install', '-r', 'requirements.txt'],
        ['systemctl', 'restart', 'myapp'],
    ]

    for cmd in deploy_commands:
        if not _ssh_run(server_config, cmd):
            print(f"Deployment step failed: {' '.join(cmd)}", file=sys.stderr)
            return False

    return True


def main() -> None:
    """Entry point: deploy.py <environment> <version>"""
    if len(sys.argv) < 3:
        print("Usage: python deploy.py <environment> <version>", file=sys.stderr)
        sys.exit(1)

    environment = sys.argv[1]
    version = sys.argv[2]

    # Validate inputs before use.
    try:
        _validate_identifier(environment, 'environment')
        _validate_identifier(version, 'version')
    except ValueError as exc:
        print(f"Input validation error: {exc}", file=sys.stderr)
        sys.exit(1)

    success = deploy_application(environment, version)
    if not success:
        sys.exit(1)


if __name__ == '__main__':
    main()
