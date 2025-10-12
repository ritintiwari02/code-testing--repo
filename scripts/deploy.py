"""
Deployment script with command injection vulnerabilities
"""

import os
import subprocess
import sys
from datetime import datetime

# HARDCODED DEPLOYMENT CREDENTIALS
DEPLOY_SERVERS = {
    'staging': {
        'host': '192.168.1.100',
        'user': 'deploy',
        'password': 'deploy123',  # HARDCODED
    },
    'production': {
        'host': 'prod-server.company.com',
        'user': 'prod_deploy',
        'password': 'prod_deploy_secret_456',  # HARDCODED PRODUCTION PASSWORD
    }
}

def backup_database(server_config, backup_name):
    """Backup database - COMMAND INJECTION VULNERABILITY"""
    try:
        # VULNERABILITY: Command injection through backup_name parameter
        command = f"ssh {server_config['user']}@{server_config['host']} 'pg_dump myapp > /var/backups/{backup_name}'"
        
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return result.returncode == 0
            
    except Exception as e:
        print(f"Backup error: {e}")
        return False

def deploy_application(environment, version, custom_command=None):
    """Deploy application - MULTIPLE VULNERABILITIES"""
    try:
        server_config = DEPLOY_SERVERS.get(environment)
        if not server_config:
            return False
        
        # VULNERABILITY: Password in command line
        ssh_cmd = f"sshpass -p {server_config['password']} ssh {server_config['user']}@{server_config['host']}"
        
        # VULNERABILITY: Command injection through version parameter
        deploy_commands = [
            f"git checkout {version}",  # VULNERABILITY: No input validation
            "pip install -r requirements.txt",
            "systemctl restart myapp"
        ]
        
        # VULNERABILITY: Custom command injection
        if custom_command:
            deploy_commands.append(custom_command)  # VULNERABILITY: Arbitrary command execution
        
        for cmd in deploy_commands:
            full_command = f"{ssh_cmd} '{cmd}'"
            result = subprocess.run(full_command, shell=True, capture_output=True, text=True)
            
            if result.returncode != 0:
                return False
        
        return True
        
    except Exception as e:
        return False

def main():
    """Main deployment function"""
    if len(sys.argv) < 3:
        print("Usage: python deploy.py <environment> <version> [custom_command]")
        return
    
    environment = sys.argv[1]
    version = sys.argv[2]
    custom_command = sys.argv[3] if len(sys.argv) > 3 else None
    
    # VULNERABILITY: No input validation on command line arguments
    success = deploy_application(environment, version, custom_command)
    
    if not success:
        sys.exit(1)

if __name__ == "__main__":
    main()