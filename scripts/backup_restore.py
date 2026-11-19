#!/usr/bin/env python3
"""
OpenLMS Backup and Restore Utility
"""
import argparse
import os
import sys
import subprocess
import shutil
from datetime import datetime
from pathlib import Path

def run_cmd(cmd, check=True):
    """Run a shell command."""
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}\n{result.stderr}")
    return result

def backup_sqlite(db_path: str, output_dir: Path) -> Path:
    """Backup SQLite database."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = output_dir / f"openlms_backup_{timestamp}.sql"
    
    # Use sqlite3 .dump for consistent backup
    cmd = f"sqlite3 {db_path} .dump > {output_file}"
    run_cmd(cmd)
    return output_file

def backup_postgres(db_url: str, output_dir: Path) -> Path:
    """Backup PostgreSQL database using pg_dump."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = output_dir / f"openlms_backup_{timestamp}.sql"
    
    # Parse connection string
    # postgresql://user:pass@host:port/dbname
    import urllib.parse
    parsed = urllib.parse.urlparse(db_url)
    host = parsed.hostname or 'localhost'
    port = parsed.port or 5432
    user = parsed.username
    password = parsed.password
    dbname = parsed.path.lstrip('/')
    
    env = os.environ.copy()
    env['PGPASSWORD'] = password or ''
    
    cmd = [
        'pg_dump',
        '-h', host,
        '-p', str(port),
        '-U', user,
        '-d', dbname,
        '-F', 'c',  # custom format
        '-f', str(output_file),
        '--no-owner',
        '--no-privileges'
    ]
    
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"pg_dump failed: {result.stderr}")
    
    return output_file

def backup_configs(config_dir: Path, output_dir: Path) -> Path:
    """Backup configuration files."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = output_dir / f"configs_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.tar.gz"
    
    import tarfile
    with tarfile.open(output_file, 'w:gz') as tar:
        tar.add(config_dir, arcname=os.path.basename(config_dir))
    
    return output_file

def restore_sqlite(sql_file: Path, db_path: str):
    """Restore SQLite database from SQL dump."""
    # Backup current database first
    backup_path = f"{db_path}.backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    shutil.copy2(db_path, backup_path)
    
    # Restore from SQL dump
    cmd = f"sqlite3 {db_path} < {sql_file}"
    subprocess.run(cmd, shell=True, check=True)

def restore_postgres(sql_file: Path, db_url: str):
    """Restore PostgreSQL database from custom format dump."""
    import urllib.parse
    parsed = urllib.parse.urlparse(db_url)
    host = parsed.hostname or 'localhost'
    port = parsed.port or 5432
    user = parsed.username
    password = parsed.password
    dbname = parsed.path.lstrip('/')
    
    env = os.environ.copy()
    env['PGPASSWORD'] = parsed.password or ''
    
    cmd = [
        'pg_restore',
        '-h', host,
        '-p', str(parsed.port or 5432),
        '-U', parsed.username,
        '-d', parsed.path.lstrip('/'),
        '--clean',
        '--if-exists',
        '--no-owner',
        '--no-privileges',
        str(sql_file)
    ]
    
    env['PGPASSWORD'] = parsed.password or ''
    subprocess.run(cmd, env=env, check=True)

def main():
    parser = argparse.ArgumentParser(description="OpenLMS Backup/Restore Utility")
    subparsers = parser.add_subparsers(dest='command', required=True)
    
    # Backup command
    backup_parser = subparsers.add_parser('backup', help='Create backup')
    backup_parser.add_argument('--output-dir', type=Path, default=Path('./backups'),
                              help='Output directory for backups')
    backup_parser.add_argument('--include-configs', action='store_true',
                              help='Include configuration files in backup')
    
    # Restore command
    restore_parser = subparsers.add_parser('restore', help='Restore from backup')
    restore_parser.add_argument('backup_file', type=Path, help='Backup file to restore')
    restore_parser.add_argument('--force', action='store_true',
                               help='Force restore without confirmation')
    
    # List command
    list_parser = subparsers.add_parser('list', help='List available backups')
    list_parser.add_argument('--dir', type=Path, default=Path('./backups'),
                            help='Backup directory')
    
    args = parser.parse_args()
    
    if args.command == 'backup':
        backup_cmd(args)
    elif args.command == 'restore':
        restore_cmd(args)
    elif args.command == 'list':
        list_cmd(args)
    else:
        parser.print_help()

def backup_cmd(args):
    """Create a backup."""
    from openlms import config
    from openlms.db import init_db
    
    init_db()
    
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"openlms_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    backup_dir = output_dir / backup_name
    backup_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"Creating backup in {backup_dir}")
    
    # Backup database
    if config.DATABASE_URL.startswith('postgresql'):
        db_file = backup_postgres(config.DATABASE_URL, backup_dir)
    else:
        db_path = config.DATABASE_URL.replace('sqlite:///', '')
        db_file = backup_sqlite(db_path, backup_dir)
    
    print(f"Database backup: {db_file}")
    
    # Backup configs if requested
    if args.include_configs:
        config_dir = Path(os.getenv('OPENLMS_DATA_DIR', 'data')) / 'configs'
        if config_dir.exists():
            config_file = backup_configs(config_dir, backup_dir)
            print(f"Config backup: {config_file}")
    
    # Create manifest
    manifest = {
        'created_at': datetime.now().isoformat(),
        'database': str(db_file.name),
        'configs_included': args.include_configs,
    }
    import json
    with open(backup_dir / 'manifest.json', 'w') as f:
        json.dump(manifest, f, indent=2)
    
    # Create tar.gz
    import tarfile
    archive_path = output_dir / f"{backup_name}.tar.gz"
    with tarfile.open(archive_path, 'w:gz') as tar:
        tar.add(backup_dir, arcname=backup_name)
    
    # Clean up temporary directory
    shutil.rmtree(backup_dir)
    
    print(f"Backup created: {archive_path}")
    print(f"Size: {archive_path.stat().st_size / 1024 / 1024:.2f} MB")

def restore_cmd(args):
    """Restore from backup."""
    import tarfile
    
    if not args.force:
        confirm = input(f"This will restore from {args.backup_file}. Continue? (y/N): ")
        if confirm.lower() != 'y':
            print("Aborted.")
            return
    
    # Extract archive
    with tempfile.TemporaryDirectory() as tmpdir:
        with tarfile.open(args.backup_file, 'r:gz') as tar:
            tar.extractall(tmpdir)
        
        # Find backup directory
        backup_dirs = list(Path(tmpdir).iterdir())
        if not backup_dirs:
            raise RuntimeError("Invalid backup archive")
        backup_dir = backup_dirs[0]
        
        # Read manifest
        manifest_path = backup_dir / 'manifest.json'
        if manifest_path.exists():
            import json
            with open(manifest_path) as f:
                manifest = json.load(f)
            print(f"Restoring backup from {manifest.get('created_at', 'unknown')}")
        
        # Restore database
        from openlms import config

        db_file = backup_dir / manifest.get('database', 'openlms_backup.sql')
        if config.DATABASE_URL.startswith('postgresql'):
            restore_postgres(db_file, config.DATABASE_URL)
        else:
            db_path = config.DATABASE_URL.replace('sqlite:///', '')
            restore_sqlite(db_file, db_path)
        
        print("Restore completed successfully!")

def list_cmd(args):
    """List available backups."""
    backup_dir = args.dir
    if not backup_dir.exists():
        print("No backups directory found.")
        return
    
    backups = list(backup_dir.glob('*.tar.gz'))
    if not backups:
        print("No backups found.")
        return
    
    print(f"{'Name':<40} {'Size':>10}  {'Date'}")
    print("-" * 70)
    for backup in sorted(backups, key=lambda x: x.stat().st_mtime, reverse=True):
        size_mb = backup.stat().st_size / 1024 / 1024
        mtime = datetime.fromtimestamp(backup.stat().st_mtime).strftime('%Y-%m-%d %H:%M')
        print(f"{backup.name:<40} {size_mb:>8.2f} MB  {mtime}")

if __name__ == '__main__':
    import sys
    import argparse
    from datetime import datetime
    from pathlib import Path
    import tempfile
    import tarfile
    import urllib.parse
    
    main()