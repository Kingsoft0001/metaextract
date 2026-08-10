import shutil
import os
import time

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "cyber_suite.db")
BACKUP_DIR = os.path.join(BASE_DIR, "uploads", "backups")
os.makedirs(BACKUP_DIR, exist_ok=True)

def create_db_backup():
    if not os.path.exists(DB_PATH):
        print(f"❌ Error: Database file '{DB_PATH}' does not exist.")
        return False

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_filename = f"cyber_suite_backup_{timestamp}.db"
    target_path = os.path.join(BACKUP_DIR, backup_filename)

    shutil.copy2(DB_PATH, target_path)
    size_kb = round(os.path.getsize(target_path) / 1024, 2)
    print(f"[SUCCESS] Database Backup Completed! File: {backup_filename} ({size_kb} KB)")
    return target_path


if __name__ == "__main__":
    create_db_backup()
