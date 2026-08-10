import time
import uuid
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, Callable, Optional, List

# CONCURRENT WORKER THREAD POOL (5 WORKERS)
executor = ThreadPoolExecutor(max_workers=5, thread_name_prefix="cyber_worker")

# TASK REGISTRY STORE
TASK_STORE: Dict[str, Dict[str, Any]] = {}
TASK_LOCK = threading.Lock()

def create_task_record(task_type: str, user_id: Optional[int] = None) -> str:
    task_id = f"task_{uuid.uuid4().hex[:8]}"
    with TASK_LOCK:
        TASK_STORE[task_id] = {
            "task_id": task_id,
            "task_type": task_type,
            "user_id": user_id,
            "status": "PENDING",
            "progress": 0,
            "result": None,
            "error": None,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "completed_at": None
        }
    return task_id

def update_task_progress(task_id: str, progress: int, status: str = "RUNNING", result: Optional[Any] = None, error: Optional[str] = None):
    with TASK_LOCK:
        if task_id in TASK_STORE:
            TASK_STORE[task_id]["progress"] = max(0, min(100, progress))
            TASK_STORE[task_id]["status"] = status
            if result is not None:
                TASK_STORE[task_id]["result"] = result
            if error is not None:
                TASK_STORE[task_id]["error"] = error
            if status in ["COMPLETED", "FAILED"]:
                TASK_STORE[task_id]["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

def get_task_status(task_id: str) -> Optional[Dict[str, Any]]:
    with TASK_LOCK:
        return TASK_STORE.get(task_id)

def get_all_tasks(limit: int = 50) -> List[Dict[str, Any]]:
    with TASK_LOCK:
        tasks = list(TASK_STORE.values())
        tasks.sort(key=lambda x: x["created_at"], reverse=True)
        return tasks[:limit]

# ENQUEUE WORKER TASK
def enqueue_background_task(task_type: str, func: Callable, *args, user_id: Optional[int] = None, **kwargs) -> str:
    task_id = create_task_record(task_type, user_id=user_id)

    def worker_wrapper():
        update_task_progress(task_id, 10, status="RUNNING")
        try:
            res = func(task_id, *args, **kwargs)
            update_task_progress(task_id, 100, status="COMPLETED", result=res)
        except Exception as e:
            update_task_progress(task_id, 100, status="FAILED", error=str(e))

    executor.submit(worker_wrapper)
    return task_id

# --- SAMPLE BACKGROUND JOBS ---
def async_heavy_recon_job(task_id: str, target: str) -> Dict[str, Any]:
    from tools.recon_engine import run_recon
    update_task_progress(task_id, 30, status="RUNNING")
    time.sleep(1)  # Simulate deep scan calculation
    update_task_progress(task_id, 70, status="RUNNING")
    result = run_recon(target)
    return result

def async_heavy_report_job(task_id: str, report_type: str) -> Dict[str, Any]:
    from tools.db import export_database_backup
    update_task_progress(task_id, 40, status="RUNNING")
    backup_data = export_database_backup()
    update_task_progress(task_id, 80, status="RUNNING")
    return {
        "report_title": f"Executive Security Audit Report - {report_type}",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_users_audited": len(backup_data.get("users", [])),
        "total_scan_logs": len(backup_data.get("scan_logs", [])),
        "data": backup_data
    }
