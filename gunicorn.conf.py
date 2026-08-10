import os
import multiprocessing

bind = "0.0.0.0:5000"
workers = multiprocessing.cpu_count() * 2 + 1
worker_class = "sync"
timeout = 60
keepalive = 5

accesslog = "logs/access.log"
errorlog = "logs/error.log"
loglevel = "info"

def on_starting(server):
    print("🚀 Production Gunicorn WSGI Server Starting on http://0.0.0.0:5000 ...")
