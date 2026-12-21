"""AgentGuard Main Entry Point.

This module provides the main entry point to run the AgentGuard application.
It starts the FastAPI backend server and optionally the Streamlit dashboard.

Usage:
    python main.py              # Start FastAPI backend only
    python main.py --dashboard  # Start both FastAPI backend and Streamlit dashboard

Environment Variables:
    AGENTGUARD_API_URL          # Backend API URL (default: http://127.0.0.1:8000)
    AGENTGUARD_API_HOST         # Backend host (default: 127.0.0.1)
    AGENTGUARD_API_PORT         # Backend port (default: 8000)
    AGENTGUARD_DEMO_EXECUTION_KEY  # Machine credential for internal demo workflows
    AGENTGUARD_EXTERNAL_ADMIN_KEY  # Admin key for external integration control plane
    AGENTGUARD_ENVIRONMENT      # Environment: development, production
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import AgentGuardConfigurationError, validate_server_configuration


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AgentGuard Runtime Security Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                      # Start FastAPI backend only
  python main.py --dashboard          # Start backend + Streamlit dashboard
  python main.py --port 8080          # Start on custom port
  python main.py --host 0.0.0.0       # Bind to all interfaces (dev only)

Environment:
  AGENTGUARD_API_URL            Backend API URL
  AGENTGUARD_API_HOST           Backend host (default: 127.0.0.1)
  AGENTGUARD_API_PORT           Backend port (default: 8000)
  AGENTGUARD_DEMO_EXECUTION_KEY Machine credential for demo workflows
  AGENTGUARD_EXTERNAL_ADMIN_KEY Admin key for external integrations
  AGENTGUARD_ENVIRONMENT        Environment: development|production
        """,
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Start Streamlit dashboard alongside FastAPI backend",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("AGENTGUARD_API_HOST", "127.0.0.1"),
        help="Backend host (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("AGENTGUARD_API_PORT", "8000")),
        help="Backend port (default: 8000)",
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Disable auto-reload for production",
    )
    parser.add_argument(
        "--dashboard-port",
        type=int,
        default=int(os.getenv("AGENTGUARD_DASHBOARD_PORT", "8501")),
        help="Streamlit dashboard port (default: 8501)",
    )
    return parser.parse_args()


def run_fastapi(host: str, port: int, reload: bool) -> subprocess.Popen:
    """Start the FastAPI backend server."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "api.app:app",
        "--host",
        host,
        "--port",
        str(port),
    ]
    if reload:
        cmd.append("--reload")

    print(f"[AgentGuard] Starting FastAPI backend on {host}:{port}...")
    print(f"[AgentGuard] Command: {' '.join(cmd)}")

    process = subprocess.Popen(
        cmd,
        env=env,
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    # Give the server a moment to start
    time.sleep(2)

    # Check if process is still alive
    if process.poll() is not None:
        stdout, _ = process.communicate()
        print(f"[AgentGuard] FastAPI failed to start:\n{stdout}")
        raise RuntimeError("FastAPI backend failed to start")

    print(f"[AgentGuard] FastAPI backend started (PID: {process.pid})")
    return process


def run_streamlit() -> subprocess.Popen:
    """Start the Streamlit dashboard."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        "dashboard/app.py",
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]

    print(f"[AgentGuard] Starting Streamlit dashboard...")
    print(f"[AgentGuard] Command: {' '.join(cmd)}")

    process = subprocess.Popen(
        cmd,
        env=env,
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    # Give the dashboard a moment to start
    time.sleep(3)

    if process.poll() is not None:
        stdout, _ = process.communicate()
        print(f"[AgentGuard] Streamlit failed to start:\n{stdout}")
        raise RuntimeError("Streamlit dashboard failed to start")

    print(f"[AgentGuard] Streamlit dashboard started (PID: {process.pid})")
    return process


def monitor_output(process: subprocess.Popen, name: str, stop_event: threading.Event):
    """Monitor and print subprocess output."""
    if process.stdout:
        for line in process.stdout:
            if stop_event.is_set():
                break
            print(f"[{name}] {line.rstrip()}")


def main() -> int:
    args = parse_args()

    print("=" * 60)
    print("AgentGuard Runtime Security Platform")
    print("=" * 60)
    print(f"Environment: {os.getenv('AGENTGUARD_ENVIRONMENT', 'development')}")
    print(f"Project Root: {PROJECT_ROOT}")
    print("=" * 60)

    # Validate server configuration
    try:
        validate_server_configuration()
    except AgentGuardConfigurationError as exc:
        print(f"[AgentGuard] Configuration error: {exc}")
        return 1

    # Determine if we should auto-reload (dev mode)
    environment = os.getenv("AGENTGUARD_ENVIRONMENT", "development").strip().lower()
    reload = not args.no_reload and environment == "development"

    processes = []
    stop_event = threading.Event()

    def signal_handler(signum, frame):
        print(f"\n[AgentGuard] Received signal {signum}, shutting down...")
        stop_event.set()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    try:
        # Start FastAPI backend
        fastapi_process = run_fastapi(args.host, args.port, reload)
        processes.append(("FastAPI", fastapi_process))

        # Start output monitoring thread for FastAPI
        fastapi_monitor = threading.Thread(
            target=monitor_output,
            args=(fastapi_process, "FastAPI", stop_event),
            daemon=True,
        )
        fastapi_monitor.start()

        # Start Streamlit dashboard if requested
        if args.dashboard:
            streamlit_process = run_streamlit()
            processes.append(("Streamlit", streamlit_process))

            streamlit_monitor = threading.Thread(
                target=monitor_output,
                args=(streamlit_process, "Streamlit", stop_event),
                daemon=True,
            )
            streamlit_monitor.start()

        print("\n[AgentGuard] All services started successfully!")
        print(f"[AgentGuard] FastAPI:  http://{args.host}:{args.port}")
        print(f"[AgentGuard] API Docs: http://{args.host}:{args.port}/docs")
        if args.dashboard:
            print(f"[AgentGuard] Dashboard: http://localhost:8501")
        print("\n[AgentGuard] Press Ctrl+C to stop all services.")
        print("=" * 60)

        # Wait for processes to finish or signal
        while not stop_event.is_set():
            # Check if any process has died
            for name, proc in processes:
                if proc.poll() is not None:
                    print(f"[AgentGuard] {name} process exited with code {proc.returncode}")
                    stop_event.set()
                    break
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[AgentGuard] Interrupted by user")
    except Exception as exc:
        print(f"\n[AgentGuard] Error: {exc}")
        return 1
    finally:
        print("\n[AgentGuard] Shutting down services...")
        stop_event.set()

        for name, proc in processes:
            if proc.poll() is None:
                print(f"[AgentGuard] Terminating {name} (PID: {proc.pid})...")
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    print(f"[AgentGuard] Force killing {name}...")
                    proc.kill()
                    proc.wait()

        print("[AgentGuard] All services stopped.")

    return 0


if __name__ == "__main__":
    sys.exit(main())