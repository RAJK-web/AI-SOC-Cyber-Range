import sys
import argparse

sys.path.append(r"C:\SOC-AI-Lab")

def main():
    parser = argparse.ArgumentParser(description="AI SOC Cyber Range & Shift Simulator")
    parser.add_argument("--web", action="store_true", help="Launch the Web Dashboard (FastAPI on Port 5050)")
    parser.add_argument("--cli", action="store_true", help="Launch the Interactive Terminal CLI")
    args = parser.parse_args()

    if args.web:
        import uvicorn
        from dashboard.app import app
        print("Starting AI SOC Cyber Range Web Dashboard on http://127.0.0.1:5050 ...")
        uvicorn.run(app, host="127.0.0.1", port=5050)
    else:
        # Default to CLI
        from controller.cli import run_cli
        run_cli()

if __name__ == "__main__":
    main()
