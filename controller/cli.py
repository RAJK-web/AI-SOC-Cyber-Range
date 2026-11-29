import sys
import os
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown

# Ensure base dir is in python path
sys.path.append(r"C:\SOC-AI-Lab")

from agent.dialog_manager import DialogManager
from shift.queue import ShiftQueue
from splunk.client import SplunkClient

console = Console()

def print_banner():
    banner_text = """
    ╔════════════════════════════════════════════════════════════════════╗
    ║       AI SOC CYBER RANGE & SHIFT SIMULATION LAB (L1 ANALYST)       ║
    ║   Windows 11  •  Splunk 10.4.0 (index=windows)  •  Sysmon v15.22   ║
    ╚════════════════════════════════════════════════════════════════════╝
    """
    console.print(Panel(banner_text, style="bold cyan", border_style="bright_blue"))
    console.print("[dim]Type natural language requests (e.g. 'simulate brute force', 'shift status', 'handover') or 'exit'.[/dim]\n")

def run_cli():
    print_banner()
    dm = DialogManager()
    queue = ShiftQueue()
    splunk = SplunkClient()

    # Health check
    conn = splunk.test_connection()
    if conn.get("status") == "connected":
        console.print(f"[green]✓ Connected to Splunk Enterprise REST API[/green] (index: [bold]{conn['index']}[/bold], total events: [bold]{conn['total_events']}[/bold])\n")
    else:
        console.print(f"[yellow]! Warning: Splunk REST API warning: {conn.get('message')}[/yellow]\n")

    while True:
        try:
            prompt_label = "SOC-Agent (Approve?)" if dm.pending_scenario else "SOC-Agent"
            user_input = console.input(f"[bold yellow]{prompt_label}> [/bold yellow]").strip()

            if not user_input:
                continue

            if user_input.lower() in ["exit", "quit", "q"]:
                console.print("[cyan]Exiting SOC Cyber Range. Happy Hunting![/cyan]")
                break

            # Process through AI Dialog Manager
            res = dm.process_message(user_input)
            reply = res.get("reply", "")

            # Render markdown nicely in terminal
            console.print("\n", Markdown(reply), "\n")

        except KeyboardInterrupt:
            console.print("\n[red]Interrupted. Type 'exit' to quit.[/red]")
        except Exception as e:
            console.print(f"\n[red]Error: {e}[/red]\n")

if __name__ == "__main__":
    run_cli()
