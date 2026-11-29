import sys
import os
import time
from typing import Dict, Any, Optional, List
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

sys.path.append(r"C:\SOC-AI-Lab")

from splunk.client import SplunkClient
from scenarios.manager import ScenarioManager
from simulations.runner import SimulationRunner
from controller.emergency_stop import EmergencyStopController
from shift.queue import ShiftQueue
from shift.metrics import ShiftMetrics
from shift.handover import HandoverReportGenerator
from shift.progression import ProgressionManager
from agent.adversary_bot import AdversaryBot

app = FastAPI(title="AI SOC Cyber Range - Hacker HUD & Learning Edition")

splunk_client = SplunkClient()
scenario_mgr = ScenarioManager()
sim_runner = SimulationRunner()
shift_queue = ShiftQueue()
progression_mgr = ProgressionManager()
adversary_bot = AdversaryBot(shift_queue=shift_queue)

class SimulateRequest(BaseModel):
    scenario_id: str
    approved: bool

class SearchRequest(BaseModel):
    spl: str
    earliest_time: Optional[str] = "-24h"

class SubmitVerdictRequest(BaseModel):
    ticket_id: str
    verdict: str
    action: str
    notes: str
    event_code: Optional[str] = ""
    process_or_user: Optional[str] = ""
    spl_query: Optional[str] = ""

class AdversaryStartRequest(BaseModel):
    speed_seconds: int = 25

@app.get("/api/status")
def get_status():
    conn = splunk_client.test_connection()
    tickets = shift_queue.list_tickets()
    prog = progression_mgr.evaluate_progression(tickets)
    return {
        "emergency_stop": EmergencyStopController.is_triggered(),
        "adversary_running": adversary_bot.is_running,
        "splunk": conn,
        "scenarios_count": len(scenario_mgr.list_scenarios()),
        "tickets_count": len(tickets),
        "open_tickets": len(shift_queue.list_tickets(status_filter="Open")),
        "progression": prog
    }

@app.post("/api/adversary/start")
def start_adversary(req: AdversaryStartRequest):
    return adversary_bot.start_campaign(speed_seconds=req.speed_seconds)

@app.post("/api/adversary/stop")
def stop_adversary():
    return adversary_bot.stop_campaign()

@app.get("/api/adversary/status")
def get_adversary_status():
    return adversary_bot.get_status()

@app.get("/api/scenarios")
def list_scenarios():
    return scenario_mgr.list_scenarios()

@app.post("/api/simulate")
def run_simulation(req: SimulateRequest):
    if not req.approved:
        raise HTTPException(status_code=400, detail="Approval required before execution")
    res = sim_runner.execute_scenario(req.scenario_id, auto_verify=True)
    return res

@app.get("/api/shift/tickets")
def list_tickets(difficulty: Optional[str] = None, status: Optional[str] = None):
    return shift_queue.list_tickets(status_filter=status, difficulty_filter=difficulty)

@app.post("/api/shift/claim/{ticket_id}")
def claim_ticket(ticket_id: str):
    t = shift_queue.claim_ticket(ticket_id)
    if not t:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return t

@app.post("/api/shift/submit")
def submit_investigation(req: SubmitVerdictRequest):
    evidence = {
        "event_code": req.event_code,
        "process_or_user": req.process_or_user,
        "spl_query_used": req.spl_query
    }
    result = shift_queue.submit_investigation(
        ticket_id=req.ticket_id,
        verdict=req.verdict,
        action=req.action,
        notes=req.notes,
        evidence=evidence
    )
    # Refresh progression stats
    tickets = shift_queue.list_tickets()
    prog = progression_mgr.evaluate_progression(tickets)
    result["progression"] = prog
    return result

@app.post("/api/shift/search")
def run_search(req: SearchRequest):
    events = splunk_client.search_oneshot(req.spl, earliest_time=req.earliest_time or "-24h")
    return {"query": req.spl, "count": len(events), "results": events}

@app.get("/api/shift/metrics")
def get_metrics():
    tickets = shift_queue.list_tickets()
    return ShiftMetrics.calculate(tickets)

@app.post("/api/shift/handover")
def generate_handover():
    tickets = shift_queue.list_tickets()
    return HandoverReportGenerator.generate(tickets)

@app.post("/api/emergency_stop")
def toggle_emergency_stop():
    if EmergencyStopController.is_triggered():
        EmergencyStopController.reset()
        return {"status": "NORMAL", "message": "Emergency Stop Cleared"}
    else:
        EmergencyStopController.trigger()
        adversary_bot.stop_campaign()
        return {"status": "STOPPED", "message": "Emergency Stop Active"}

# =============================================================================
# LEARNING MODE & PROGRESSION ENDPOINTS
# =============================================================================

@app.get("/api/learning/progression")
def get_progression():
    tickets = shift_queue.list_tickets()
    return progression_mgr.evaluate_progression(tickets)

@app.post("/api/learning/toggle_override")
def toggle_override():
    return progression_mgr.toggle_admin_override()

@app.get("/api/learning/scenarios")
def get_learning_scenarios():
    tickets = shift_queue.list_tickets()
    categorized = {"Beginner": [], "Intermediate": [], "Advanced": []}
    for t in tickets:
        lvl = t.get("difficulty_level", "Beginner")
        if lvl in categorized:
            card = {
                "ticket_id": t["ticket_id"],
                "title": t["title"],
                "difficulty_level": lvl,
                "severity": t["severity"],
                "description": t["description"],
                "learning_objective": t.get("learning_objective", ""),
                "event_ids": t.get("event_ids", []),
                "sysmon_ids": t.get("sysmon_ids", []),
                "telemetry_source": t.get("telemetry_source", ""),
                "investigation_steps": t.get("investigation_steps", []),
                "expected_fields": t.get("expected_fields", []),
                "spl_concepts": t.get("spl_concepts", ""),
                "suggested_spl": t.get("suggested_spl", ""),
                "tutor_explanation": t.get("tutor_explanation", ""),
                "status": t.get("status", "Open")
            }
            categorized[lvl].append(card)
    return categorized

@app.get("/", response_class=HTMLResponse)
def index():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CYBER-RANGE // AI SOC ADVERSARY ARENA</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;800&family=Orbitron:wght@600;900&display=swap');

    :root {
      --bg: #030712;
      --card: #0b1120;
      --card-hover: #111a33;
      --border: #1e293b;
      --border-glow: #00f0ff33;
      --text: #e2e8f0;
      --cyan: #00f0ff;
      --matrix: #00ff66;
      --crimson: #ff003c;
      --amber: #f59e0b;
      --purple: #a855f7;
    }

    * {
      box-sizing: border-box;
      scrollbar-width: thin;
      scrollbar-color: var(--cyan) #090d16;
    }
    *::-webkit-scrollbar { width: 5px; height: 5px; }
    *::-webkit-scrollbar-track { background: #090d16; }
    *::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 2px; }
    *::-webkit-scrollbar-thumb:hover { background: var(--cyan); }

    body {
      margin: 0;
      font-family: 'JetBrains Mono', Consolas, monospace;
      background: var(--bg);
      background-image: 
        radial-gradient(ellipse at 50% 0%, rgba(0, 240, 255, 0.08) 0%, transparent 60%),
        linear-gradient(rgba(11, 17, 32, 0.4) 1px, transparent 1px),
        linear-gradient(90deg, rgba(11, 17, 32, 0.4) 1px, transparent 1px);
      background-size: 100% 100%, 30px 30px, 30px 30px;
      color: var(--text);
      display: flex;
      flex-direction: column;
      height: 100vh;
      overflow: hidden;
    }

    /* TOP CYBER HUD HEADER */
    header {
      background: rgba(11, 17, 32, 0.95);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid #00f0ff44;
      box-shadow: 0 0 15px rgba(0, 240, 255, 0.15);
      padding: 10px 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      z-index: 100;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .brand-title {
      font-family: 'Orbitron', sans-serif;
      font-size: 1.05rem;
      font-weight: 900;
      letter-spacing: 2px;
      color: var(--cyan);
      text-shadow: 0 0 10px rgba(0, 240, 255, 0.5);
    }
    .hud-chip {
      font-size: 0.68rem;
      padding: 3px 8px;
      border-radius: 3px;
      border: 1px solid var(--border);
      background: #060913;
      color: #94a3b8;
    }
    .hud-chip.active {
      border-color: var(--matrix);
      color: var(--matrix);
      text-shadow: 0 0 5px rgba(0, 255, 102, 0.4);
    }
    .hud-chip.chip-level {
      border-color: var(--cyan);
      color: var(--cyan);
      text-shadow: 0 0 5px rgba(0, 240, 255, 0.4);
      font-weight: 700;
    }

    /* NAV CONTROLS */
    .nav-btn-group {
      display: flex;
      gap: 8px;
      align-items: center;
    }
    .cyber-btn {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      font-weight: 600;
      padding: 6px 11px;
      border-radius: 4px;
      border: 1px solid var(--cyan);
      background: rgba(0, 240, 255, 0.1);
      color: var(--cyan);
      cursor: pointer;
      transition: all 0.2s ease;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    .cyber-btn:hover {
      background: var(--cyan);
      color: #000;
      box-shadow: 0 0 12px rgba(0, 240, 255, 0.6);
    }
    .cyber-btn.btn-learn {
      border-color: #38bdf8;
      background: rgba(56, 189, 248, 0.15);
      color: #38bdf8;
      box-shadow: 0 0 8px rgba(56, 189, 248, 0.25);
    }
    .cyber-btn.btn-learn:hover {
      background: #38bdf8;
      color: #000;
      box-shadow: 0 0 14px rgba(56, 189, 248, 0.7);
    }
    .cyber-btn.btn-red {
      border-color: var(--crimson);
      background: rgba(255, 0, 60, 0.15);
      color: var(--crimson);
    }
    .cyber-btn.btn-red:hover {
      background: var(--crimson);
      color: #fff;
      box-shadow: 0 0 12px rgba(255, 0, 60, 0.6);
    }
    .cyber-btn.btn-toggle {
      border-color: #475569;
      background: #0f172a;
      color: #94a3b8;
    }
    .cyber-btn.btn-toggle.toggled-on {
      border-color: var(--cyan);
      color: var(--cyan);
      box-shadow: 0 0 8px rgba(0, 240, 255, 0.3);
    }

    /* MAIN CONTAINER */
    .container {
      display: flex;
      flex: 1;
      overflow: hidden;
      position: relative;
    }

    .panel {
      background: rgba(11, 17, 32, 0.85);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      transition: width 0.3s cubic-bezier(0.4, 0, 0.2, 1), opacity 0.2s ease;
      overflow: hidden;
      position: relative;
    }
    .panel-left {
      width: 350px;
      min-width: 350px;
    }
    .panel-left.collapsed {
      width: 0 !important;
      min-width: 0 !important;
      border-right: none;
      padding: 0;
      opacity: 0;
      pointer-events: none;
    }

    .panel-right {
      width: 390px;
      min-width: 390px;
      border-right: none;
      border-left: 1px solid var(--border);
    }
    .panel-right.collapsed {
      width: 0 !important;
      min-width: 0 !important;
      border-left: none;
      padding: 0;
      opacity: 0;
      pointer-events: none;
    }

    .panel-inner {
      padding: 12px;
      height: 100%;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
    }

    .panel-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
      border-bottom: 1px solid #1e293b;
      padding-bottom: 8px;
    }
    .panel-header h3 {
      margin: 0;
      font-size: 0.85rem;
      letter-spacing: 1px;
      color: var(--cyan);
      text-transform: uppercase;
    }
    .close-btn {
      background: transparent;
      border: 1px solid #334155;
      color: #94a3b8;
      border-radius: 3px;
      padding: 2px 7px;
      font-size: 0.72rem;
      cursor: pointer;
    }
    .close-btn:hover {
      border-color: var(--crimson);
      color: var(--crimson);
    }

    /* DIFFICULTY SELECTOR FILTER TABS */
    .diff-filter-bar {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 4px;
      margin-bottom: 10px;
    }
    .diff-btn {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.64rem;
      font-weight: 600;
      padding: 5px 2px;
      border-radius: 3px;
      border: 1px solid #1e293b;
      background: #060913;
      color: #94a3b8;
      cursor: pointer;
      text-align: center;
      transition: all 0.2s ease;
      white-space: nowrap;
    }
    .diff-btn:hover {
      border-color: var(--cyan);
      color: #fff;
    }
    .diff-btn.active {
      background: rgba(0, 240, 255, 0.15);
      border-color: var(--cyan);
      color: var(--cyan);
      font-weight: 700;
      box-shadow: 0 0 8px rgba(0, 240, 255, 0.3);
    }

    /* CENTER WORKSPACE */
    .workspace {
      flex: 1;
      display: flex;
      flex-direction: column;
      height: 100%;
      overflow-y: auto;
      padding: 14px;
      background: rgba(3, 7, 18, 0.7);
    }

    /* METRICS HUD CARDS */
    .metrics-bar {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin-bottom: 12px;
    }
    .metric-card {
      background: #090e1a;
      border: 1px solid #1e293b;
      border-top: 2px solid var(--cyan);
      border-radius: 4px;
      padding: 8px 10px;
      text-align: center;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.4);
      position: relative;
    }
    .metric-value {
      font-family: 'Orbitron', sans-serif;
      font-size: 1.15rem;
      font-weight: 900;
      color: var(--cyan);
      text-shadow: 0 0 8px rgba(0, 240, 255, 0.4);
    }
    .metric-label {
      font-size: 0.64rem;
      color: #94a3b8;
      text-transform: uppercase;
      letter-spacing: 1px;
      margin-top: 2px;
    }

    /* ALERT CARDS */
    .card {
      background: #090e1a;
      border: 1px solid #1e293b;
      border-left: 3px solid #64748b;
      border-radius: 4px;
      padding: 9px 11px;
      margin-bottom: 8px;
      cursor: pointer;
      transition: all 0.2s ease;
    }
    .card:hover {
      border-color: var(--cyan);
      background: var(--card-hover);
      box-shadow: 0 0 10px rgba(0, 240, 255, 0.15);
    }
    .card.active {
      border-left: 3px solid var(--cyan);
      border-color: var(--cyan);
      background: #0d1527;
      box-shadow: 0 0 15px rgba(0, 240, 255, 0.25);
    }
    .card-title {
      font-size: 0.8rem;
      font-weight: 600;
      color: #f1f5f9;
      margin-bottom: 5px;
    }
    .card-meta {
      font-size: 0.68rem;
      color: #94a3b8;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 4px;
    }

    .badge {
      font-size: 0.62rem;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 2px;
      letter-spacing: 0.5px;
    }
    .badge-open { background: #1e293b; color: #94a3b8; border: 1px solid #475569; }
    .badge-prog { background: #451a03; color: #fde047; border: 1px solid #854d0e; }
    .badge-closed { background: #022c22; color: var(--matrix); border: 1px solid #065f46; }
    .badge-esc { background: #450a0a; color: #f87171; border: 1px solid var(--crimson); text-shadow: 0 0 4px #ff003c; }

    .badge-beg { background: rgba(0, 240, 255, 0.12); color: var(--cyan); border: 1px solid rgba(0, 240, 255, 0.4); }
    .badge-int { background: rgba(245, 158, 11, 0.12); color: var(--amber); border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-adv { background: rgba(168, 85, 247, 0.15); color: var(--purple); border: 1px solid rgba(168, 85, 247, 0.4); }

    /* SPL TUTOR BOX */
    .tutor-box {
      background: #050a14;
      border: 1px solid #1e3a5f;
      border-left: 3px solid #38bdf8;
      border-radius: 4px;
      padding: 10px 12px;
      margin-bottom: 12px;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.5);
    }
    .tutor-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      cursor: pointer;
      font-size: 0.75rem;
      font-weight: 700;
      color: #38bdf8;
      text-transform: uppercase;
      letter-spacing: 0.8px;
    }
    .tutor-content {
      margin-top: 8px;
      font-size: 0.73rem;
      line-height: 1.45;
      color: #cbd5e1;
    }
    .field-tag {
      display: inline-block;
      background: #0f172a;
      border: 1px solid #334155;
      color: #38bdf8;
      padding: 1px 6px;
      border-radius: 3px;
      font-size: 0.68rem;
      margin-right: 4px;
      margin-bottom: 4px;
    }

    /* HACKER TERMINAL FEED */
    .adversary-box {
      background: #02040a;
      border: 1px solid #1e293b;
      border-left: 2px solid var(--crimson);
      border-radius: 4px;
      padding: 10px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      height: 230px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 6px;
      box-shadow: inset 0 0 10px rgba(0, 0, 0, 0.8);
    }
    .log-attack { color: #f87171; font-weight: 700; }
    .log-attack_done { color: #fdba74; }
    .log-alert { color: var(--amber); font-weight: 700; text-shadow: 0 0 5px rgba(245, 158, 11, 0.4); }
    .log-info { color: #64748b; }
    .log-danger { color: var(--crimson); }

    /* INPUTS & CONTROLS */
    input, select, textarea {
      background: #060913;
      border: 1px solid #1e293b;
      color: #fff;
      font-family: 'JetBrains Mono', monospace;
      padding: 7px 9px;
      border-radius: 3px;
      font-size: 0.78rem;
      width: 100%;
    }
    input:focus, select:focus, textarea:focus {
      outline: none;
      border-color: var(--cyan);
      box-shadow: 0 0 8px rgba(0, 240, 255, 0.3);
    }

    /* CYBER TABLE */
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.74rem;
      margin-top: 8px;
    }
    th, td {
      border: 1px solid #1e293b;
      padding: 6px 9px;
      text-align: left;
    }
    th {
      background: #0d1527;
      color: var(--cyan);
      text-transform: uppercase;
      font-size: 0.68rem;
      letter-spacing: 1px;
    }
    tr:nth-child(even) { background: #060a14; }
    tr:hover { background: #0f172a; }

    /* MODAL FOR SOC LEARNING MODE */
    .modal-overlay {
      display: none;
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(3, 7, 18, 0.88);
      backdrop-filter: blur(8px);
      z-index: 1000;
      justify-content: center;
      align-items: center;
      padding: 20px;
    }
    .modal-box {
      background: #090e1a;
      border: 1px solid #00f0ff66;
      box-shadow: 0 0 25px rgba(0, 240, 255, 0.25);
      border-radius: 6px;
      width: 95%;
      max-width: 1200px;
      height: 88vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .modal-header {
      padding: 12px 18px;
      border-bottom: 1px solid #1e293b;
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: #060913;
    }
    .modal-tabs {
      display: flex;
      gap: 8px;
      padding: 10px 18px;
      border-bottom: 1px solid #1e293b;
      background: #080d18;
    }
    .modal-tab-btn {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem;
      font-weight: 700;
      padding: 6px 14px;
      border-radius: 4px;
      border: 1px solid #1e293b;
      background: #0b1120;
      color: #94a3b8;
      cursor: pointer;
      transition: all 0.2s ease;
    }
    .modal-tab-btn.active {
      border-color: var(--cyan);
      color: var(--cyan);
      background: rgba(0, 240, 255, 0.12);
      box-shadow: 0 0 8px rgba(0, 240, 255, 0.3);
    }
    .modal-body {
      flex: 1;
      padding: 16px 20px;
      overflow-y: auto;
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
      gap: 14px;
      align-content: start;
    }
    .learning-card {
      background: #060913;
      border: 1px solid #1e293b;
      border-top: 3px solid var(--cyan);
      border-radius: 4px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .learning-card:hover {
      border-color: var(--cyan);
      transform: translateY(-2px);
      box-shadow: 0 4px 14px rgba(0, 240, 255, 0.15);
    }
  </style>
</head>
<body>

  <!-- TOP HUD HEADER -->
  <header>
    <div class="brand">
      <div class="brand-title">CYBER-RANGE // AI ARENA</div>
      <div class="hud-chip active" id="splunkConnChip">SPLUNK: CONNECTED (276K+ EVENTS)</div>
      <div class="hud-chip chip-level" id="userLevelChip">LEVEL: BEGINNER (L1)</div>
      <div class="hud-chip" id="botStatusBadge">AI ADVERSARY: IDLE</div>
    </div>

    <!-- QUICK HUD CONTROLS & PANEL TOGGLES -->
    <div class="nav-btn-group">
      <button class="cyber-btn btn-learn" onclick="openLearningMode()" title="Open Dedicated SOC Learning Mode">
        🎓 [LEARNING MODE]
      </button>
      <button class="cyber-btn btn-toggle toggled-on" id="btnToggleLeft" onclick="togglePanel('left')" title="Toggle Alert Queue Panel">
        📋 [QUEUE]
      </button>
      <button class="cyber-btn btn-toggle toggled-on" id="btnToggleRight" onclick="togglePanel('right')" title="Toggle AI Hacker Panel">
        🤖 [AI HACKER]
      </button>
      <button class="cyber-btn" onclick="generateHandover()">Handover Report</button>
      <button class="cyber-btn btn-red" onclick="toggleStop()" id="btnStop">🚨 Emergency Kill</button>
    </div>
  </header>

  <!-- 3-PANE WORKSPACE -->
  <div class="container">

    <!-- 1. LEFT PANE: ALERT QUEUE (COLLAPSIBLE WITH DIFFICULTY FILTER) -->
    <div class="panel panel-left" id="panelLeft">
      <div class="panel-inner">
        <div class="panel-header">
          <h3>[ Alert Queue ]</h3>
          <div style="display: flex; gap: 6px;">
            <button class="close-btn" onclick="loadTickets()" title="Refresh Queue">⟳</button>
            <button class="close-btn" onclick="togglePanel('left')" title="Collapse Queue">◂ Hide</button>
          </div>
        </div>

        <!-- DIFFICULTY LEVEL SELECTOR FILTER (Beginner / Intermediate / Advanced / All) -->
        <div class="diff-filter-bar">
          <button class="diff-btn active" id="filterAll" onclick="setDifficultyFilter('All')">ALL</button>
          <button class="diff-btn" id="filterBeg" onclick="setDifficultyFilter('Beginner')">BEG (L1)</button>
          <button class="diff-btn" id="filterInt" onclick="setDifficultyFilter('Intermediate')">INT (L2)</button>
          <button class="diff-btn" id="filterAdv" onclick="setDifficultyFilter('Advanced')">ADV (L3)</button>
        </div>

        <div id="queueList" style="flex: 1; overflow-y: auto;">Loading threat queue...</div>
      </div>
    </div>

    <!-- 2. CENTER PANE: SOC INVESTIGATION & SPLUNK TERMINAL -->
    <div class="workspace">
      <!-- HUD KPI METRICS WITH PROGRESSION -->
      <div class="metrics-bar">
        <div class="metric-card">
          <div class="metric-value" id="mShiftScore">--</div>
          <div class="metric-label">Defense Score</div>
        </div>
        <div class="metric-card">
          <div class="metric-value" id="mAccuracy">--%</div>
          <div class="metric-label">Accuracy</div>
        </div>
        <div class="metric-card" style="border-top-color: var(--amber);">
          <div class="metric-value" id="mCurrentLevel" style="font-size:0.95rem; color:var(--amber);">BEGINNER</div>
          <div class="metric-label" id="mLevelProgress">0/3 Needed for L2</div>
        </div>
        <div class="metric-card" style="border-top-color: var(--purple);">
          <div class="metric-value" id="mSplSkills" style="font-size:0.95rem; color:var(--purple);">2/7 Mastered</div>
          <div style="margin-top: 2px;">
            <button class="cyber-btn" id="btnAdminUnlock" style="padding:2px 6px; font-size:0.6rem;" onclick="toggleAdminOverride()">🔓 Admin Unlock</button>
          </div>
        </div>
      </div>

      <!-- INCIDENT CASE WORKSPACE -->
      <div id="investigationArea" style="background: #090e1a; border: 1px solid #1e293b; border-radius: 4px; padding: 12px; margin-bottom: 14px;">
        <h3 style="margin: 0 0 6px 0; font-size: 0.92rem; color: var(--cyan);" id="curTitle">// SELECT AN INCIDENT FROM THE QUEUE TO COMMENCE TRIAGE</h3>
        <p style="font-size: 0.73rem; color: #94a3b8; margin: 0 0 10px 0;" id="curDesc">Select any alert from the queue. For beginner tutorials and step-by-step guidance, use the SPL Learning Assistance panel below.</p>

        <!-- 🎓 SPL LEARNING ASSISTANCE & TUTOR PANEL -->
        <div class="tutor-box" id="splTutorPanel" style="display: none;">
          <div class="tutor-header" onclick="toggleTutorCollapse()">
            <span id="tutorTitle">🎓 SPL Learning Assistance & Investigation Guide</span>
            <span id="tutorToggleIcon">▲ [Hide]</span>
          </div>
          <div class="tutor-content" id="tutorContent">
            <div style="margin-bottom: 6px;">
              <b style="color:var(--cyan);">[ What This Alert Means ]:</b>
              <span id="tutorMeaning">Event description...</span>
            </div>
            <div style="margin-bottom: 6px;">
              <b style="color:var(--cyan);">[ Event Codes Decoded ]:</b>
              <span id="tutorEventCodes">4625 = Windows Failed Logon</span>
            </div>
            <div style="margin-bottom: 6px;">
              <b style="color:var(--cyan);">[ Recommended Steps ]:</b>
              <div id="tutorSteps" style="margin-left: 12px; margin-top: 3px;"></div>
            </div>
            <div style="margin-bottom: 6px;">
              <b style="color:var(--cyan);">[ SPL Concepts to Learn ]:</b>
              <span id="tutorSPLConcepts" style="color:var(--matrix);">index=, EventCode=, table</span>
            </div>
            <div>
              <b style="color:var(--cyan);">[ Expected Evidence Fields ]:</b>
              <div id="tutorFields" style="margin-top: 4px;"></div>
            </div>
          </div>
        </div>

        <!-- TRIAGE VERDICT FORM -->
        <div id="investigationForm" style="display: none;">
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px;">
            <div>
              <label style="font-size: 0.68rem; color: var(--cyan); text-transform: uppercase;">Classification Verdict</label>
              <select id="vVerdict">
                <option value="True Positive">True Positive (Genuine Attack)</option>
                <option value="False Positive">False Positive (False Alarm / System Noise)</option>
                <option value="Benign True Positive">Benign True Positive (Authorized Benign Activity)</option>
                <option value="Needs Investigation">Needs Investigation (Inconclusive)</option>
              </select>
            </div>
            <div>
              <label style="font-size: 0.68rem; color: var(--cyan); text-transform: uppercase;">Incident Disposition</label>
              <select id="vAction">
                <option value="Escalate to Tier 2">Escalate to Tier 2 / Incident Response</option>
                <option value="Close as False Positive">Close as False Positive</option>
                <option value="Close as Benign">Close as Authorized Benign Activity</option>
              </select>
            </div>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px;">
            <input type="text" id="vEventCode" placeholder="Key EventCode (e.g. 4624, 4625, 4688, 1)">
            <input type="text" id="vProcessUser" placeholder="Artifact Process, Account or Destination IP">
          </div>
          <textarea id="vNotes" rows="2" placeholder="Analyst Triage Findings, Artifacts Correlated & Remediation Steps..."></textarea>
          <div style="margin-top: 10px; display: flex; justify-content: flex-end; gap: 8px;">
            <button class="cyber-btn" onclick="submitVerdict()">Submit Verdict & Triage Case</button>
          </div>
        </div>
      </div>

      <!-- SPLUNK REST QUERY TERMINAL -->
      <div style="background: #090e1a; border: 1px solid #1e293b; border-radius: 4px; padding: 12px; flex: 1; display: flex; flex-direction: column;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
          <h4 style="margin: 0; font-size: 0.78rem; color: var(--cyan); text-transform: uppercase;">// SPLUNK REST QUERY TERMINAL (index=windows)</h4>
          <div style="display: flex; gap: 8px; align-items: center;">
            <span style="font-size: 0.68rem; color: #94a3b8;">TIME:</span>
            <select id="splTimeRange" style="width: auto; padding: 3px 8px; font-size: 0.7rem;">
              <option value="-24h" selected>Last 24 Hours</option>
              <option value="-15m">Last 15 Minutes</option>
              <option value="-1h">Last 1 Hour</option>
              <option value="-7d">Last 7 Days</option>
              <option value="0">All Time</option>
            </select>
          </div>
        </div>
        <div class="search-bar" style="display: flex; gap: 8px; margin-bottom: 10px;">
          <input type="text" id="splInput" value="index=windows EventCode=4625 | table _time, EventCode, user, FailureReason">
          <button class="cyber-btn" onclick="runSearch()">Execute SPL</button>
        </div>
        <div id="searchResults" style="flex: 1; overflow-y: auto;">
          <span style="font-size: 0.74rem; color: #64748b;">Select an alert from the queue to auto-load recommended SPL query, or type any custom query above.</span>
        </div>
      </div>
    </div>

    <!-- 3. RIGHT PANE: AUTONOMOUS AI HACKER (COLLAPSIBLE) -->
    <div class="panel panel-right" id="panelRight">
      <div class="panel-inner">
        <div class="panel-header">
          <h3 style="color: #f87171;">[ 🤖 AI Red Team Hacker ]</h3>
          <button class="close-btn" onclick="togglePanel('right')" title="Collapse AI Hacker">Hide ▸</button>
        </div>

        <p style="font-size: 0.68rem; color: #94a3b8; margin: 0 0 10px 0;">
          Autonomous threat actor emulating real-world tactics. Starts an automated attack campaign injecting real telemetry into Splunk.
        </p>

        <!-- BATTLE CONTROLS -->
        <div style="background: #060913; border: 1px solid #1e293b; border-radius: 4px; padding: 10px; margin-bottom: 12px;">
          <div style="display: flex; gap: 8px; margin-bottom: 8px;">
            <button class="cyber-btn" id="btnStartBot" style="flex: 1; border-color: var(--matrix); color: var(--matrix); background: rgba(0, 255, 102, 0.1);" onclick="startAdversary()">
              ▶ LAUNCH AI ATTACKS
            </button>
            <button class="cyber-btn btn-red" id="btnStopBot" style="flex: 1;" onclick="stopAdversary()">
              ⏸ HALT AI
            </button>
          </div>
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span style="font-size: 0.68rem; color: #94a3b8;">PACE:</span>
            <select id="botSpeed" style="width: auto; padding: 3px 6px; font-size: 0.68rem;">
              <option value="25" selected>Fast (Every 25s)</option>
              <option value="60">Realistic (Every 60s)</option>
              <option value="120">Relaxed (Every 2m)</option>
            </select>
          </div>
        </div>

        <!-- LIVE HACKER TERMINAL FEED -->
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
          <span style="font-size: 0.7rem; color: var(--cyan); text-transform: uppercase;">// Adversary Feed</span>
          <span style="font-size: 0.64rem; color: #64748b;" id="attackCount">Attacks: 0</span>
        </div>
        <div class="adversary-box" id="adversaryTerminal">
          <div class="log-info">[STANDBY] Click 'LAUNCH AI ATTACKS' to initiate autonomous threat campaign.</div>
        </div>

        <!-- MANUAL ATTACK SCENARIOS -->
        <div style="margin-top: 12px; font-size: 0.7rem; color: #94a3b8; text-transform: uppercase;">// Manual Injections</div>
        <div id="scenarioList" style="flex: 1; overflow-y: auto; max-height: 180px; margin-top: 6px;">Loading scenarios...</div>
      </div>
    </div>

  </div>

  <!-- 4. SOC LEARNING MODE MODAL OVERLAY -->
  <div class="modal-overlay" id="learningModal">
    <div class="modal-box">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:10px;">
          <span style="font-family:'Orbitron', sans-serif; font-size:1.05rem; color:var(--cyan); font-weight:900;">🎓 SOC LEARNING MODE</span>
          <span style="font-size:0.75rem; color:#94a3b8;">// Structured Beginner-to-Advanced SOC Analyst L1 Training</span>
        </div>
        <button class="close-btn" style="padding:4px 10px; font-size:0.85rem;" onclick="closeLearningMode()">✕ Close</button>
      </div>

      <div class="modal-tabs">
        <button class="modal-tab-btn active" id="tabL1" onclick="switchLearningTab('Beginner')">LEVEL 1: BEGINNER (10)</button>
        <button class="modal-tab-btn" id="tabL2" onclick="switchLearningTab('Intermediate')">LEVEL 2: INTERMEDIATE (10)</button>
        <button class="modal-tab-btn" id="tabL3" onclick="switchLearningTab('Advanced')">LEVEL 3: ADVANCED (10)</button>
        <button class="modal-tab-btn" id="tabSkills" onclick="switchLearningTab('Skills')">SPL SKILLS MATRIX</button>
      </div>

      <div class="modal-body" id="learningModalBody">
        <!-- Rendered dynamically -->
      </div>
    </div>
  </div>

  <!-- 5. TRIAGE EVALUATION FEEDBACK MODAL (WHAT WAS RIGHT / WRONG) -->
  <div class="modal-overlay" id="evalModal">
    <div class="modal-box" style="max-width:780px; height:auto; max-height:85vh; border-color:var(--cyan);">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:10px;">
          <span style="font-family:'Orbitron', sans-serif; font-size:1rem; color:var(--cyan); font-weight:900;" id="evalModalHeader">📊 TRIAGE EVALUATION REPORT</span>
          <span class="badge" id="evalScoreBadge" style="font-size:0.8rem; padding:4px 10px;">-- / 100</span>
        </div>
        <button class="close-btn" style="padding:4px 10px; font-size:0.85rem;" onclick="closeEvalModal()">✕ Close</button>
      </div>
      <div style="padding:18px; overflow-y:auto; display:flex; flex-direction:column; gap:14px;" id="evalModalBody">
        <!-- Rendered dynamically -->
      </div>
      <div style="padding:12px 18px; border-top:1px solid #1e293b; background:#060913; display:flex; justify-content:flex-end;">
        <button class="cyber-btn" onclick="closeEvalModal()">✔ Acknowledge & Continue Shift</button>
      </div>
    </div>
  </div>

  <script>
    let activeTicketId = null;
    let currentDifficultyFilter = 'All';
    let currentLearningTab = 'Beginner';
    let learningScenariosCache = null;
    let progressionData = null;

    // Panel Toggle Logic
    function togglePanel(side) {
      if (side === 'left') {
        const p = document.getElementById('panelLeft');
        const b = document.getElementById('btnToggleLeft');
        p.classList.toggle('collapsed');
        const isClosed = p.classList.contains('collapsed');
        b.classList.toggle('toggled-on', !isClosed);
        b.innerText = isClosed ? '📋 [SHOW QUEUE]' : '📋 [QUEUE]';
      } else if (side === 'right') {
        const p = document.getElementById('panelRight');
        const b = document.getElementById('btnToggleRight');
        p.classList.toggle('collapsed');
        const isClosed = p.classList.contains('collapsed');
        b.classList.toggle('toggled-on', !isClosed);
        b.innerText = isClosed ? '🤖 [SHOW HACKER]' : '🤖 [AI HACKER]';
      }
    }

    function toggleTutorCollapse() {
      const content = document.getElementById('tutorContent');
      const icon = document.getElementById('tutorToggleIcon');
      if (content.style.display === 'none') {
        content.style.display = 'block';
        icon.innerText = '▲ [Hide]';
      } else {
        content.style.display = 'none';
        icon.innerText = '▼ [Show Tutor]';
      }
    }

    function setDifficultyFilter(diff) {
      currentDifficultyFilter = diff;
      ['All', 'Beg', 'Int', 'Adv'].forEach(k => {
        const btn = document.getElementById('filter' + k);
        if (btn) btn.classList.remove('active');
      });
      if (diff === 'All') document.getElementById('filterAll').classList.add('active');
      else if (diff === 'Beginner') document.getElementById('filterBeg').classList.add('active');
      else if (diff === 'Intermediate') document.getElementById('filterInt').classList.add('active');
      else if (diff === 'Advanced') document.getElementById('filterAdv').classList.add('active');

      loadTickets();
    }

    async function loadStatus() {
      try {
        const res = await fetch('/api/status');
        const data = await res.json();
        document.getElementById('btnStop').innerText = data.emergency_stop ? "🚨 STOPPED (Reset)" : "🚨 Emergency Kill";
        if (data.splunk && data.splunk.status === 'connected') {
          document.getElementById('splunkConnChip').innerText = `SPLUNK: ONLINE (${data.splunk.total_events} EVENTS)`;
        }
        if (data.progression) {
          progressionData = data.progression;
          updateProgressionUI(data.progression);
        }
      } catch (e) {
        console.error(e);
      }
    }

    function updateProgressionUI(prog) {
      const chip = document.getElementById('userLevelChip');
      chip.innerText = `LEVEL: ${prog.current_level.toUpperCase()}`;
      document.getElementById('mCurrentLevel').innerText = prog.current_level.toUpperCase();

      const unlocked = prog.unlocked_levels || ["Beginner"];
      const isL2 = unlocked.includes("Intermediate");
      const isL3 = unlocked.includes("Advanced");

      const begDone = prog.completed_by_level.Beginner || 0;
      const intDone = prog.completed_by_level.Intermediate || 0;

      if (!isL2) {
        document.getElementById('mLevelProgress').innerText = `${begDone}/3 Beg Cases (${prog.accuracy_by_level.Beginner || 0}% Acc)`;
      } else if (!isL3) {
        document.getElementById('mLevelProgress').innerText = `${intDone}/3 Int Cases (${prog.accuracy_by_level.Intermediate || 0}% Acc)`;
      } else {
        document.getElementById('mLevelProgress').innerText = `All Tiers Unlocked! (Master)`;
      }

      // SPL Skills
      const mastered = (prog.spl_skills || []).filter(s => s.mastered).length;
      document.getElementById('mSplSkills').innerText = `${mastered}/7 Mastered`;

      // Admin button text
      const btnAdmin = document.getElementById('btnAdminUnlock');
      if (prog.admin_override) {
        btnAdmin.innerText = "🔒 Admin Lock (On)";
        btnAdmin.style.borderColor = "var(--matrix)";
        btnAdmin.style.color = "var(--matrix)";
      } else {
        btnAdmin.innerText = "🔓 Admin Unlock";
        btnAdmin.style.borderColor = "var(--cyan)";
        btnAdmin.style.color = "var(--cyan)";
      }
    }

    async function toggleAdminOverride() {
      const res = await fetch('/api/learning/toggle_override', { method: 'POST' });
      const data = await res.json();
      alert(`Admin Override: ${data.admin_override ? 'ENABLED (All levels unlocked)' : 'DISABLED (Progression enforced)'}`);
      loadStatus();
      loadTickets();
      if (document.getElementById('learningModal').style.display === 'flex') {
        renderLearningTab();
      }
    }

    async function pollAdversary() {
      try {
        const res = await fetch('/api/adversary/status');
        const data = await res.json();
        const badge = document.getElementById('botStatusBadge');
        if (data.is_running) {
          badge.innerText = `ADVERSARY: STRIKING (STAGE ${data.current_stage})`;
          badge.style.borderColor = 'var(--crimson)';
          badge.style.color = 'var(--crimson)';
          badge.style.textShadow = '0 0 6px #ff003c';
        } else {
          badge.innerText = 'ADVERSARY: IDLE';
          badge.style.borderColor = '#1e293b';
          badge.style.color = '#94a3b8';
          badge.style.textShadow = 'none';
        }

        document.getElementById('attackCount').innerText = `Attacks: ${data.attacks_launched || 0}`;

        const term = document.getElementById('adversaryTerminal');
        if (data.logs && data.logs.length > 0) {
          term.innerHTML = '';
          data.logs.forEach(l => {
            const row = document.createElement('div');
            row.className = 'log-' + (l.type || 'info');
            row.innerText = `[${l.time}] ${l.sender}: ${l.message}`;
            term.appendChild(row);
          });
          term.scrollTop = term.scrollHeight;
        }
      } catch (e) {
        console.error(e);
      }
    }

    async function startAdversary() {
      const speed = parseInt(document.getElementById('botSpeed').value);
      await fetch('/api/adversary/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ speed_seconds: speed })
      });
      alert(`AI Adversary Launched!\nAttacking lab every ${speed} seconds! Defend your SIEM!`);
      loadTickets();
      pollAdversary();
    }

    async function stopAdversary() {
      await fetch('/api/adversary/stop', { method: 'POST' });
      alert('AI Adversary Campaign Stopped.');
      pollAdversary();
    }

    async function loadMetrics() {
      try {
        const res = await fetch('/api/shift/metrics');
        const m = await res.json();
        document.getElementById('mShiftScore').innerText = m.shift_score || 0;
        document.getElementById('mAccuracy').innerText = (m.accuracy_percent || 0) + '%';
      } catch (e) {
        console.error(e);
      }
    }

    async function loadTickets() {
      try {
        let url = '/api/shift/tickets';
        if (currentDifficultyFilter && currentDifficultyFilter !== 'All') {
          url += `?difficulty=${currentDifficultyFilter}`;
        }
        const res = await fetch(url);
        const tickets = await res.json();
        const list = document.getElementById('queueList');
        list.innerHTML = '';

        if (!tickets || tickets.length === 0) {
          list.innerHTML = `<div style="font-size:0.75rem; color:#64748b; padding:10px;">No alerts match filter '${currentDifficultyFilter}'.</div>`;
          return;
        }

        tickets.forEach(t => {
          const badgeClass = t.status === 'Open' ? 'badge-open' : (t.status === 'In Progress' ? 'badge-prog' : (t.status === 'Escalated' ? 'badge-esc' : 'badge-closed'));
          const diffLvl = t.difficulty_level || 'Beginner';
          const diffBadgeClass = diffLvl === 'Beginner' ? 'badge-beg' : (diffLvl === 'Intermediate' ? 'badge-int' : 'badge-adv');

          const card = document.createElement('div');
          card.className = 'card ' + (t.ticket_id === activeTicketId ? 'active' : '');
          card.onclick = () => selectTicket(t);
          card.innerHTML = `
            <div class="card-title">${t.title}</div>
            <div class="card-meta">
              <span><b>${t.ticket_id}</b> • <span style="color:#f87171;">${t.severity}</span></span>
              <div style="display:flex; gap:4px;">
                <span class="badge ${diffBadgeClass}">${diffLvl}</span>
                <span class="badge ${badgeClass}">${t.status}</span>
              </div>
            </div>
          `;
          list.appendChild(card);
        });
        loadMetrics();
      } catch (e) {
        console.error(e);
      }
    }

    async function selectTicket(t) {
      activeTicketId = t.ticket_id;
      if (t.status === 'Open') {
        await fetch(`/api/shift/claim/${t.ticket_id}`, { method: 'POST' });
      }
      document.getElementById('curTitle').innerText = `// CASE FILE: ${t.ticket_id} [${t.title}] (${t.difficulty_level || 'Beginner'})`;
      document.getElementById('curDesc').innerText = `${t.description || t.artifact_summary} (Channel: ${t.telemetry_source})`;
      document.getElementById('investigationForm').style.display = 'block';

      // Update SPL Learning Tutor Panel
      const tutor = document.getElementById('splTutorPanel');
      tutor.style.display = 'block';
      document.getElementById('tutorTitle').innerText = `🎓 SPL TUTOR [${t.difficulty_level || 'Beginner'}]: ${t.title}`;
      document.getElementById('tutorMeaning').innerText = t.tutor_explanation || t.description;
      
      const evCodes = (t.event_ids || []).map(e => `EventID ${e}`).concat((t.sysmon_ids || []).map(s => `Sysmon ${s}`)).join(', ');
      document.getElementById('tutorEventCodes').innerText = evCodes || 'Windows / Sysmon Security Telemetry';

      const stepsDiv = document.getElementById('tutorSteps');
      stepsDiv.innerHTML = '';
      if (t.investigation_steps && t.investigation_steps.length > 0) {
        t.investigation_steps.forEach(st => {
          const sRow = document.createElement('div');
          sRow.style.marginBottom = '2px';
          sRow.innerText = `• ${st}`;
          stepsDiv.appendChild(sRow);
        });
      } else {
        stepsDiv.innerText = "• Search Splunk index=windows, inspect timestamp, process and user fields.";
      }

      document.getElementById('tutorSPLConcepts').innerText = t.spl_concepts || 'index=, EventCode=, table';

      const fieldsDiv = document.getElementById('tutorFields');
      fieldsDiv.innerHTML = '';
      const expFields = t.expected_fields || ['user', 'host', '_time'];
      expFields.forEach(f => {
        const tag = document.createElement('span');
        tag.className = 'field-tag';
        tag.innerText = f;
        fieldsDiv.appendChild(tag);
      });

      // Load Suggested SPL Query
      if (t.suggested_spl) {
        document.getElementById('splInput').value = t.suggested_spl;
        runSearch();
      }

      loadTickets();
    }

    async function submitVerdict() {
      if (!activeTicketId) return;
      const payload = {
        ticket_id: activeTicketId,
        verdict: document.getElementById('vVerdict').value,
        action: document.getElementById('vAction').value,
        notes: document.getElementById('vNotes').value,
        event_code: document.getElementById('vEventCode').value,
        process_or_user: document.getElementById('vProcessUser').value,
        spl_query: document.getElementById('splInput').value
      };

      const res = await fetch('/api/shift/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      showEvalModal(data);
      document.getElementById('investigationForm').style.display = 'none';
      document.getElementById('splTutorPanel').style.display = 'none';
      document.getElementById('vEventCode').value = '';
      document.getElementById('vProcessUser').value = '';
      document.getElementById('vNotes').value = '';
      document.getElementById('curTitle').innerText = '// SELECT AN INCIDENT FROM THE QUEUE TO COMMENCE TRIAGE';
      document.getElementById('curDesc').innerText = '';
      loadStatus();
      loadTickets();
    }

    function showEvalModal(data) {
      const score = data.case_score !== undefined ? data.case_score : (data.correct_classification ? 100 : 0);
      const badge = document.getElementById('evalScoreBadge');
      badge.innerText = `SCORE: ${score} / 100`;
      badge.className = 'badge ' + (score >= 70 ? 'badge-closed' : 'badge-esc');

      const rightList = (data.what_was_right || []).map(item => `<li style="color:#4ade80; margin-bottom:5px;">✔ ${item}</li>`).join('');
      const wrongList = (data.what_was_wrong || []).map(item => `<li style="color:#f87171; margin-bottom:5px;">✘ ${item}</li>`).join('');

      document.getElementById('evalModalBody').innerHTML = `
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; background:#060913; border:1px solid #1e293b; padding:10px 12px; border-radius:4px;">
          <div>
            <div style="font-size:0.68rem; color:#94a3b8; text-transform:uppercase;">Your Verdict</div>
            <div style="font-size:0.85rem; font-weight:700; color:${data.correct_classification ? 'var(--matrix)' : 'var(--crimson)'};">${data.analyst_verdict || '-'}</div>
          </div>
          <div>
            <div style="font-size:0.68rem; color:#94a3b8; text-transform:uppercase;">Actual Ground Truth</div>
            <div style="font-size:0.85rem; font-weight:700; color:var(--cyan);">${data.ground_truth || '-'}</div>
          </div>
        </div>

        <div style="background:#04150f; border:1px solid #065f46; border-left:3px solid var(--matrix); border-radius:4px; padding:10px 14px;">
          <div style="font-size:0.78rem; font-weight:700; color:var(--matrix); margin-bottom:6px;">🟢 WHAT YOU DID RIGHT (बरोबर केलेले मुद्दे):</div>
          <ul style="margin:0; padding-left:18px; font-size:0.75rem; line-height:1.4;">
            ${rightList || '<li style="color:#94a3b8;">No criteria matched on this submission.</li>'}
          </ul>
        </div>

        <div style="background:#1c0609; border:1px solid #7f1d1d; border-left:3px solid var(--crimson); border-radius:4px; padding:10px 14px;">
          <div style="font-size:0.78rem; font-weight:700; color:#f87171; margin-bottom:6px;">🔴 WHAT YOU DID WRONG / MISSED (चुकीचे किंवा राहिलेले मुद्दे):</div>
          <ul style="margin:0; padding-left:18px; font-size:0.75rem; line-height:1.4;">
            ${wrongList || '<li style="color:#4ade80;">🎉 Flawless investigation! Nothing missed!</li>'}
          </ul>
        </div>

        <div style="background:#050a14; border:1px solid #1e3a5f; border-left:3px solid #38bdf8; border-radius:4px; padding:10px 14px;">
          <div style="font-size:0.75rem; font-weight:700; color:#38bdf8; margin-bottom:4px;">🎓 SOC MENTOR DEBRIEF & RECOMMENDED ACTION:</div>
          <div style="font-size:0.73rem; color:#cbd5e1; margin-bottom:4px;"><b>Recommended Action:</b> ${data.recommended_action || 'Follow standard Tier 1 escalation playbook.'}</div>
          <div style="font-size:0.73rem; color:#94a3b8;">${data.tutor_debrief || ''}</div>
        </div>
      `;
      document.getElementById('evalModal').style.display = 'flex';
    }

    function closeEvalModal() {
      document.getElementById('evalModal').style.display = 'none';
    }

    async function runSearch() {
      const spl = document.getElementById('splInput').value;
      const earliest_time = document.getElementById('splTimeRange').value;
      const resContainer = document.getElementById('searchResults');
      resContainer.innerHTML = '<span style="color:var(--cyan);">>> Querying Splunk index=windows over REST pipeline...</span>';

      try {
        const res = await fetch('/api/shift/search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ spl, earliest_time })
        });
        const data = await res.json();
        if (!data.results || data.results.length === 0) {
          resContainer.innerHTML = `<p style="font-size:0.75rem; color:#f87171;">[!] Zero events returned in range (${earliest_time}). Switch to 'Last 24 Hours' or trigger an attack.</p>`;
          return;
        }
        let html = `<div style="font-size:0.74rem; color:var(--cyan); margin-bottom:6px;">>> Retrieved ${data.count} event(s) from Splunk:</div><table><thead><tr>`;
        const keys = Object.keys(data.results[0]).slice(0, 8);
        keys.forEach(k => html += `<th>${k}</th>`);
        html += `</tr></thead><tbody>`;
        data.results.slice(0, 20).forEach(row => {
          html += `<tr>`;
          keys.forEach(k => html += `<td>${row[k] || '-'}</td>`);
          html += `</tr>`;
        });
        html += `</tbody></table>`;
        resContainer.innerHTML = html;
      } catch (e) {
        resContainer.innerHTML = `<span style="color:var(--crimson);">Query Error: ${e}</span>`;
      }
    }

    async function loadScenarios() {
      try {
        const res = await fetch('/api/scenarios');
        const scs = await res.json();
        const list = document.getElementById('scenarioList');
        list.innerHTML = '';
        scs.forEach(s => {
          const d = document.createElement('div');
          d.className = 'card';
          d.innerHTML = `
            <div style="font-size:0.75rem; font-weight:600; color:var(--cyan);">${s.title}</div>
            <div style="font-size:0.65rem; color:#94a3b8; margin: 3px 0 6px 0;">${s.id} • Level ${s.level}</div>
            <button class="cyber-btn" style="padding:3px 8px; font-size:0.65rem;" onclick="triggerSim('${s.id}')">Inject Payload</button>
          `;
          list.appendChild(d);
        });
      } catch (e) {
        console.error(e);
      }
    }

    async function triggerSim(scId) {
      if (!confirm(`Approve benign injection '${scId}' on localhost?`)) return;
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario_id: scId, approved: true })
      });
      const data = await res.json();
      alert(`Payload Injected!\nVerified in Splunk: ${data.verification ? data.verification.verified : 'N/A'}\nEvents detected: ${data.verification ? data.verification.events_detected : 'N/A'}`);
      runSearch();
    }

    async function generateHandover() {
      const res = await fetch('/api/shift/handover', { method: 'POST' });
      const data = await res.json();
      alert(`Handover Report Generated!\nSaved at:\n${data.markdown_report}\nShift Score: ${data.metrics.shift_score}/100 (${data.metrics.grade})`);
    }

    async function toggleStop() {
      const res = await fetch('/api/emergency_stop', { method: 'POST' });
      const data = await res.json();
      alert(`Emergency Kill Status: ${data.status}`);
      loadStatus();
    }

    // =========================================================================
    // MODAL: SOC LEARNING MODE
    // =========================================================================

    async function openLearningMode() {
      document.getElementById('learningModal').style.display = 'flex';
      if (!learningScenariosCache) {
        const res = await fetch('/api/learning/scenarios');
        learningScenariosCache = await res.json();
      }
      renderLearningTab();
    }

    function closeLearningMode() {
      document.getElementById('learningModal').style.display = 'none';
    }

    function switchLearningTab(tab) {
      currentLearningTab = tab;
      ['L1', 'L2', 'L3', 'Skills'].forEach(k => {
        const b = document.getElementById('tab' + k);
        if (b) b.classList.remove('active');
      });
      if (tab === 'Beginner') document.getElementById('tabL1').classList.add('active');
      else if (tab === 'Intermediate') document.getElementById('tabL2').classList.add('active');
      else if (tab === 'Advanced') document.getElementById('tabL3').classList.add('active');
      else if (tab === 'Skills') document.getElementById('tabSkills').classList.add('active');

      renderLearningTab();
    }

    function renderLearningTab() {
      const body = document.getElementById('learningModalBody');
      body.innerHTML = '';

      if (currentLearningTab === 'Skills') {
        renderSkillsMatrix(body);
        return;
      }

      const unlocked = (progressionData && progressionData.unlocked_levels) || ["Beginner"];
      const isUnlocked = unlocked.includes(currentLearningTab);

      if (!isUnlocked) {
        body.innerHTML = `
          <div style="grid-column: 1 / -1; padding: 30px; text-align: center; background:#060913; border: 1px solid var(--crimson); border-radius: 6px;">
            <div style="font-size: 1.5rem; color: var(--crimson); font-weight: 900; margin-bottom: 8px;">🔒 LEVEL LOCKED: ${currentLearningTab.toUpperCase()}</div>
            <p style="font-size: 0.82rem; color: #cbd5e1; max-width: 600px; margin: 0 auto 16px auto;">
              To unlock ${currentLearningTab} SOC Alerts, you must demonstrate competence: complete at least 3 investigations in the previous tier with an accuracy of ≥ 70%.
            </p>
            <button class="cyber-btn" onclick="toggleAdminOverride()">🔓 Admin Override (Unlock All Tiers For Testing)</button>
          </div>
        `;
        return;
      }

      const scenarios = (learningScenariosCache && learningScenariosCache[currentLearningTab]) || [];
      scenarios.forEach(sc => {
        const card = document.createElement('div');
        card.className = 'learning-card';
        if (currentLearningTab === 'Intermediate') card.style.borderTopColor = 'var(--amber)';
        if (currentLearningTab === 'Advanced') card.style.borderTopColor = 'var(--purple)';

        const evs = (sc.event_ids || []).map(e => `WinEvent ${e}`).concat((sc.sysmon_ids || []).map(s => `Sysmon ${s}`)).join(' | ');

        card.innerHTML = `
          <div>
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
              <span style="font-size:0.7rem; font-weight:700; color:var(--cyan);">${sc.ticket_id}</span>
              <span class="badge ${sc.severity === 'Critical' ? 'badge-esc' : 'badge-open'}">${sc.severity}</span>
            </div>
            <div style="font-size:0.85rem; font-weight:700; color:#fff; margin-bottom:6px;">${sc.title}</div>
            <div style="font-size:0.72rem; color:#94a3b8; margin-bottom:8px;">${sc.description}</div>
            
            <div style="font-size:0.7rem; color:#38bdf8; margin-bottom:6px;">
              <b>Target Telemetry:</b> ${evs || sc.telemetry_source}
            </div>

            <div style="background:#040711; border:1px solid #1e293b; padding:6px 8px; border-radius:3px; margin-bottom:8px;">
              <div style="font-size:0.68rem; color:var(--matrix); font-weight:700; margin-bottom:2px;">[ Learning Objective ]:</div>
              <div style="font-size:0.68rem; color:#cbd5e1;">${sc.learning_objective}</div>
            </div>

            <div style="font-size:0.68rem; color:#94a3b8; margin-bottom:8px;">
              <b>Recommended SPL:</b> <code style="color:#fde047; font-size:0.65rem;">${sc.suggested_spl || 'index=windows...'}</code>
            </div>
          </div>

          <div style="margin-top:10px;">
            <button class="cyber-btn" style="width:100%; font-size:0.7rem; padding:6px;" onclick="launchLabTicket('${sc.ticket_id}')">
              🚀 Launch Scenario Lab / Triage Case
            </button>
          </div>
        `;
        body.appendChild(card);
      });
    }

    function renderSkillsMatrix(body) {
      const skills = (progressionData && progressionData.spl_skills) || [];
      let html = `
        <div style="grid-column: 1 / -1; background:#060913; border: 1px solid #1e293b; border-radius: 6px; padding: 16px;">
          <h3 style="margin: 0 0 10px 0; font-size: 0.95rem; color: var(--cyan);">// SOC L1 ANALYST SPL SKILLS COMPETENCY MATRIX</h3>
          <p style="font-size: 0.75rem; color: #94a3b8; margin: 0 0 14px 0;">Demonstrate search competence across 7 core Splunk investigation techniques to progress through ranks.</p>
          <table>
            <thead>
              <tr>
                <th>Skill Competency</th>
                <th>SPL Concepts & Syntax</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
      `;
      skills.forEach(s => {
        html += `
          <tr>
            <td style="font-weight:600; color:#fff;">${s.skill}</td>
            <td style="color:#fde047; font-family:'JetBrains Mono';">${s.concept}</td>
            <td>
              <span class="badge ${s.mastered ? 'badge-closed' : 'badge-open'}">
                ${s.mastered ? '✔ MASTERED' : 'IN PROGRESS'}
              </span>
            </td>
          </tr>
        `;
      });
      html += `</tbody></table></div>`;
      body.innerHTML = html;
    }

    async function launchLabTicket(ticketId) {
      closeLearningMode();
      // Select ticket directly
      const res = await fetch('/api/shift/tickets');
      const tickets = await res.json();
      const target = tickets.find(t => t.ticket_id === ticketId);
      if (target) {
        selectTicket(target);
      } else {
        alert(`Ticket ${ticketId} not found in active queue.`);
      }
    }

    // INITIALIZATION
    loadStatus();
    loadTickets();
    loadScenarios();
    pollAdversary();

    setInterval(() => {
      loadTickets();
      pollAdversary();
    }, 3000);
  </script>
</body>
</html>
"""