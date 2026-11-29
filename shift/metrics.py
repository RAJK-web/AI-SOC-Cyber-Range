from typing import List, Dict, Any

class ShiftMetrics:
    @staticmethod
    def calculate(tickets: List[Dict[str, Any]]) -> Dict[str, Any]:
        closed_tickets = [t for t in tickets if t["status"] in ["Closed", "Escalated"] and t["analyst_verdict"]]
        total_closed = len(closed_tickets)
        total_tickets = len(tickets)

        if total_closed == 0:
            return {
                "total_tickets": total_tickets,
                "closed_count": 0,
                "open_count": total_tickets,
                "accuracy_percent": 0.0,
                "avg_mttd_seconds": 0.0,
                "avg_mttr_seconds": 0.0,
                "evidence_quality_score": 0.0,
                "shift_score": 0.0,
                "grade": "Incomplete"
            }

        # 1. MTTD & MTTR calculation
        mttd_list = []
        mttr_list = []
        correct_count = 0
        evidence_scores = []

        for t in closed_tickets:
            gen_time = t.get("generated_at") or 0
            claim_time = t.get("claimed_at") or gen_time
            close_time = t.get("closed_at") or claim_time

            mttd = max(0, claim_time - gen_time)
            mttr = max(0, close_time - claim_time)
            mttd_list.append(mttd)
            mttr_list.append(mttr)

            # Accuracy
            expected = t.get("ground_truth_classification", "").lower().strip()
            actual = (t.get("analyst_verdict") or "").lower().strip()
            if expected == actual:
                correct_count += 1

            # Evidence Quality (0-100)
            ev = t.get("analyst_evidence", {})
            score = 0
            if ev.get("event_code"): score += 30
            if ev.get("process_or_user"): score += 30
            if ev.get("spl_query_used"): score += 20
            if len(t.get("analyst_notes", "") or "") > 20: score += 20
            evidence_scores.append(score)

        avg_mttd = round(sum(mttd_list) / len(mttd_list), 1)
        avg_mttr = round(sum(mttr_list) / len(mttr_list), 1)
        accuracy = round((correct_count / total_closed) * 100, 1)
        avg_evidence = round(sum(evidence_scores) / len(evidence_scores), 1)

        # Composite Shift Score (0 - 100)
        # 45% Accuracy, 30% Evidence Quality, 25% Response Pacing
        pacing_score = 100.0 if avg_mttr < 180 else max(30.0, 100.0 - (avg_mttr - 180) * 0.2)
        shift_score = round((0.45 * accuracy) + (0.30 * avg_evidence) + (0.25 * pacing_score), 1)

        if shift_score >= 90:
            grade = "A+ (Senior L1 Ready)"
        elif shift_score >= 80:
            grade = "A (Competent L1 Analyst)"
        elif shift_score >= 70:
            grade = "B (Passing L1 Level)"
        elif shift_score >= 60:
            grade = "C (Needs Review)"
        else:
            grade = "F (Requires Remediation)"

        return {
            "total_tickets": total_tickets,
            "closed_count": total_closed,
            "open_count": total_tickets - total_closed,
            "accuracy_percent": accuracy,
            "avg_mttd_seconds": avg_mttd,
            "avg_mttr_seconds": avg_mttr,
            "avg_mttd_formatted": f"{int(avg_mttd // 60)}m {int(avg_mttd % 60)}s",
            "avg_mttr_formatted": f"{int(avg_mttr // 60)}m {int(avg_mttr % 60)}s",
            "evidence_quality_score": avg_evidence,
            "pacing_score": round(pacing_score, 1),
            "shift_score": shift_score,
            "grade": grade,
            "benchmark_note": "Simulated lab pace: target MTTD < 120s, MTTR < 300s. Enterprise production SLA is typically MTTD < 15m, MTTR < 45m."
        }
