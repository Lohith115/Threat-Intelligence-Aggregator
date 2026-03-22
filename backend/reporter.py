import uuid
from datetime import datetime
from typing import Dict, Any, List

class ThreatReporter:
    """
    Generates structured reports from investigation results.
    """
    def generate_report(self, investigation_result: Dict) -> Dict[str, Any]:
        """
        Takes output from aggregator.investigate_*() and returns a structured report.
        """
        if "error" in investigation_result:
            return investigation_result

        verdict = investigation_result.get("verdict", "UNKNOWN")
        threat_score = investigation_result.get("threat_score", 0)
        
        return {
            "report_id": str(uuid.uuid4()),
            "generated_at": datetime.now().isoformat(),
            "query": investigation_result.get("query"),
            "type": investigation_result.get("type"),
            "verdict": verdict,
            "threat_score": threat_score,
            "risk_level": self._get_risk_level(threat_score),
            "summary": investigation_result.get("summary"),
            "source_details": investigation_result.get("sources"),
            "recommendations": self._get_recommendations(verdict, investigation_result.get("sources", {})),
            "iocs": {
                "ips": [investigation_result.get("query")] if investigation_result.get("type") == "ip" else [],
                "domains": [investigation_result.get("query")] if investigation_result.get("type") == "domain" else [],
                "hashes": [investigation_result.get("query")] if investigation_result.get("type") == "hash" else []
            }
        }

    def _get_risk_level(self, score: int) -> str:
        if score >= 90: return "CRITICAL"
        if score >= 70: return "HIGH"
        if score >= 40: return "MEDIUM"
        if score >= 10: return "LOW"
        return "CLEAN"

    def _get_recommendations(self, verdict: str, results: Dict) -> List[str]:
        if verdict == "MALICIOUS":
            return [
                "Block this indicator at the firewall and web proxy immediately",
                "Search SIEM/logs for any historical connections to this indicator",
                "Identify and isolate any internal hosts that have communicated with this indicator",
                "File an incident report and initiate containment procedures",
                "Update local blocklists and endpoint protection policies"
            ]
        elif verdict == "SUSPICIOUS":
            return [
                "Enable enhanced monitoring for traffic related to this indicator",
                "Investigate the source and purpose of any identified connections",
                "Add this indicator to a temporary watchlist",
                "Verify if the activity aligns with known business requirements"
            ]
        else:
            return [
                "No immediate action required",
                "Continue standard monitoring and logging",
                "Periodic re-evaluation may be performed if context changes"
            ]
