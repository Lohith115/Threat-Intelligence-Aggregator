import os
import logging
import ipaddress
import re
from datetime import datetime
from typing import Dict, Any, Optional, List

from sources.abuseipdb import AbuseIPDBClient
from sources.virustotal import VirusTotalClient
from sources.shodan import ShodanClient
from sources.alienvault import AlienVaultOTXClient
from cache import ThreatIntelCache

class ThreatIntelAggregator:
    """
    Core engine that aggregates threat intelligence from multiple sources.
    """
    def __init__(self):
        """Initialize all API clients and cache."""
        self.logger = logging.getLogger(self.__class__.__name__)
        
        # Initialize clients from environment variables
        self.clients = {
            "abuseipdb": AbuseIPDBClient(os.getenv("ABUSEIPDB_API_KEY", "YOUR_KEY")),
            "virustotal": VirusTotalClient(os.getenv("VIRUSTOTAL_API_KEY", "YOUR_KEY")),
            "shodan": ShodanClient(os.getenv("SHODAN_API_KEY", "YOUR_KEY")),
            "alienvault": AlienVaultOTXClient(os.getenv("ALIENVAULT_API_KEY", "YOUR_KEY"))
        }
        
        self.cache = ThreatIntelCache()

    def investigate_ip(self, ip: str) -> Dict[str, Any]:
        """
        Perform a comprehensive investigation of an IP address.
        """
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"error": f"Invalid IP address format: {ip}", "query": ip, "type": "ip"}

        results = {}
        # Query each source
        for name, client in self.clients.items():
            # Try cache first
            cached = self.cache.get("ip", ip, name)
            if cached:
                results[name] = cached
            else:
                # Query API
                data = client.check_ip(ip)
                if data.get("available", False):
                    self.cache.set("ip", ip, name, data)
                results[name] = data

        score = self._calculate_ip_score(results)
        verdict = self._get_verdict(score)
        
        return {
            "query": ip,
            "type": "ip",
            "verdict": verdict,
            "threat_score": score,
            "sources": results,
            "summary": self._build_summary(results, "ip", ip),
            "queried_at": datetime.now().isoformat()
        }

    def investigate_domain(self, domain: str) -> Dict[str, Any]:
        """
        Investigate a domain name.
        """
        # Simple domain validation
        if not re.match(r"^[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$", domain):
             return {"error": f"Invalid domain format: {domain}", "query": domain, "type": "domain"}

        results = {}
        # Only VirusTotal and AlienVault support domains in this setup
        for name in ["virustotal", "alienvault"]:
            client = self.clients[name]
            cached = self.cache.get("domain", domain, name)
            if cached:
                results[name] = cached
            else:
                data = client.check_domain(domain)
                if data.get("available", False):
                    self.cache.set("domain", domain, name, data)
                results[name] = data

        # Simplified scoring for domain
        score = 0
        if results.get("virustotal", {}).get("is_malicious"): score += 50
        if results.get("alienvault", {}).get("is_malicious"): score += 30
        
        return {
            "query": domain,
            "type": "domain",
            "verdict": self._get_verdict(score),
            "threat_score": score,
            "sources": results,
            "summary": self._build_summary(results, "domain", domain, score),
            "queried_at": datetime.now().isoformat()
        }

    def investigate_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Investigate a file hash (MD5, SHA1, or SHA256).
        """
        file_hash = file_hash.lower()
        if not re.match(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", file_hash):
            return {"error": "Invalid hash format. Must be MD5, SHA1, or SHA256.", "query": file_hash, "type": "hash"}

        results = {}
        # VirusTotal and AlienVault support hashes
        for name in ["virustotal", "alienvault"]:
            client = self.clients[name]
            cached = self.cache.get("hash", file_hash, name)
            if cached:
                results[name] = cached
            else:
                data = client.check_hash(file_hash)
                if data.get("available", False):
                    self.cache.set("hash", file_hash, name, data)
                results[name] = data

        score = 0
        if results.get("virustotal", {}).get("is_malicious"): score += 70
        if results.get("alienvault", {}).get("is_malicious"): score += 30
        if score > 100: score = 100

        return {
            "query": file_hash,
            "type": "hash",
            "verdict": self._get_verdict(score),
            "threat_score": score,
            "sources": results,
            "summary": self._build_summary(results, "hash", file_hash, score),
            "queried_at": datetime.now().isoformat()
        }

    def _calculate_ip_score(self, results: Dict) -> int:
        score = 0
        # +40 if AbuseIPDB confidence > 50
        if results.get("abuseipdb", {}).get("is_malicious"):
            score += 40
        # +30 if VirusTotal malicious_votes > 3
        if results.get("virustotal", {}).get("is_malicious"):
            score += 30
        # +20 if AlienVault pulse_count > 0
        if results.get("alienvault", {}).get("is_malicious"):
            score += 20
        # +10 if Shodan has known vulns
        if results.get("shodan", {}).get("is_malicious"):
            score += 10
        return min(score, 100)

    def _get_verdict(self, score: int) -> str:
        if score >= 70: return "MALICIOUS"
        if score >= 40: return "SUSPICIOUS"
        if score >= 10: return "LOW RISK"
        return "CLEAN"

    def _build_summary(self, results: Dict, query_type: str, query: str, score: int = 0) -> str:
        summary_parts = [f"{query_type.upper()} {query}: {self._get_verdict(score)}"]
        
        details = []
        if query_type == "ip":
            if results.get("abuseipdb", {}).get("available"):
                details.append(f"AbuseIPDB {results['abuseipdb']['confidence_score']}% confidence")
            if results.get("virustotal", {}).get("available"):
                details.append(f"VirusTotal {results['virustotal']['malicious_votes']}/{results['virustotal']['total_engines']} engines")
            if results.get("alienvault", {}).get("available"):
                details.append(f"{results['alienvault']['pulse_count']} OTX pulses")
        elif query_type == "domain":
            if results.get("virustotal", {}).get("available"):
                details.append(f"VirusTotal {results['virustotal']['malicious_votes']} malicious votes")
            if results.get("alienvault", {}).get("available"):
                details.append(f"{results['alienvault']['pulse_count']} OTX pulses")
        elif query_type == "hash":
             if results.get("virustotal", {}).get("available"):
                threat = results['virustotal'].get('popular_threat_name')
                details.append(f"VirusTotal {results['virustotal']['malicious_votes']} detections" + (f" ({threat})" if threat else ""))

        if details:
            return f"{summary_parts[0]} — " + ", ".join(details)
        return summary_parts[0]
