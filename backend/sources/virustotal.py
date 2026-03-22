import logging
import requests
from typing import Dict, Any, Optional

class VirusTotalClient:
    """
    Client for the VirusTotal API v3.
    """
    def __init__(self, api_key: str):
        """
        Initialize the VirusTotal client.

        Args:
            api_key (str): The VirusTotal API key.
        """
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
        self.timeout = 15
        self.logger = logging.getLogger(self.__class__.__name__)

    def _get_headers(self) -> Dict[str, str]:
        return {
            "x-apikey": self.api_key,
            "Accept": "application/json"
        }

    def check_ip(self, ip: str) -> Dict[str, Any]:
        """
        Check an IP address reputation on VirusTotal.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "VirusTotal", "ip": ip, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/ip_addresses/{ip}"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=self.timeout)
            response.raise_for_status()
            attr = response.json().get("data", {}).get("attributes", {})
            stats = attr.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            
            return {
                "source": "VirusTotal",
                "ip": ip,
                "malicious_votes": malicious,
                "harmless_votes": stats.get("harmless", 0),
                "suspicious_votes": stats.get("suspicious", 0),
                "total_engines": total,
                "reputation": attr.get("reputation", 0),
                "country": attr.get("country"),
                "as_owner": attr.get("as_owner"),
                "is_malicious": malicious > 3,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking IP {ip} on VirusTotal: {e}")
            return {"source": "VirusTotal", "error": str(e), "available": False}

    def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Check a file hash reputation on VirusTotal.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "VirusTotal", "hash": file_hash, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/files/{file_hash}"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=self.timeout)
            response.raise_for_status()
            attr = response.json().get("data", {}).get("attributes", {})
            stats = attr.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            
            return {
                "source": "VirusTotal",
                "hash": file_hash,
                "malicious_votes": malicious,
                "harmless_votes": stats.get("harmless", 0),
                "total_engines": total,
                "popular_threat_name": attr.get("popular_threat_classification", {}).get("suggested_threat_label"),
                "file_type": attr.get("type_description"),
                "file_size": attr.get("size"),
                "first_seen": attr.get("first_submission_date"),
                "last_seen": attr.get("last_analysis_date"),
                "is_malicious": malicious > 5,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking hash {file_hash} on VirusTotal: {e}")
            return {"source": "VirusTotal", "error": str(e), "available": False}

    def check_domain(self, domain: str) -> Dict[str, Any]:
        """
        Check a domain reputation on VirusTotal.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "VirusTotal", "domain": domain, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/domains/{domain}"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=self.timeout)
            response.raise_for_status()
            attr = response.json().get("data", {}).get("attributes", {})
            stats = attr.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            
            return {
                "source": "VirusTotal",
                "domain": domain,
                "malicious_votes": malicious,
                "harmless_votes": stats.get("harmless", 0),
                "suspicious_votes": stats.get("suspicious", 0),
                "total_engines": total,
                "reputation": attr.get("reputation", 0),
                "is_malicious": malicious > 3,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking domain {domain} on VirusTotal: {e}")
            return {"source": "VirusTotal", "error": str(e), "available": False}
