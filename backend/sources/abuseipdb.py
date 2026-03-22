import logging
import requests
from typing import Dict, Any, List, Optional
from datetime import datetime

class AbuseIPDBClient:
    """
    Client for the AbuseIPDB API v2.
    """
    def __init__(self, api_key: str):
        """
        Initialize the AbuseIPDB client.

        Args:
            api_key (str): The AbuseIPDB API key.
        """
        self.api_key = api_key
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.timeout = 10
        self.logger = logging.getLogger(self.__class__.__name__)

    def check_ip(self, ip: str) -> Dict[str, Any]:
        """
        Check an IP address for reports of abuse.

        Args:
            ip (str): The IP address to check.

        Returns:
            Dict[str, Any]: Normalized reputation data.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {
                "source": "AbuseIPDB",
                "ip": ip,
                "error": "API key not configured",
                "available": False
            }

        endpoint = f"{self.base_url}/check"
        params = {
            "ipAddress": ip,
            "maxAgeInDays": 90,
            "verbose": True
        }
        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }

        try:
            response = requests.get(
                endpoint, 
                params=params, 
                headers=headers, 
                timeout=self.timeout
            )
            response.raise_for_status()
            data = response.json().get("data", {})

            return {
                "source": "AbuseIPDB",
                "ip": ip,
                "is_malicious": data.get("abuseConfidenceScore", 0) > 50,
                "confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "last_reported": data.get("lastReportedAt"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "domain": data.get("domain"),
                "categories": data.get("reports", [])[0].get("categories", []) if data.get("reports") else [],
                "available": True
            }

        except requests.exceptions.Timeout:
            self.logger.error(f"Timeout checking IP {ip} on AbuseIPDB")
            return {"source": "AbuseIPDB", "error": "Request timed out", "available": False}
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking IP {ip} on AbuseIPDB: {e}")
            return {"source": "AbuseIPDB", "error": str(e), "available": False}

    def get_reports(self, ip: str, limit: int = 10) -> Dict[str, Any]:
        """
        Get recent reports for an IP address.

        Args:
            ip (str): The IP address to check.
            limit (int): Maximum number of reports to return.

        Returns:
            Dict[str, Any]: List of recent reports.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "AbuseIPDB", "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/reports"
        params = {
            "ipAddress": ip,
            "limit": limit
        }
        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }

        try:
            response = requests.get(
                endpoint, 
                params=params, 
                headers=headers, 
                timeout=self.timeout
            )
            response.raise_for_status()
            return {
                "source": "AbuseIPDB",
                "ip": ip,
                "reports": response.json().get("data", {}).get("results", []),
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error fetching reports for {ip} from AbuseIPDB: {e}")
            return {"source": "AbuseIPDB", "error": str(e), "available": False}
