import logging
import requests
from typing import Dict, Any, List

class AlienVaultOTXClient:
    """
    Client for the AlienVault OTX API.
    """
    def __init__(self, api_key: str):
        """
        Initialize the AlienVault OTX client.

        Args:
            api_key (str): The AlienVault OTX API key.
        """
        self.api_key = api_key
        self.base_url = "https://otx.alienvault.com/api/v1"
        self.logger = logging.getLogger(self.__class__.__name__)

    def _get_headers(self) -> Dict[str, str]:
        return {
            "X-OTX-API-KEY": self.api_key,
            "Accept": "application/json"
        }

    def check_ip(self, ip: str) -> Dict[str, Any]:
        """
        Check an IP address on AlienVault OTX.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "AlienVault OTX", "ip": ip, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/indicators/IPv4/{ip}/general"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=10)
            response.raise_for_status()
            data = response.json()
            
            pulse_info = data.get("pulse_info", {})
            pulse_count = pulse_info.get("count", 0)
            
            # Extract related malware families if available
            related_malware = []
            for pulse in pulse_info.get("pulses", []):
                tags = pulse.get("tags", [])
                related_malware.extend(tags)
            
            return {
                "source": "AlienVault OTX",
                "ip": ip,
                "pulse_count": pulse_count,
                "reputation": data.get("reputation", 0),
                "country": data.get("country_name"),
                "city": data.get("city"),
                "asn": data.get("asn"),
                "is_malicious": pulse_count > 0,
                "related_malware": list(set(related_malware)),
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking IP {ip} on AlienVault OTX: {e}")
            return {"source": "AlienVault OTX", "error": str(e), "available": False}

    def check_domain(self, domain: str) -> Dict[str, Any]:
        """
        Check a domain on AlienVault OTX.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "AlienVault OTX", "domain": domain, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/indicators/domain/{domain}/general"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=10)
            response.raise_for_status()
            data = response.json()
            
            pulse_info = data.get("pulse_info", {})
            pulse_count = pulse_info.get("count", 0)
            
            return {
                "source": "AlienVault OTX",
                "domain": domain,
                "pulse_count": pulse_count,
                "is_malicious": pulse_count > 0,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking domain {domain} on AlienVault OTX: {e}")
            return {"source": "AlienVault OTX", "error": str(e), "available": False}

    def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Check a file hash on AlienVault OTX.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "AlienVault OTX", "hash": file_hash, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/indicators/file/{file_hash}/general"
        try:
            response = requests.get(endpoint, headers=self._get_headers(), timeout=10)
            response.raise_for_status()
            data = response.json()
            
            pulse_info = data.get("pulse_info", {})
            pulse_count = pulse_info.get("count", 0)
            
            return {
                "source": "AlienVault OTX",
                "hash": file_hash,
                "pulse_count": pulse_count,
                "is_malicious": pulse_count > 0,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking hash {file_hash} on AlienVault OTX: {e}")
            return {"source": "AlienVault OTX", "error": str(e), "available": False}
