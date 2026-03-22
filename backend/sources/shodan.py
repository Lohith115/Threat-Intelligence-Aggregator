import logging
import requests
from typing import Dict, Any

class ShodanClient:
    """
    Client for the Shodan API.
    """
    def __init__(self, api_key: str):
        """
        Initialize the Shodan client.

        Args:
            api_key (str): The Shodan API key.
        """
        self.api_key = api_key
        self.base_url = "https://api.shodan.io"
        self.logger = logging.getLogger(self.__class__.__name__)

    def check_ip(self, ip: str) -> Dict[str, Any]:
        """
        Check an IP address on Shodan.
        """
        if not self.api_key or self.api_key == "YOUR_KEY":
            return {"source": "Shodan", "ip": ip, "error": "API key not configured", "available": False}

        endpoint = f"{self.base_url}/shodan/host/{ip}"
        params = {"key": self.api_key}

        try:
            response = requests.get(endpoint, params=params, timeout=10)
            data = response.json()

            if "error" in data:
                return {"source": "Shodan", "ip": ip, "error": data["error"], "available": False}

            vulns = data.get("vulns", [])
            tags = data.get("tags", [])
            
            return {
                "source": "Shodan",
                "ip": ip,
                "open_ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "domains": data.get("domains", []),
                "country": data.get("country_name"),
                "org": data.get("org"),
                "isp": data.get("isp"),
                "os": data.get("os"),
                "vulns": vulns,
                "tags": tags,
                "last_update": data.get("last_update"),
                "is_malicious": len(vulns) > 0 or "malware" in tags,
                "available": True
            }
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Error checking IP {ip} on Shodan: {e}")
            return {"source": "Shodan", "error": str(e), "available": False}
