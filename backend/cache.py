import sqlite3
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, Any, Optional

class ThreatIntelCache:
    """
    SQLite caching layer for threat intelligence results.
    """
    def __init__(self, db_path: str = "threat_intel_cache.db", ttl_hours: int = 24):
        """
        Initialize the cache.

        Args:
            db_path (str): Path to the SQLite database file.
            ttl_hours (int): Time-to-live for cache entries in hours.
        """
        self.db_path = db_path
        self.ttl_hours = ttl_hours
        self.logger = logging.getLogger(self.__class__.__name__)
        self._init_db()

    def _init_db(self):
        """Create the cache table if it doesn't exist."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    query_type TEXT NOT NULL,
                    query_value TEXT NOT NULL,
                    source TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_cache_lookup 
                ON cache (query_type, query_value, source)
            """)

    def get(self, query_type: str, query_value: str, source: str) -> Optional[Dict]:
        """
        Retrieve a cached result if it exists and is within TTL.
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT result_json, cached_at 
                    FROM cache 
                    WHERE query_type = ? AND query_value = ? AND source = ?
                    ORDER BY cached_at DESC LIMIT 1
                """, (query_type, query_value.lower(), source))
                
                row = cursor.fetchone()
                if row:
                    result_json, cached_at_str = row
                    cached_at = datetime.strptime(cached_at_str, "%Y-%m-%d %H:%M:%S")
                    
                    if datetime.now() - cached_at < timedelta(hours=self.ttl_hours):
                        return json.loads(result_json)
                    else:
                        self.logger.debug(f"Cache expired for {query_type}:{query_value} from {source}")
        except Exception as e:
            self.logger.error(f"Error reading from cache: {e}")
            
        return None

    def set(self, query_type: str, query_value: str, source: str, result: Dict) -> None:
        """
        Store a result in the cache.
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                # Remove old entries for this specific lookup to keep it clean
                conn.execute("""
                    DELETE FROM cache 
                    WHERE query_type = ? AND query_value = ? AND source = ?
                """, (query_type, query_value.lower(), source))
                
                conn.execute("""
                    INSERT INTO cache (query_type, query_value, source, result_json, cached_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    query_type, 
                    query_value.lower(), 
                    source, 
                    json.dumps(result), 
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                ))
        except Exception as e:
            self.logger.error(f"Error writing to cache: {e}")

    def clear_expired(self) -> int:
        """
        Delete entries older than TTL.
        """
        cutoff = (datetime.now() - timedelta(hours=self.ttl_hours)).strftime("%Y-%m-%d %H:%M:%S")
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM cache WHERE cached_at < ?", (cutoff,))
                return cursor.rowcount
        except Exception as e:
            self.logger.error(f"Error clearing expired cache: {e}")
            return 0

    def get_stats(self) -> Dict[str, int]:
        """Get cache statistics."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM cache")
                total = cursor.fetchone()[0]
                
                cutoff = (datetime.now() - timedelta(hours=self.ttl_hours)).strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("SELECT COUNT(*) FROM cache WHERE cached_at < ?", (cutoff,))
                expired = cursor.fetchone()[0]
                
                return {"total_entries": total, "expired": expired}
        except Exception as e:
            self.logger.error(f"Error getting cache stats: {e}")
            return {"total_entries": 0, "expired": 0}
