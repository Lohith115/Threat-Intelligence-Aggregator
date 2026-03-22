import os
import logging
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from dotenv import load_dotenv

from aggregator import ThreatIntelAggregator
from reporter import ThreatReporter

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("ThreatIntelAPI")

app = Flask(__name__)
CORS(app)

# Initialize aggregator and reporter
aggregator = ThreatIntelAggregator()
reporter = ThreatReporter()

@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    # Modified CSP to allow inline styles and scripts for the single-page app
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    return response

@app.route('/')
def index():
    """Serve the frontend index.html."""
    frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'frontend')
    return send_from_directory(frontend_dir, 'index.html')

@app.route('/api/health', methods=['GET'])
def health_check():
    sources = []
    for name, client in aggregator.clients.items():
        if client.api_key and client.api_key != "YOUR_KEY":
            sources.append(name)
    
    return jsonify({
        "status": "ok",
        "sources_configured": sources
    })

@app.route('/api/investigate', methods=['POST'])
def investigate_post():
    data = request.json
    if not data or 'query' not in data:
        return jsonify({"error": "Missing 'query' in request body"}), 400
    
    query = data['query']
    query_type = data.get('type')
    
    # Auto-detect type if not provided
    if not query_type:
        import re
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", query):
            query_type = "ip"
        elif re.match(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", query.lower()):
            query_type = "hash"
        else:
            query_type = "domain"

    if query_type == "ip":
        result = aggregator.investigate_ip(query)
    elif query_type == "domain":
        result = aggregator.investigate_domain(query)
    elif query_type == "hash":
        result = aggregator.investigate_hash(query)
    else:
        return jsonify({"error": "Invalid query type"}), 400
        
    return jsonify(reporter.generate_report(result))

@app.route('/api/investigate/<query_type>/<path:value>', methods=['GET'])
def investigate_get(query_type, value):
    if query_type == "ip":
        result = aggregator.investigate_ip(value)
    elif query_type == "domain":
        result = aggregator.investigate_domain(value)
    elif query_type == "hash":
        result = aggregator.investigate_hash(value)
    else:
        return jsonify({"error": "Invalid query type"}), 400
        
    return jsonify(reporter.generate_report(result))

@app.route('/api/cache/stats', methods=['GET'])
def cache_stats():
    return jsonify(aggregator.cache.get_stats())

@app.route('/api/cache/clear', methods=['DELETE'])
def cache_clear():
    cleared = aggregator.cache.clear_expired()
    return jsonify({"cleared": cleared})

@app.route('/api/sources', methods=['GET'])
def list_sources():
    status = {}
    for name, client in aggregator.clients.items():
        status[name] = {
            "configured": bool(client.api_key and client.api_key != "YOUR_KEY"),
            "base_url": getattr(client, 'base_url', 'N/A')
        }
    return jsonify(status)

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('FLASK_DEBUG', 'False').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=debug)
