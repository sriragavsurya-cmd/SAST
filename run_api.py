import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))
import uvicorn
uvicorn.run('api_gateway.main:app', host='0.0.0.0', port=8000)