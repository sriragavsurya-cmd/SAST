import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

# Load MCP servers by file path to avoid 'docker' package name conflict
def load_mcp(name, filename):
    path = os.path.abspath(os.path.join(os.path.dirname(__file__), 'docker', name, filename))
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

sast_mcp = load_mcp('sast', 'main.py')
sast_mcp.sast_mcp.run()