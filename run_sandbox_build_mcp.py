import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

def load_mcp(name, filename):
    path = os.path.abspath(os.path.join(os.path.dirname(__file__), 'docker', name, filename))
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

sandbox_build_mcp = load_mcp('sandbox-build', 'main.py')
sandbox_build_mcp.sandbox_build_mcp.run()