import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

def load_mcp(name, filename):
    path = os.path.abspath(os.path.join(os.path.dirname(__file__), 'docker', name, filename))
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

report_mcp = load_mcp('report', 'main.py')
report_mcp.report_mcp.run()