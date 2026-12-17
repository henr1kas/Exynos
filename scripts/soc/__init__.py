from importlib import import_module
from pathlib import Path

SOC_NAMES = sorted(path.stem for path in Path(__file__).parent.glob("s5e*.py"))

def load_soc(name):
    return import_module(f".{name}", __name__).soc_data()
