"""Private entry point after exec has dropped the Supervisor credential."""
import sys
from .isolated_broker import start_reader
from .app import run

if __name__ == "__main__":
    start_reader(int(sys.argv[1]))
    run()
