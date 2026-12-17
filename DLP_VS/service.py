import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dlp_core import load_settings
from dlp_service import BackgroundDLPAgent


def main() -> None:
    settings = load_settings()
    agent = BackgroundDLPAgent(settings)
    agent.run_forever()


if __name__ == "__main__":
    main()
