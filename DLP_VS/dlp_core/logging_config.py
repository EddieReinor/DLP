import logging


def setup_logging(log_file: str = "dlp_events.log", level: int = logging.INFO) -> None:
    logging.basicConfig(
        filename=log_file,
        level=level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        encoding="utf-8",
    )
