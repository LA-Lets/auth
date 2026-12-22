import logging
import sys

from dotenv import load_dotenv

from os_auth.core.log_redaction import install_notification_log_redaction

logger = logging.getLogger("kathayati.worker")


def _run_worker() -> None:
    from kathayati.worker import run_worker

    run_worker()


def main() -> None:
    load_dotenv()
    logging.basicConfig(level=logging.INFO)
    # Cover the Kathayati loggers and, through the handlers, every other logger in this
    # process: any of them can carry exception text that includes a notification payload.
    redaction = install_notification_log_redaction()
    for handler in logging.getLogger().handlers:
        handler.addFilter(redaction)
    try:
        _run_worker()
    except Exception:
        # Left uncaught, the exception would print its message straight to stderr.
        logger.critical("worker crashed", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
