"""Keep OTPs, generated passwords, and provider credentials out of notification logs.

Kathayati logs exceptions whose text can contain the queued payload (for example SQL
parameters), so records are reduced to a failure stage, exception class, and category.
"""

import logging

_NOTIFICATION_LOGGERS = ("kathayati", "kathayati.worker")


def _record_exception(record: logging.LogRecord) -> BaseException | None:
    if record.exc_info and isinstance(record.exc_info[1], BaseException):
        return record.exc_info[1]

    def find_exception(value):
        if isinstance(value, BaseException):
            return value
        if isinstance(value, (tuple, list)):
            for item in value:
                exception = find_exception(item)
                if exception is not None:
                    return exception
        return None

    return find_exception(record.args)


def _exception_chain(exception: BaseException) -> list[BaseException]:
    chain = []
    seen = set()
    current = exception
    while isinstance(current, BaseException) and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def _error_category(exception: BaseException | None) -> str:
    if exception is None:
        return "unknown"

    for item in reversed(_exception_chain(exception)):
        name = type(item).__name__
        module = type(item).__module__
        if name == "InvalidApiKeyError":
            return "provider_auth"
        if name == "ValidationError":
            return "provider_rejected"
        if module.startswith(("sqlalchemy", "psycopg", "sqlite3")):
            return "database"
        if name in {"ConfigurationError", "UnknownChannelError"}:
            return "configuration"
        if name in {"TemplateNotFoundError", "TemplateRenderError"}:
            return "template"
        if name == "InvalidRecipientError":
            return "invalid_recipient"
        if name in {"DeliveryError", "ResendError"}:
            return "provider_transient"
        if name == "PermanentDeliveryError":
            return "permanent_delivery"
    return "unknown"


def _failure_stage(record: logging.LogRecord) -> str:
    message = record.msg
    if record.name == "kathayati":
        return "enqueue"
    if message == "worker loop error":
        return "worker_loop"
    if isinstance(message, str):
        if message.startswith(
            (
                "notification %s attempt ",
                "notification %s failed permanently:",
                "notification %s failed after %s attempts:",
            )
        ):
            return "delivery"
        if message.startswith("notification %s abandoned after "):
            return "queue_recovery"
    return "worker"


class RedactNotificationFailures(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, "_notification_redacted", False):
            return True
        if record.levelno >= logging.WARNING or record.exc_info:
            exception = _record_exception(record)
            exception_class = type(exception).__name__ if exception is not None else "none"
            if not exception_class.isascii() or not exception_class.isidentifier():
                exception_class = "unknown"
            record.msg = (
                f"Kathayati failure stage={_failure_stage(record)} "
                f"exception_class={exception_class} "
                f"category={_error_category(exception)}"
            )
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
            # The filter can run on both a logger and its handlers.
            record._notification_redacted = True
        return True


def install_notification_log_redaction() -> RedactNotificationFailures:
    """Attach the filter to every Kathayati logger in this process (idempotent)."""
    redaction = RedactNotificationFailures()
    for name in _NOTIFICATION_LOGGERS:
        logger = logging.getLogger(name)
        if not any(isinstance(item, RedactNotificationFailures) for item in logger.filters):
            logger.addFilter(redaction)
    return redaction
