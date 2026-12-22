import logging

import pytest


@pytest.fixture(autouse=True)
def restore_root_log_filters():
    """The worker entry point adds filters to the root handlers, which pytest shares."""
    handlers = list(logging.getLogger().handlers)
    saved = [(handler, list(handler.filters)) for handler in handlers]
    yield
    for handler, filters in saved:
        handler.filters[:] = filters
