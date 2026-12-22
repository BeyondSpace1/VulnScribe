"""Finite work budgets for the local analysis preview."""

MAX_FINDINGS = 200
MAX_SOURCE_LINES = 20_000
MAX_LINE_LENGTH = 8_192
MAX_AST_NODES = 50_000
MAX_QUERY_NODES = 100_000


class AnalysisLimitError(ValueError):
    """Analysis exceeded a supported work budget; no partial report is returned."""
