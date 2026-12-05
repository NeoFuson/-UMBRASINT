"""Evidence-backed intelligence helpers shared by the CLI and web console."""

from umbrasint.intelligence.cross_search import CrossSearchService
from umbrasint.intelligence.entity_resolution import EntityResolutionService

__all__ = ["CrossSearchService", "EntityResolutionService"]
