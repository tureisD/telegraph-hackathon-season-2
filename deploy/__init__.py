"""Deployment-only helpers for the Telegraph URL reputation Provider.

This package is copied into the container image but is not part of the
runtime threat-provider package.  It contains only the local health and
readiness probe used by Docker and operators.
"""
