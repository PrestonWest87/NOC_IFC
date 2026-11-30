# `src/models/__init__.py`

**Source:** [`src/models/__init__.py`](../../../../src/models/__init__.py)

This host-side package initializer re-exports `Base` and mapped entities from `src.models.schema` for Alembic/bootstrap/offline maintenance imports. It does not register ORM models into the C# runtime; the canonical shared SQLite schema is created/evolved by Alembic, while active C# use cases issue explicit SQL through Infrastructure adapters. See [`schema.py`](schema.md) and [Database Schema](../../../DATABASE_SCHEMA.md).
