# `src/models/schema.py`

**Source:** [`src/models/schema.py`](../../../../src/models/schema.py)

## Role on `dev-c`

Defines the 45-table SQLAlchemy mapping used by the retained host Alembic/bootstrap/legacy backup utilities. It is not the active C# persistence layer and is not copied into API/Worker/Webhook images. The mapping remains important because C# uses the same persisted table/column contract and the host migration chain is the sole schema-upgrade authority.

The file declares identity/recovery/roles, scheduler/configuration, RSS/threat/IOC, assets/risk snapshots, reporting, regional/CAP/provider state, SolarWinds/timeline/sites/contacts, Operational Email/snapshots/attachments/deliveries, Fiber/ONPAGE/network-order directories, Microsoft 365 state, and user weather preferences. SQL foreign keys exist only on specifically declared relations; many historical name/ID joins are logical rather than constrained.

Use the [Database Schema reference](../../../DATABASE_SCHEMA.md) for all 45 tables, relevant columns/indexes/constraints, and the branch's additive migration strategy. When a table or mapped column changes, update the Alembic revision, C# SQL adapters, schema guide, and migration compatibility notes together; do not treat ORM `create_all()` as runtime migration.
