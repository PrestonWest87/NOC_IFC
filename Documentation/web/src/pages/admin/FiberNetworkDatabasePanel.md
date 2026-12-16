# `FiberNetworkDatabasePanel.tsx`

**Source:** [`web/src/pages/admin/FiberNetworkDatabasePanel.tsx`](../../../../../web/src/pages/admin/FiberNetworkDatabasePanel.tsx)

Application Settings editor for the SQL Server fiber source. It saves server name, explicit IP, named instance or optional TCP port, optional catalog, SQL username, and a write-only password. An operator can test the saved connection, manually enter a point/cable schema and table, discover column metadata, map required ICM roles (including geometry and cable endpoint IDs), and select optional columns. The UI never accepts an arbitrary connection string or SQL query. SQL metadata actions require `settings.application.manage` and never return source row values.
