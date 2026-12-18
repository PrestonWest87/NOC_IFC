-- Adds 21,000 short existing cables in northern Arkansas: pushes the whole-table route read past its 20,000-row cap.
SET NOCOUNT ON;
USE CrescentLinkTest;
WITH n AS (SELECT TOP (21000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i
           FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT dbo.sdm_Cable (class, cableType, status, owner, facilityID, Section_ID, Span_ID, Span_Number, Route, Mileage, Shape)
SELECT 'BFO', '48F', 101, 'AECC', CONCAT('BULK-', i), CONCAT('BK-S', i / 100), CONCAT('BK-SP-', i), CONCAT('BK-SP-', i), 'Bulk',
       100 / 1609.344,
       geometry::STGeomFromText(CONCAT('LINESTRING(', 450000 + (i % 200) * 300, ' ', 4000000 + (i / 200) * 300, ', ',
                                       450100 + (i % 200) * 300, ' ', 4000000 + (i / 200) * 300, ')'), 26915)
FROM n;
