-- Fake CrescentLink network shaped like sdm_SplicePoint (layer 0) and sdm_Cable (layer 3).
-- Coordinates are NAD83 / UTM 15N (SRID 26915) around Little Rock. All data is invented.
SET NOCOUNT ON;
USE master;
IF DB_ID('CrescentLinkTest') IS NOT NULL
BEGIN
    ALTER DATABASE CrescentLinkTest SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE CrescentLinkTest;
END
CREATE DATABASE CrescentLinkTest;
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'ifc_reader')
    CREATE LOGIN ifc_reader WITH PASSWORD = '$(ReaderPassword)', CHECK_POLICY = OFF;
ELSE
    ALTER LOGIN ifc_reader WITH PASSWORD = '$(ReaderPassword)';
GO
USE CrescentLinkTest;
CREATE USER ifc_reader FOR LOGIN ifc_reader;
ALTER ROLE db_datareader ADD MEMBER ifc_reader;
GO

CREATE TABLE dbo.sdm_SplicePoint (
    OBJECTID int IDENTITY PRIMARY KEY,
    Subtype int NULL DEFAULT 0,             -- 1 Splice, 2 Central Office, 6 HandHole, 7 ManHole, ...
    GlobalID uniqueidentifier NOT NULL DEFAULT NEWID(),
    stationID nvarchar(35) NULL,
    status int NULL DEFAULT 11,             -- 11 Proposed, 101 Existing
    type nvarchar(25) NULL,
    angle float NULL DEFAULT 0,
    Enabled smallint NULL DEFAULT 1,
    Owner nvarchar(50) NULL,
    created_date datetime2 NULL DEFAULT SYSUTCDATETIME(),
    LAT nvarchar(255) NULL,
    LONG nvarchar(255) NULL,
    Shape geometry NULL
);

CREATE TABLE dbo.sdm_Cable (
    OBJECTID int IDENTITY PRIMARY KEY,
    Enabled smallint NULL DEFAULT 1,
    Subtype int NOT NULL DEFAULT 1,
    GlobalID uniqueidentifier NOT NULL DEFAULT NEWID(),
    cableSize smallint NULL,
    class nvarchar(12) NULL,                -- subtype type IDs: CO/CFO Aerial, BFO Buried, UFO Underground
    cableType nvarchar(20) NULL,
    footage int NULL DEFAULT 0,
    status int NULL DEFAULT 11,             -- 11 Proposed, 101 Existing
    owner nvarchar(20) NULL,
    meters int NULL DEFAULT 0,
    facilityID nvarchar(50) NULL,           -- "Cable ID"
    Section_ID nvarchar(50) NULL,
    Span_ID nvarchar(50) NULL,
    Route_Sec nvarchar(50) NULL,
    Mileage float NULL,
    Kilometers float NULL,
    Route nvarchar(255) NULL,
    Span_Number nvarchar(255) NULL,
    Shape geometry NULL
);
GO

CREATE PROCEDURE dbo.AddPoint @station nvarchar(35), @subtype int, @x float, @y float
AS INSERT dbo.sdm_SplicePoint (Subtype, stationID, status, Enabled, Owner, Shape)
   VALUES (@subtype, @station, 101, 1, 'AECC',
           geometry::Point(@x, @y, 26915));
GO
CREATE PROCEDURE dbo.AddCable @wkt nvarchar(max), @facility nvarchar(50), @route nvarchar(255), @span nvarchar(50),
    @section nvarchar(50), @class nvarchar(12) = 'CO', @status int = 101, @enabled smallint = 1, @useLength bit = 1
AS
BEGIN
    DECLARE @shape geometry = geometry::STGeomFromText(@wkt, 26915);
    DECLARE @m float = @shape.STLength();
    INSERT dbo.sdm_Cable (Enabled, class, cableType, status, owner, facilityID, Section_ID, Span_ID, Span_Number,
                          Route, Route_Sec, footage, meters, Mileage, Kilometers, cableSize, Shape)
    VALUES (@enabled, @class, '144F', @status, 'AECC', @facility, @section, @span, @span, @route,
            CONCAT(@route, '-', @section), ROUND(@m / 0.3048, 0), ROUND(@m, 0),
            CASE WHEN @useLength = 1 THEN @m / 1609.344 END,
            CASE WHEN @useLength = 1 THEN @m / 1000 END, 144, @shape);
END
GO

-- Scenario 1: Trunk A, a linear existing route CO-LR - A-100 ... A-104.
EXEC dbo.AddPoint 'CO-LR', 2, 559000, 3845000;     -- Central Office: not a routable endpoint today
EXEC dbo.AddPoint 'A-100', 1, 560000, 3845000;
EXEC dbo.AddPoint 'A-101', 1, 561000, 3845000;
EXEC dbo.AddPoint 'HH-102', 6, 562000, 3845000;    -- handhole joint
EXEC dbo.AddPoint 'A-103', 1, 563000, 3845000;
EXEC dbo.AddPoint 'A-104', 1, 564000, 3845000;
EXEC dbo.AddPoint 'M-150', 1, 561500, 3845200;     -- splice on a cable vertex, not a cable end
EXEC dbo.AddCable 'LINESTRING(559000 3845000, 560000 3845000)', 'TA-000', 'Trunk A', 'TA-SP-00', 'TA-S1';
EXEC dbo.AddCable 'LINESTRING(560000 3845000, 560400 3845050, 561000 3845000)', 'TA-001', 'Trunk A', 'TA-SP-01', 'TA-S1', 'BFO';
EXEC dbo.AddCable 'LINESTRING(561000 3845000, 561500 3845200, 562000 3845000)', 'TA-002', 'Trunk A', 'TA-SP-02', 'TA-S1', 'UFO';
EXEC dbo.AddCable 'LINESTRING(563000 3845000, 562000 3845000)', 'TA-003', 'Trunk A', 'TA-SP-03', 'TA-S2';  -- digitized backwards
EXEC dbo.AddCable 'LINESTRING(563000 3845000, 564000 3845000)', 'TA-004', 'Trunk A', 'TA-SP-04', 'TA-S2', 'CFO';

-- Scenario 2: near-miss snap. Spur end is 1 cm from N-160.
EXEC dbo.AddPoint 'N-160', 1, 564500, 3845500;
EXEC dbo.AddCable 'LINESTRING(564000 3845000, 564500 3845500.01)', 'TA-005', 'Trunk A', 'TA-SP-05', 'TA-S3';

-- Scenario 3: proposed-only (status 11) extension from A-104 to P-300.
EXEC dbo.AddPoint 'P-300', 1, 565000, 3845000;
EXEC dbo.AddCable 'LINESTRING(564000 3845000, 565000 3845000)', 'TA-P01', 'Trunk A', 'TA-SP-P1', 'TA-S4', 'CO', 11;

-- Scenario 4: Ring R (R-1..R-4) with a spur R-3 - R-5 - R-6.
EXEC dbo.AddPoint 'R-1', 1, 570000, 3850000;
EXEC dbo.AddPoint 'R-2', 1, 571000, 3850000;
EXEC dbo.AddPoint 'R-3', 1, 571000, 3851000;
EXEC dbo.AddPoint 'R-4', 1, 570000, 3851000;
EXEC dbo.AddPoint 'R-5', 1, 572000, 3852000;
EXEC dbo.AddPoint 'R-6', 6, 573000, 3852000;
EXEC dbo.AddCable 'LINESTRING(570000 3850000, 571000 3850000)', 'RR-001', 'Ring R', 'RR-SP-01', 'RR-S1';
EXEC dbo.AddCable 'LINESTRING(571000 3850000, 571000 3851000)', 'RR-002', 'Ring R', 'RR-SP-02', 'RR-S1';
EXEC dbo.AddCable 'LINESTRING(571000 3851000, 570000 3851000)', 'RR-003', 'Ring R', 'RR-SP-03', 'RR-S1';
EXEC dbo.AddCable 'LINESTRING(570000 3851000, 570000 3850000)', 'RR-004', 'Ring R', 'RR-SP-04', 'RR-S1';
EXEC dbo.AddCable 'LINESTRING(571000 3851000, 572000 3852000)', 'RR-005', 'Ring R', 'RR-SP-05', 'RR-S2', 'BFO';
EXEC dbo.AddCable 'LINESTRING(572000 3852000, 573000 3852000)', 'RR-006', 'Ring R', 'RR-SP-06', 'RR-S2';

-- Scenario 5: duplicate station IDs.
EXEC dbo.AddPoint 'DUP-1', 1, 575000, 3845000;
EXEC dbo.AddPoint 'D-2', 1, 576000, 3845000;
EXEC dbo.AddPoint 'DUP-1', 1, 580000, 3845000;
EXEC dbo.AddCable 'LINESTRING(575000 3845000, 576000 3845000)', 'DD-001', 'Dup D', 'DD-SP-01', 'DD-S1';

-- Scenario 6: Trunk B with a two-part (MultiLineString) cable and a cable with no recorded length.
EXEC dbo.AddPoint 'B-1', 1, 560000, 3860000;
EXEC dbo.AddPoint 'B-2', 1, 562000, 3860000;
EXEC dbo.AddPoint 'B-3', 1, 563000, 3860000;
EXEC dbo.AddCable 'MULTILINESTRING((560000 3860000, 561000 3860000), (561000 3860000, 562000 3860000))', 'TB-001', 'Trunk B', 'TB-SP-01', 'TB-S1';
EXEC dbo.AddCable 'LINESTRING(562000 3860000, 563000 3860000)', 'TB-002', 'Trunk B', 'TB-SP-02', 'TB-S1', 'CO', 101, 1, 0;

-- Scenario 7: a disabled (Enabled = 0) existing cable parallel to a live one.
EXEC dbo.AddPoint 'E-1', 1, 560000, 3870000;
EXEC dbo.AddPoint 'E-2', 1, 561000, 3870000;
-- The disabled cable is the straighter one, so a shortest-path trace that counts it goes through it.
EXEC dbo.AddCable 'LINESTRING(560000 3870000, 560500 3870300, 561000 3870000)', 'TE-001', 'Trunk E', 'TE-SP-01', 'TE-S1';
EXEC dbo.AddCable 'LINESTRING(560000 3870000, 561000 3870000)', 'TE-002', 'Trunk E', 'TE-SP-02', 'TE-S1', 'CO', 101, 0;

-- Proposed splice (status 11) so status filtering on points can be checked.
EXEC dbo.AddPoint 'PX-1', 1, 566000, 3845000;
UPDATE dbo.sdm_SplicePoint SET status = 11 WHERE stationID = 'PX-1';

DROP PROCEDURE dbo.AddPoint;
DROP PROCEDURE dbo.AddCable;
CREATE SPATIAL INDEX SIX_sdm_SplicePoint_Shape ON dbo.sdm_SplicePoint (Shape)
    WITH (BOUNDING_BOX = (300000, 3600000, 850000, 4100000));
CREATE SPATIAL INDEX SIX_sdm_Cable_Shape ON dbo.sdm_Cable (Shape)
    WITH (BOUNDING_BOX = (300000, 3600000, 850000, 4100000));
GO
