# `OperationalEmailTemplateCatalog`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCatalog.cs)

## Purpose

Defines the 11 shipped Operational Email templates and the metadata consumed by the API/UI/composer.

## Contract

Each definition supplies field keys/labels/required/max-length/options/input widgets, default subject/body, visible To/Cc/Bcc/attachment capabilities, linked-source template keys, and special recipient/autofill/live-source flags. Constants identify Fiber Maintenance, Fiber Outage ONPAGE, Maintenance Start, and the template groups used by linked follow-up selectors. Defaults are seeded only when missing; saved user defaults remain authoritative.
