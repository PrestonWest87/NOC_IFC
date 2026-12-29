# `IntelTopicClusterer`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelTopicClusterer.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelTopicClusterer.cs)

## Purpose

Creates deterministic topic clusters separately for each normalized source domain. It vectorizes tokenized documents with TF-IDF, computes cosine similarity, and performs bounded agglomerative average-link merges at or above the configured threshold (default 0.32), never exceeding the configured cluster size (maximum 12).

Cluster IDs hash the domain and sorted member IDs. The resulting IDs are attached to working items for later selection/output; clusters are descriptive grouping metadata and do not establish corroboration or event causality.
