namespace NocIfc.Application.Intelligence.Preprocessing;

internal static class IntelTopicClusterer
{
    public static IReadOnlyList<PreprocessedIntelTopicCluster> Cluster(
        IReadOnlyList<IntelWorkingItem> items,
        double similarityThreshold,
        int maximumClusterSize)
    {
        if (items.Count == 0)
        {
            return Array.Empty<PreprocessedIntelTopicCluster>();
        }

        var results = new List<PreprocessedIntelTopicCluster>();
        var domainGroups = items
            .SelectMany(item => item.Domains.Select(domain => new DomainItem(
                IntelTextAlgorithms.NormalizeDomain(domain),
                domain,
                item)))
            .GroupBy(entry => entry.DomainKey, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal);

        foreach (var domainGroup in domainGroups)
        {
            var documents = domainGroup
                .Select(entry => entry.Item)
                .Distinct()
                .OrderBy(item => item.Id, StringComparer.Ordinal)
                .ThenBy(item => item.Domain, StringComparer.Ordinal)
                .ToArray();
            if (documents.Length == 0)
            {
                continue;
            }

            var vectors = IntelTfidfVectorizer.Create(documents.Select(item => item.TopicText).ToArray());
            var states = new List<ClusterState>(documents.Length * 2);
            var similarities = new Dictionary<(int Left, int Right), double>();
            var queue = new PriorityQueue<Candidate, CandidatePriority>();

            for (var index = 0; index < documents.Length; index++)
            {
                states.Add(new ClusterState(index, [index]));
            }

            for (var left = 0; left < documents.Length; left++)
            {
                for (var right = left + 1; right < documents.Length; right++)
                {
                    var similarity = IntelTfidfVectorizer.Cosine(vectors[left], vectors[right]);
                    similarities[(left, right)] = similarity;
                    if (maximumClusterSize >= 2)
                    {
                        Enqueue(left, right, similarity);
                    }
                }
            }

            var nextClusterId = documents.Length;
            while (queue.TryDequeue(out var candidate, out _))
            {
                var left = states[candidate.LeftId];
                var right = states[candidate.RightId];
                if (!left.Active || !right.Active)
                {
                    continue;
                }

                if (left.Members.Length + right.Members.Length > maximumClusterSize)
                {
                    continue;
                }

                if (candidate.Similarity < similarityThreshold)
                {
                    break;
                }

                left.Active = false;
                right.Active = false;
                var mergedMembers = left.Members
                    .Concat(right.Members)
                    .Order()
                    .ToArray();
                var merged = new ClusterState(nextClusterId++, mergedMembers);
                states.Add(merged);

                foreach (var other in states.Where(state =>
                             state.Active && state.Id != merged.Id).OrderBy(state => state.Id))
                {
                    var leftSimilarity = GetSimilarity(similarities, left.Id, other.Id);
                    var rightSimilarity = GetSimilarity(similarities, right.Id, other.Id);
                    var mergedSimilarity =
                        (left.Members.Length * leftSimilarity + right.Members.Length * rightSimilarity)
                        / (left.Members.Length + right.Members.Length);
                    similarities[PairKey(merged.Id, other.Id)] = mergedSimilarity;
                    if (merged.Members.Length + other.Members.Length <= maximumClusterSize)
                    {
                        Enqueue(merged.Id, other.Id, mergedSimilarity);
                    }
                }
            }

            var displayDomain = domainGroup
                .Select(entry => entry.DisplayDomain)
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
                .ThenBy(value => value, StringComparer.Ordinal)
                .First();

            foreach (var cluster in states
                         .Where(state => state.Active)
                         .OrderBy(state => documents[state.Members[0]].Id, StringComparer.Ordinal))
            {
                var itemIds = cluster.Members
                    .Select(index => documents[index].Id)
                    .OrderBy(value => value, StringComparer.Ordinal)
                    .ToArray();
                var clusterId = $"topic-{IntelStableHash.Short(
                    $"{domainGroup.Key}\n{string.Join('\n', itemIds)}")}";
                results.Add(new PreprocessedIntelTopicCluster
                {
                    Id = clusterId,
                    Domain = displayDomain,
                    ItemIds = itemIds
                });

                foreach (var memberIndex in cluster.Members)
                {
                    documents[memberIndex].TopicClusterIds.Add(clusterId);
                }
            }

            void Enqueue(int firstId, int secondId, double similarity)
            {
                var (leftId, rightId) = PairKey(firstId, secondId);
                queue.Enqueue(
                    new Candidate(leftId, rightId, similarity),
                    new CandidatePriority(-similarity, leftId, rightId));
            }
        }

        return results
            .OrderBy(cluster => IntelTextAlgorithms.NormalizeDomain(cluster.Domain), StringComparer.Ordinal)
            .ThenBy(cluster => cluster.ItemIds.FirstOrDefault() ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(cluster => cluster.Id, StringComparer.Ordinal)
            .ToArray();
    }

    private static double GetSimilarity(
        IReadOnlyDictionary<(int Left, int Right), double> similarities,
        int first,
        int second)
    {
        if (first == second)
        {
            return 1d;
        }

        return similarities[PairKey(first, second)];
    }

    private static (int Left, int Right) PairKey(int first, int second) =>
        first < second ? (first, second) : (second, first);

    private sealed record DomainItem(string DomainKey, string DisplayDomain, IntelWorkingItem Item);

    private sealed class ClusterState(int id, int[] members)
    {
        public int Id { get; } = id;
        public int[] Members { get; } = members;
        public bool Active { get; set; } = true;
    }

    private readonly record struct Candidate(int LeftId, int RightId, double Similarity);

    private readonly record struct CandidatePriority(
        double NegativeSimilarity,
        int LeftId,
        int RightId) : IComparable<CandidatePriority>
    {
        public int CompareTo(CandidatePriority other)
        {
            var similarityComparison = NegativeSimilarity.CompareTo(other.NegativeSimilarity);
            if (similarityComparison != 0)
            {
                return similarityComparison;
            }

            var leftComparison = LeftId.CompareTo(other.LeftId);
            return leftComparison != 0
                ? leftComparison
                : RightId.CompareTo(other.RightId);
        }
    }
}

internal static class IntelTfidfVectorizer
{
    public static IReadOnlyList<Dictionary<string, double>> Create(IReadOnlyList<string> documents)
    {
        if (documents.Count == 0)
        {
            return Array.Empty<Dictionary<string, double>>();
        }

        var termCounts = documents.Select(IntelTextAlgorithms.TokenCounts).ToArray();
        var documentFrequency = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var counts in termCounts)
        {
            foreach (var term in counts.Keys)
            {
                documentFrequency[term] = documentFrequency.GetValueOrDefault(term) + 1;
            }
        }

        var vectors = new List<Dictionary<string, double>>(documents.Count);
        foreach (var counts in termCounts)
        {
            var vector = new Dictionary<string, double>(StringComparer.Ordinal);
            double squaredNorm = 0;
            foreach (var term in counts)
            {
                var inverseDocumentFrequency =
                    Math.Log((documents.Count + 1d) / (documentFrequency[term.Key] + 1d)) + 1d;
                var weight = (1d + Math.Log(term.Value)) * inverseDocumentFrequency;
                vector[term.Key] = weight;
                squaredNorm += weight * weight;
            }

            var norm = Math.Sqrt(squaredNorm);
            if (norm > 0)
            {
                foreach (var term in vector.Keys.ToArray())
                {
                    vector[term] /= norm;
                }
            }

            vectors.Add(vector);
        }

        return vectors;
    }

    public static double Cosine(
        IReadOnlyDictionary<string, double> first,
        IReadOnlyDictionary<string, double> second)
    {
        var smaller = first.Count <= second.Count ? first : second;
        var larger = ReferenceEquals(smaller, first) ? second : first;
        double sum = 0;
        foreach (var term in smaller.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            if (larger.TryGetValue(term.Key, out var otherWeight))
            {
                sum += term.Value * otherWeight;
            }
        }

        return Math.Clamp(sum, 0d, 1d);
    }
}
