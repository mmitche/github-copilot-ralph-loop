using CatUpdater.Catalog;
using CatUpdater.Tests.Fixtures;

namespace CatUpdater.Tests;

public sealed class CatalogUpdaterTests : IDisposable
{
    private readonly string _rootDirectory = Path.Combine(
        Path.GetTempPath(),
        "CatUpdater.UpdateTests",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public void UpdateEntry_UpdatesSingleEntryHashAndReferenceTag_RoundTrips()
    {
        CatalogFixturePaths fixture;
        try
        {
            fixture = CatalogFixtureGenerator.Generate(_rootDirectory);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        var before = CatalogParser.ParseFile(fixture.CatalogPath);
        var targetEntry = before.Entries.First();
        var targetIdentifier = targetEntry.OriginalFileName ?? targetEntry.ReferenceTag;

        var replacementPath = Path.Combine(fixture.RootDirectory, "replacement.txt");
        File.WriteAllText(replacementPath, "replacement payload v2");

        var updatedCatalogPath = Path.Combine(fixture.RootDirectory, "updated.cat");
        var update = CatalogUpdater.UpdateEntry(
            fixture.CatalogPath,
            targetIdentifier,
            replacementPath,
            updatedCatalogPath);

        Assert.Equal(targetIdentifier, update.EntryFileName);
        Assert.NotEqual(update.OldHash, update.NewHash);
        Assert.Equal(Convert.ToHexString(update.NewHash), update.NewReferenceTag);
        Assert.True(File.Exists(update.OutputCatalogPath));

        var reparsed = CatalogParser.ParseFile(update.OutputCatalogPath);
        var updatedEntry = reparsed.Entries.Single(entry =>
            string.Equals(entry.ReferenceTag, update.NewReferenceTag, StringComparison.OrdinalIgnoreCase));

        Assert.Equal(update.NewHash, updatedEntry.HashValue);
        Assert.Equal(update.NewReferenceTag, updatedEntry.ReferenceTag);

        var recomputed = CatalogHashComputer.ComputeForCatalogEntry(replacementPath, updatedEntry);
        Assert.Equal(recomputed, updatedEntry.HashValue);
    }

    [Fact]
    public void UpdateEntry_LeavesNonUpdatedEntriesByteForByteIdentical()
    {
        CatalogFixturePaths fixture;
        try
        {
            fixture = CatalogFixtureGenerator.Generate(_rootDirectory);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        var before = CatalogParser.ParseFile(fixture.CatalogPath);
        var targetEntry = before.Entries.First();
        var targetIdentifier = targetEntry.OriginalFileName ?? targetEntry.ReferenceTag;
        var replacementPath = Path.Combine(fixture.RootDirectory, "replacement.txt");
        File.WriteAllText(replacementPath, "replacement payload v2");

        var updatedCatalogPath = Path.Combine(fixture.RootDirectory, "updated.cat");
        var update = CatalogUpdater.UpdateEntry(
            fixture.CatalogPath,
            targetIdentifier,
            replacementPath,
            updatedCatalogPath);

        var after = CatalogParser.ParseFile(updatedCatalogPath);
        Assert.Equal(before.Entries.Count, after.Entries.Count);

        var beforeByReferenceTag = before.Entries.ToDictionary(entry => entry.ReferenceTag, StringComparer.OrdinalIgnoreCase);
        var afterByReferenceTag = after.Entries.ToDictionary(entry => entry.ReferenceTag, StringComparer.OrdinalIgnoreCase);

        foreach (var (referenceTag, beforeEntry) in beforeByReferenceTag)
        {
            if (string.Equals(referenceTag, update.OldReferenceTag, StringComparison.OrdinalIgnoreCase))
            {
                var updatedEntry = after.Entries.Single(entry =>
                    string.Equals(entry.ReferenceTag, update.NewReferenceTag, StringComparison.OrdinalIgnoreCase));
                Assert.NotEqual(beforeEntry.HashValue, updatedEntry.HashValue);
                Assert.NotEqual(beforeEntry.ReferenceTag, updatedEntry.ReferenceTag);
                continue;
            }

            var afterEntry = afterByReferenceTag[referenceTag];
            Assert.Equal(beforeEntry.ReferenceTag, afterEntry.ReferenceTag);
            Assert.Equal(beforeEntry.HashAlgorithmOid, afterEntry.HashAlgorithmOid);
            Assert.Equal(beforeEntry.HashValue, afterEntry.HashValue);
            Assert.Equal(beforeEntry.EncodedMemberBytes, afterEntry.EncodedMemberBytes);
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_rootDirectory))
        {
            Directory.Delete(_rootDirectory, recursive: true);
        }
    }
}
