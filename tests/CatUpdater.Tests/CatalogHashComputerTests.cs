using System.Security.Cryptography;
using CatUpdater.Catalog;
using CatUpdater.Tests.Fixtures;

namespace CatUpdater.Tests;

public sealed class CatalogHashComputerTests : IDisposable
{
    private const string Sha1Oid = "1.3.14.3.2.26";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

    private readonly string _rootDirectory = Path.Combine(
        Path.GetTempPath(),
        "CatUpdater.HashTests",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public void ComputeHash_ForNonPeFile_MatchesSha1AndSha256()
    {
        Directory.CreateDirectory(_rootDirectory);
        var filePath = Path.Combine(_rootDirectory, "content.bin");
        var content = Enumerable.Range(0, 1024).Select(i => (byte)(i % 251)).ToArray();
        File.WriteAllBytes(filePath, content);

        var expectedSha1 = SHA1.HashData(content);
        var expectedSha256 = SHA256.HashData(content);

        var actualSha1 = CatalogHashComputer.ComputeHash(filePath, Sha1Oid);
        var actualSha256 = CatalogHashComputer.ComputeHash(filePath, Sha256Oid);

        Assert.Equal(expectedSha1, actualSha1);
        Assert.Equal(expectedSha256, actualSha256);
    }

    [Fact]
    public void ComputeForCatalogEntry_MatchesCatalogHashes_ForUnmodifiedFixtureFiles()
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

        var catalog = CatalogParser.ParseFile(fixture.CatalogPath);
        Assert.NotEmpty(catalog.Entries);

        AssertCatalogContainsMatchingHashForFile(catalog, fixture.TextFilePath);
        AssertCatalogContainsMatchingHashForFile(catalog, fixture.BinaryFilePath);
        AssertCatalogContainsMatchingHashForFile(catalog, fixture.PeFilePath);
    }

    [Fact]
    public void ComputeHash_ForPeFile_IsStableAfterAuthenticodeSigning()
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

        var before = CatalogHashComputer.ComputeHash(fixture.PeFilePath, Sha256Oid);

        try
        {
            AuthenticodeTestSigner.SignFileOrSkip(fixture.PeFilePath);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        var after = CatalogHashComputer.ComputeHash(fixture.PeFilePath, Sha256Oid);
        Assert.Equal(before, after);
    }

    private static void AssertCatalogContainsMatchingHashForFile(CatalogFile catalog, string filePath)
    {
        var evaluatedEntries = catalog.Entries
            .Where(entry =>
            {
                var computedHash = CatalogHashComputer.ComputeForCatalogEntry(filePath, entry);
                return computedHash.AsSpan().SequenceEqual(entry.HashValue);
            })
            .ToList();

        Assert.True(
            evaluatedEntries.Count == 1,
            $"Expected exactly one matching catalog entry for '{Path.GetFileName(filePath)}' but found {evaluatedEntries.Count}.");
    }

    public void Dispose()
    {
        if (Directory.Exists(_rootDirectory))
        {
            Directory.Delete(_rootDirectory, recursive: true);
        }
    }
}
