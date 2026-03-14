using CatUpdater.Catalog;
using CatUpdater.Tests.Fixtures;

namespace CatUpdater.Tests;

public sealed class CatalogParserTests : IDisposable
{
    private readonly string _rootDirectory = Path.Combine(
        Path.GetTempPath(),
        "CatUpdater.ParserTests",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public void ParseFile_ExtractsCatalogEntriesAndMemberHashData()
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

        Assert.NotEmpty(catalog.CtlContentBytes);
        Assert.True(catalog.Entries.Count >= 3);

        foreach (var entry in catalog.Entries)
        {
            Assert.False(string.IsNullOrWhiteSpace(entry.ReferenceTag));
            Assert.False(string.IsNullOrWhiteSpace(entry.HashAlgorithmOid));
            Assert.NotEmpty(entry.HashValue);
        }
    }

    [Fact]
    public void ParseFile_ExtractsAdditionalAttributes_AndFilenameWhenPresent()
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
        Assert.All(
            catalog.Entries,
            static entry => Assert.NotEmpty(entry.Attributes));

        var hasNonHashAttribute = catalog.Entries
            .SelectMany(static entry => entry.Attributes)
            .Any(static attribute => attribute.Oid != "1.3.6.1.4.1.311.2.1.4");
        Assert.True(hasNonHashAttribute);

        var fileNames = catalog.Entries
            .Select(static entry => entry.OriginalFileName)
            .Where(static value => !string.IsNullOrWhiteSpace(value))
            .ToList();
        Assert.All(
            fileNames,
            static fileName => Assert.Equal(fileName, Path.GetFileName(fileName)));
    }

    [Fact]
    public void ParseFile_ThrowsOnMalformedCatalogData()
    {
        var malformed = new byte[] { 0x30, 0x03, 0x01, 0x01, 0xFF };
        Assert.ThrowsAny<Exception>(() => CatalogParser.Parse(malformed));
    }

    public void Dispose()
    {
        if (Directory.Exists(_rootDirectory))
        {
            Directory.Delete(_rootDirectory, recursive: true);
        }
    }
}
