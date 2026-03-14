using CatUpdater.Tests.Fixtures;

namespace CatUpdater.Tests;

public sealed class CatalogFixtureGenerationTests : IDisposable
{
    private readonly string _rootDirectory = Path.Combine(
        Path.GetTempPath(),
        "CatUpdater.Tests",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public void GeneratesReusableCatalogFixture_WithTxtPeAndBinary_AndUnsignedCatalog()
    {
        CatalogFixturePaths first;
        try
        {
            first = CatalogFixtureGenerator.Generate(_rootDirectory);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        Assert.True(File.Exists(first.CatalogPath));
        Assert.True(File.Exists(first.TextFilePath));
        Assert.True(File.Exists(first.PeFilePath));
        Assert.True(File.Exists(first.BinaryFilePath));
        Assert.True(File.Exists(first.CdfPath));
        Assert.True(CatalogVerifier.IsUnsignedCatalog(first.CatalogPath));

        var second = CatalogFixtureGenerator.Generate(_rootDirectory);
        Assert.True(File.Exists(second.CatalogPath));
    }

    [Fact]
    public void CatalogVerificationDetectsTextFileChangeAfterCatalogCreation()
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

        VerificationResult before;
        try
        {
            before = CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.TextFilePath);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        Assert.True(before.IsValid, $"Expected initial verification to succeed. Output:{Environment.NewLine}{before.Output}");

        File.AppendAllText(fixture.TextFilePath, "mutated-content");

        var after = CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.TextFilePath);
        Assert.False(after.IsValid, "Expected verification to fail after mutating the text file.");
    }

    [Fact]
    public void CatalogVerificationDetectsPeAuthenticodeSignAfterCatalogCreation()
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

        VerificationResult before;
        try
        {
            before = CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.PeFilePath);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        Assert.True(before.IsValid, $"Expected initial PE verification to succeed. Output:{Environment.NewLine}{before.Output}");

        try
        {
            AuthenticodeTestSigner.SignFileOrSkip(fixture.PeFilePath);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        var after = CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.PeFilePath);
        Assert.False(after.IsValid, "Expected verification to fail after Authenticode-signing the PE file.");
    }

    public void Dispose()
    {
        if (Directory.Exists(_rootDirectory))
        {
            Directory.Delete(_rootDirectory, recursive: true);
        }
    }
}
