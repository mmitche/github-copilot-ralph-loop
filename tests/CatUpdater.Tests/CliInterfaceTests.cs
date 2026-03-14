using CatUpdater.Catalog;
using CatUpdater.Tests.Fixtures;

namespace CatUpdater.Tests;

[Collection(ConsoleCollection.Name)]
public sealed class CliInterfaceTests : IDisposable
{
    private readonly string _rootDirectory = Path.Combine(
        Path.GetTempPath(),
        "CatUpdater.CliTests",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task HelpFlag_DisplaysUsageAndSucceeds()
    {
        var result = await InvokeProgramAsync("--help");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("--catalog", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("--entry", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("--file", result.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cli_UpdatesTextFileEntryAndWritesMatchingHash()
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
        var targetEntry = FindEntryMatchingFileHash(before, fixture.TextFilePath);
        var targetIdentifier = GetEntryIdentifier(targetEntry);

        var replacementPath = Path.Combine(fixture.RootDirectory, "cli-replacement-text.txt");
        File.WriteAllText(replacementPath, "updated text payload for CLI integration test");

        var outputCatalogPath = Path.Combine(fixture.RootDirectory, "cli-updated.cat");
        var result = await InvokeProgramAsync(
            "--catalog", fixture.CatalogPath,
            "--entry", targetIdentifier,
            "--file", replacementPath,
            "--output", outputCatalogPath);

        Assert.Equal(0, result.ExitCode);
        Assert.True(File.Exists(outputCatalogPath));
        Assert.Contains("Updated", result.StandardOutput, StringComparison.OrdinalIgnoreCase);

        var reparsed = CatalogParser.ParseFile(outputCatalogPath);
        var updatedEntry = FindEntryMatchingFileHash(reparsed, replacementPath);
        var recomputed = CatalogHashComputer.ComputeForCatalogEntry(replacementPath, updatedEntry);
        Assert.Equal(recomputed, updatedEntry.HashValue);

        Assert.NotEqual(targetEntry.HashValue, updatedEntry.HashValue);
    }

    [Fact]
    public async Task Cli_SupportsMultipleEntryUpdates_AndLeavesNonUpdatedEntriesUnchanged()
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
        var textEntry = FindEntryMatchingFileHash(before, fixture.TextFilePath);
        var peEntry = FindEntryMatchingFileHash(before, fixture.PeFilePath);
        var binaryEntryBefore = FindEntryMatchingFileHash(before, fixture.BinaryFilePath);
        var textIdentifier = GetEntryIdentifier(textEntry);
        var peIdentifier = GetEntryIdentifier(peEntry);

        var textReplacement = Path.Combine(fixture.RootDirectory, "cli-replacement-a.txt");
        var peReplacement = Path.Combine(fixture.RootDirectory, "cli-replacement-b.dll");
        File.WriteAllText(textReplacement, "updated payload A");
        File.Copy(fixture.PeFilePath, peReplacement, overwrite: true);

        var result = await InvokeProgramAsync(
            "--catalog", fixture.CatalogPath,
            "--entry", textIdentifier,
            "--file", textReplacement,
            "--entry", peIdentifier,
            "--file", peReplacement);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Updated", result.StandardOutput, StringComparison.OrdinalIgnoreCase);

        var reparsed = CatalogParser.ParseFile(fixture.CatalogPath);
        var textEntryAfter = FindEntryMatchingFileHash(reparsed, textReplacement);
        var peEntryAfter = FindEntryMatchingFileHash(reparsed, peReplacement);
        var binaryEntryAfter = FindEntryMatchingFileHash(reparsed, fixture.BinaryFilePath);

        Assert.Equal(CatalogHashComputer.ComputeForCatalogEntry(textReplacement, textEntryAfter), textEntryAfter.HashValue);
        Assert.Equal(CatalogHashComputer.ComputeForCatalogEntry(peReplacement, peEntryAfter), peEntryAfter.HashValue);
        Assert.Equal(CatalogHashComputer.ComputeForCatalogEntry(fixture.BinaryFilePath, binaryEntryAfter), binaryEntryAfter.HashValue);

        Assert.Equal(binaryEntryBefore.ReferenceTag, binaryEntryAfter.ReferenceTag);
        Assert.Equal(binaryEntryBefore.HashAlgorithmOid, binaryEntryAfter.HashAlgorithmOid);
        Assert.Equal(binaryEntryBefore.HashValue, binaryEntryAfter.HashValue);
        Assert.Equal(binaryEntryBefore.EncodedMemberBytes, binaryEntryAfter.EncodedMemberBytes);
        Assert.True(CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.BinaryFilePath).IsValid);
    }

    [Fact]
    public async Task Cli_UpdatesSignedPeEntryAndRestoresCatalogValidity()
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

        var beforeSigningCatalog = CatalogParser.ParseFile(fixture.CatalogPath);
        var peEntryBefore = FindEntryMatchingFileHash(beforeSigningCatalog, fixture.PeFilePath);
        var peIdentifier = GetEntryIdentifier(peEntryBefore);

        VerificationResult beforeSign;
        try
        {
            beforeSign = CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.PeFilePath);
            AuthenticodeTestSigner.SignFileOrSkip(fixture.PeFilePath);
        }
        catch (ToolUnavailableException)
        {
            return;
        }

        Assert.True(beforeSign.IsValid);
        Assert.False(CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.PeFilePath).IsValid);

        var result = await InvokeProgramAsync(
            "--catalog", fixture.CatalogPath,
            "--entry", peIdentifier,
            "--file", fixture.PeFilePath);

        Assert.Equal(0, result.ExitCode);

        var afterUpdate = CatalogParser.ParseFile(fixture.CatalogPath);
        var peEntryAfter = FindEntryMatchingFileHash(afterUpdate, fixture.PeFilePath);
        Assert.Equal(CatalogHashComputer.ComputeForCatalogEntry(fixture.PeFilePath, peEntryAfter), peEntryAfter.HashValue);
        Assert.True(CatalogVerifier.VerifyFileAgainstCatalog(fixture.CatalogPath, fixture.PeFilePath).IsValid);
    }

    [Fact]
    public async Task Cli_ReturnsNonZeroAndClearError_WhenEntryMissing()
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

        var replacementPath = Path.Combine(fixture.RootDirectory, "cli-replacement-missing.txt");
        File.WriteAllText(replacementPath, "replacement payload");

        var result = await InvokeProgramAsync(
            "--catalog", fixture.CatalogPath,
            "--entry", "does-not-exist.bin",
            "--file", replacementPath);

        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("was not found", result.StandardError, StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose()
    {
        if (Directory.Exists(_rootDirectory))
        {
            Directory.Delete(_rootDirectory, recursive: true);
        }
    }

    private static async Task<CliInvocationResult> InvokeProgramAsync(params string[] args)
    {
        var originalOut = Console.Out;
        var originalError = Console.Error;
        var stdout = new StringWriter();
        var stderr = new StringWriter();

        try
        {
            Console.SetOut(stdout);
            Console.SetError(stderr);
            var exitCode = await Program.Main(args);
            return new CliInvocationResult(exitCode, stdout.ToString(), stderr.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
            stdout.Dispose();
            stderr.Dispose();
        }
    }

    private static CatalogEntry FindEntryMatchingFileHash(CatalogFile catalog, string sourceFilePath)
    {
        var matches = catalog.Entries
            .Where(candidate => CatalogHashComputer.ComputeForCatalogEntry(sourceFilePath, candidate).SequenceEqual(candidate.HashValue))
            .ToList();

        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new InvalidOperationException($"No catalog entry hash matched file '{sourceFilePath}'."),
            _ => throw new InvalidOperationException($"Multiple catalog entries matched file '{sourceFilePath}'."),
        };
    }

    private static string GetEntryIdentifier(CatalogEntry entry) =>
        entry.OriginalFileName ?? entry.ReferenceTag;

    private readonly record struct CliInvocationResult(int ExitCode, string StandardOutput, string StandardError);
}
