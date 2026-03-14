using CatUpdater.Catalog;
using System.CommandLine;

namespace CatUpdater;

public static class Program
{
    public static Task<int> Main(string[] args)
    {
        var catalogOption = new Option<string>("--catalog")
        {
            Description = "Path to the input catalog (.cat) file.",
        };

        var entryOption = new Option<string[]>("--entry")
        {
            Description = "Catalog entry filename to update. Repeat for multiple updates.",
            Arity = ArgumentArity.OneOrMore,
            AllowMultipleArgumentsPerToken = false,
        };

        var fileOption = new Option<string[]>("--file")
        {
            Description = "Replacement file path for each --entry value. Repeat to match entries.",
            Arity = ArgumentArity.OneOrMore,
            AllowMultipleArgumentsPerToken = false,
        };

        var outputOption = new Option<string?>("--output")
        {
            Description = "Optional output catalog path. Defaults to in-place update.",
        };

        var command = new RootCommand("Updates one or more entries in an unsigned Windows catalog (.cat) file.")
        {
            catalogOption,
            entryOption,
            fileOption,
            outputOption,
        };

        command.SetAction(parseResult =>
        {
            var catalogPath = parseResult.GetValue(catalogOption);
            var entryNames = parseResult.GetValue(entryOption);
            var replacementFiles = parseResult.GetValue(fileOption);
            var outputPath = parseResult.GetValue(outputOption);

            if (string.IsNullOrWhiteSpace(catalogPath))
            {
                Console.Error.WriteLine("Missing required option '--catalog'.");
                return 1;
            }

            if (entryNames is null || entryNames.Length == 0)
            {
                Console.Error.WriteLine("Missing required option '--entry'.");
                return 1;
            }

            if (replacementFiles is null || replacementFiles.Length == 0)
            {
                Console.Error.WriteLine("Missing required option '--file'.");
                return 1;
            }

            if (entryNames.Length != replacementFiles.Length)
            {
                Console.Error.WriteLine(
                    $"The number of --entry values ({entryNames.Length}) must match the number of --file values ({replacementFiles.Length}).");
                return 1;
            }

            try
            {
                var targetCatalogPath = string.IsNullOrWhiteSpace(outputPath)
                    ? catalogPath
                    : outputPath;

                if (!string.Equals(targetCatalogPath, catalogPath, StringComparison.OrdinalIgnoreCase))
                {
                    File.Copy(catalogPath, targetCatalogPath, overwrite: true);
                }

                for (var i = 0; i < entryNames.Length; i++)
                {
                    var update = CatalogUpdater.UpdateEntry(
                        targetCatalogPath,
                        entryNames[i],
                        replacementFiles[i],
                        targetCatalogPath);

                    Console.WriteLine(
                        $"Updated '{update.EntryFileName}': {Convert.ToHexString(update.OldHash)} -> {Convert.ToHexString(update.NewHash)}");
                }

                Console.WriteLine($"Catalog written to '{Path.GetFullPath(targetCatalogPath)}'.");
                return 0;
            }
            catch (Exception ex) when (
                ex is FileNotFoundException or
                DirectoryNotFoundException or
                InvalidOperationException or
                UnauthorizedAccessException or
                FormatException)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
        });

        return command.Parse(args).InvokeAsync();
    }
}
