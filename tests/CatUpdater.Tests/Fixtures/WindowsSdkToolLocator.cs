namespace CatUpdater.Tests.Fixtures;

internal static class WindowsSdkToolLocator
{
    private static readonly string[] CandidateVersions =
    [
        "10.0.26100.0",
        "10.0.22621.0",
    ];

    private static readonly string[] CandidateArchitectures =
    [
        "x64",
        "x86",
        "arm64",
        "arm",
    ];

    public static string? FindMakeCat() => FindTool("makecat.exe");

    public static string? FindSignTool()
    {
        var inBin = FindTool("signtool.exe");
        if (inBin is not null)
        {
            return inBin;
        }

        var appCertKit = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Windows Kits",
            "10",
            "App Certification Kit",
            "signtool.exe");

        return File.Exists(appCertKit) ? appCertKit : null;
    }

    private static string? FindTool(string toolName)
    {
        var baseDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Windows Kits",
            "10",
            "bin");

        foreach (var version in CandidateVersions)
        {
            foreach (var architecture in CandidateArchitectures)
            {
                var path = Path.Combine(baseDirectory, version, architecture, toolName);
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        if (!Directory.Exists(baseDirectory))
        {
            return null;
        }

        foreach (var versionDirectory in Directory.EnumerateDirectories(baseDirectory).OrderByDescending(x => x, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var architecture in CandidateArchitectures)
            {
                var path = Path.Combine(versionDirectory, architecture, toolName);
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        return null;
    }
}
