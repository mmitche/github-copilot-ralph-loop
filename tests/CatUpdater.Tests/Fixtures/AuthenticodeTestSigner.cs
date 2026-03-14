namespace CatUpdater.Tests.Fixtures;

internal static class AuthenticodeTestSigner
{
    public static void SignFileOrSkip(string filePath)
    {
        var signToolPath = WindowsSdkToolLocator.FindSignTool();
        if (signToolPath is null)
        {
            throw new ToolUnavailableException("signtool.exe was not found in Windows SDK.");
        }

        var certResult = ProcessRunner.Run(
            "powershell",
            "-NoProfile -Command \"$cert = New-SelfSignedCertificate -Type CodeSigningCert -CertStoreLocation 'Cert:\\CurrentUser\\My' -Subject ('CN=CatUpdaterTest-' + [Guid]::NewGuid().ToString()) -NotAfter (Get-Date).AddDays(1); if ($null -eq $cert) { exit 5 }; Write-Output $cert.Thumbprint\"",
            Path.GetDirectoryName(filePath)!);

        if (certResult.ExitCode != 0)
        {
            throw new ToolUnavailableException(
                $"failed to create self-signed cert. Output:{Environment.NewLine}{certResult.Output}");
        }

        var thumbprint = certResult.Output
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .LastOrDefault()?.Trim();

        if (string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new ToolUnavailableException("no thumbprint returned from certificate creation.");
        }

        var signResult = ProcessRunner.Run(
            signToolPath,
            $"sign /fd SHA256 /sha1 {thumbprint} /s My /v \"{filePath}\"",
            Path.GetDirectoryName(filePath)!);

        if (signResult.ExitCode != 0)
        {
            throw new ToolUnavailableException($"signtool signing failed.{Environment.NewLine}{signResult.Output}");
        }

        _ = ProcessRunner.Run(
            "powershell",
            $"-NoProfile -Command \"Remove-Item -Path 'Cert:\\CurrentUser\\My\\{thumbprint}' -ErrorAction SilentlyContinue\"",
            Path.GetDirectoryName(filePath)!);
    }
}
