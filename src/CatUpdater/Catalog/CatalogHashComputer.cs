using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CatUpdater.Catalog;

public static class CatalogHashComputer
{
    private const string Sha1Oid = "1.3.14.3.2.26";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string SpcPeImageDataOid = "1.3.6.1.4.1.311.2.1.15";
    private const int PeChecksumFieldLength = 4;
    private const int CertificateDirectoryEntryLength = 8;
    private const int CertificateDirectoryIndex = 4;
    private const int Pe32DataDirectoryOffset = 96;
    private const int Pe32PlusDataDirectoryOffset = 112;
    private const int ChecksumOffsetWithinOptionalHeader = 64;
    private static readonly byte[] ZeroChecksumField = new byte[PeChecksumFieldLength];
    private static readonly byte[] ZeroCertificateDirectoryEntry = new byte[CertificateDirectoryEntryLength];

    public static byte[] ComputeForCatalogEntry(string filePath, CatalogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(entry.HashAlgorithmOid);

        return ComputeCatalogCompatibleHash(filePath, entry.HashAlgorithmOid);
    }

    public static byte[] ComputeHash(string filePath, string hashAlgorithmOid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(hashAlgorithmOid);

        var hashAlgorithm = ResolveHashAlgorithm(hashAlgorithmOid);
        return TryGetPeHashLayout(filePath, out var peData)
            ? ComputeAuthenticodePeHash(peData, hashAlgorithm)
            : ComputeFlatFileHash(filePath, hashAlgorithm);
    }

    private static byte[] ComputeFlatFileHash(string filePath, HashAlgorithmName hashAlgorithm)
    {
        using var stream = File.OpenRead(filePath);
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);

        Span<byte> buffer = stackalloc byte[8192];
        while (true)
        {
            var bytesRead = stream.Read(buffer);
            if (bytesRead == 0)
            {
                break;
            }

            hasher.AppendData(buffer[..bytesRead]);
        }

        return hasher.GetHashAndReset();
    }

    private static byte[] ComputeFlatFileHash(byte[] fileBytes, HashAlgorithmName hashAlgorithm)
    {
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        hasher.AppendData(fileBytes);
        return hasher.GetHashAndReset();
    }

    private static byte[] ComputeAuthenticodePeHash(PeHashInput peData, HashAlgorithmName hashAlgorithm)
    {
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);

        AppendRange(hasher, peData.FileBytes, 0, peData.ChecksumOffset);
        hasher.AppendData(ZeroChecksumField);
        AppendRange(
            hasher,
            peData.FileBytes,
            peData.ChecksumOffset + PeChecksumFieldLength,
            peData.CertificateDirectoryEntryOffset);
        hasher.AppendData(ZeroCertificateDirectoryEntry);
        AppendRange(
            hasher,
            peData.FileBytes,
            peData.CertificateDirectoryEntryOffset + CertificateDirectoryEntryLength,
            peData.CertificateTableStartOffset);
        AppendRange(hasher, peData.FileBytes, peData.CertificateTableEndOffset, peData.FileBytes.Length);

        return hasher.GetHashAndReset();
    }

    private static void AppendRange(IncrementalHash hasher, byte[] bytes, int startInclusive, int endExclusive)
    {
        if (startInclusive < 0 || endExclusive < 0 || startInclusive > endExclusive || endExclusive > bytes.Length)
        {
            throw new FormatException("Computed PE hash range is out of bounds.");
        }

        if (startInclusive == endExclusive)
        {
            return;
        }

        hasher.AppendData(bytes.AsSpan(startInclusive, endExclusive - startInclusive));
    }

    private static HashAlgorithmName ResolveHashAlgorithm(string hashAlgorithmOid) =>
        hashAlgorithmOid switch
        {
            Sha1Oid => HashAlgorithmName.SHA1,
            Sha256Oid => HashAlgorithmName.SHA256,
            _ => throw new NotSupportedException($"Unsupported hash algorithm OID '{hashAlgorithmOid}'.")
        };

    private static byte[] ComputeCatalogCompatibleHash(string filePath, string hashAlgorithmOid)
    {
        if (!OperatingSystem.IsWindows())
        {
            return ComputeHash(filePath, hashAlgorithmOid);
        }

        var hashAlgorithmName = ResolveCatalogAlgorithmName(hashAlgorithmOid);
        if (!NativeMethods.CryptCATAdminAcquireContext2(out var catalogAdmin, IntPtr.Zero, hashAlgorithmName, IntPtr.Zero, 0))
        {
            throw BuildWin32Failure("CryptCATAdminAcquireContext2");
        }

        try
        {
            using var stream = File.OpenRead(filePath);
            var fileHandle = stream.SafeFileHandle.DangerousGetHandle();

            uint hashSize = 0;
            if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle2(catalogAdmin, fileHandle, ref hashSize, null, 0))
            {
                throw BuildWin32Failure("CryptCATAdminCalcHashFromFileHandle2 (size query)");
            }

            var hash = new byte[hashSize];
            if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle2(catalogAdmin, fileHandle, ref hashSize, hash, 0))
            {
                throw BuildWin32Failure("CryptCATAdminCalcHashFromFileHandle2 (data)");
            }

            return hash;
        }
        finally
        {
            _ = NativeMethods.CryptCATAdminReleaseContext(catalogAdmin, 0);
        }
    }

    private static string ResolveCatalogAlgorithmName(string hashAlgorithmOid) =>
        hashAlgorithmOid switch
        {
            Sha1Oid => "SHA1",
            Sha256Oid => "SHA256",
            _ => throw new NotSupportedException($"Unsupported hash algorithm OID '{hashAlgorithmOid}'.")
        };

    private static InvalidOperationException BuildWin32Failure(string operationName)
    {
        var error = Marshal.GetLastWin32Error();
        return new InvalidOperationException($"{operationName} failed with Win32 error {error}.");
    }

    private static bool TryGetPeHashLayout(string filePath, out PeHashInput peData)
    {
        peData = default;
        var fileBytes = File.ReadAllBytes(filePath);
        if (fileBytes.Length < 2 || fileBytes[0] != 'M' || fileBytes[1] != 'Z')
        {
            return false;
        }

        using var stream = new MemoryStream(fileBytes, writable: false);
        PEHeader? peHeader;
        int peHeaderStartOffset;

        try
        {
            using var peReader = new PEReader(stream, PEStreamOptions.LeaveOpen);
            peHeader = peReader.PEHeaders.PEHeader;
            peHeaderStartOffset = peReader.PEHeaders.PEHeaderStartOffset;
        }
        catch (BadImageFormatException)
        {
            return false;
        }

        if (peHeader is null)
        {
            return false;
        }

        var optionalHeaderStartOffset = peHeaderStartOffset + sizeof(uint) + 20;
        var checksumOffset = optionalHeaderStartOffset + ChecksumOffsetWithinOptionalHeader;
        var dataDirectoryStartOffset = optionalHeaderStartOffset + (peHeader.Magic == PEMagic.PE32
            ? Pe32DataDirectoryOffset
            : Pe32PlusDataDirectoryOffset);
        var certificateDirectoryEntryOffset = dataDirectoryStartOffset + (CertificateDirectoryIndex * CertificateDirectoryEntryLength);

        if (checksumOffset + PeChecksumFieldLength > fileBytes.Length ||
            certificateDirectoryEntryOffset + CertificateDirectoryEntryLength > fileBytes.Length)
        {
            return false;
        }

        var certTableStart = peHeader.CertificateTableDirectory.RelativeVirtualAddress;
        var certTableSize = peHeader.CertificateTableDirectory.Size;

        int certTableStartOffset;
        int certTableEndOffset;
        if (certTableStart <= 0 || certTableSize <= 0 || certTableStart >= fileBytes.Length)
        {
            certTableStartOffset = fileBytes.Length;
            certTableEndOffset = fileBytes.Length;
        }
        else
        {
            certTableStartOffset = certTableStart;
            certTableEndOffset = (int)Math.Min((long)fileBytes.Length, (long)certTableStart + certTableSize);
        }

        peData = new PeHashInput(
            fileBytes,
            checksumOffset,
            certificateDirectoryEntryOffset,
            certTableStartOffset,
            certTableEndOffset);
        return true;
    }

    private readonly record struct PeHashInput(
        byte[] FileBytes,
        int ChecksumOffset,
        int CertificateDirectoryEntryOffset,
        int CertificateTableStartOffset,
        int CertificateTableEndOffset);

    private static class NativeMethods
    {
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptCATAdminAcquireContext2(
            out IntPtr catalogAdmin,
            IntPtr subsystem,
            string hashAlgorithm,
            IntPtr strongHashPolicy,
            uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptCATAdminCalcHashFromFileHandle2(
            IntPtr catalogAdmin,
            IntPtr fileHandle,
            ref uint hashSize,
            [Out] byte[]? hash,
            uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptCATAdminReleaseContext(IntPtr catalogAdmin, uint flags);
    }
}
