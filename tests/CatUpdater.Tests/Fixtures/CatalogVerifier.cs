using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.Pkcs;
using Microsoft.Win32.SafeHandles;

namespace CatUpdater.Tests.Fixtures;

internal static class CatalogVerifier
{
    public static bool IsUnsignedCatalog(string catalogPath)
    {
        var data = File.ReadAllBytes(catalogPath);
        var cms = new SignedCms();
        cms.Decode(data);
        return cms.SignerInfos.Count == 0;
    }

    public static VerificationResult VerifyFileAgainstCatalog(string catalogPath, string filePath)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new ToolUnavailableException("Catalog verification is only supported on Windows.");
        }

        var catalog = NativeMethods.CryptCATOpen(catalogPath, 0, IntPtr.Zero, 0, 0);
        if (catalog == IntPtr.Zero || catalog == NativeMethods.InvalidHandleValue)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"Failed to open catalog: {catalogPath}");
        }

        try
        {
            var tags = EnumerateReferenceTags(catalog);
            if (tags.Count == 0)
            {
                return new VerificationResult(false, "Catalog has no members.");
            }

            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var hash = CalculateCatalogHash(stream.SafeFileHandle);
            var hexHash = Convert.ToHexString(hash);

            var isValid = tags.Contains(hexHash, StringComparer.OrdinalIgnoreCase);
            var output = isValid
                ? $"Catalog membership valid. Calculated tag: {hexHash}"
                : $"Catalog membership invalid. Calculated tag: {hexHash}";

            return new VerificationResult(isValid, output);
        }
        finally
        {
            _ = NativeMethods.CryptCATClose(catalog);
        }
    }

    private static List<string> EnumerateReferenceTags(IntPtr catalogHandle)
    {
        var tags = new List<string>();
        IntPtr current = IntPtr.Zero;

        while (true)
        {
            current = NativeMethods.CryptCATEnumerateMember(catalogHandle, current);
            if (current == IntPtr.Zero)
            {
                break;
            }

            var member = Marshal.PtrToStructure<NativeMethods.CryptCatMember>(current);
            if (member.ReferenceTag != IntPtr.Zero)
            {
                var value = Marshal.PtrToStringUni(member.ReferenceTag);
                if (!string.IsNullOrWhiteSpace(value))
                {
                    tags.Add(value);
                }
            }
        }

        return tags;
    }

    private static byte[] CalculateCatalogHash(SafeFileHandle handle)
    {
        int hashSize = 0;
        if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle(handle.DangerousGetHandle(), ref hashSize, null, 0))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to determine catalog hash size.");
        }

        var hash = new byte[hashSize];
        if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle(handle.DangerousGetHandle(), ref hashSize, hash, 0))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to calculate catalog hash.");
        }

        if (hashSize != hash.Length)
        {
            Array.Resize(ref hash, hashSize);
        }

        return hash;
    }

    private static class NativeMethods
    {
        internal static readonly IntPtr InvalidHandleValue = new(-1);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern IntPtr CryptCATOpen(
            string fileName,
            uint openFlags,
            IntPtr provider,
            uint publicVersion,
            uint encodingType);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptCATClose(IntPtr catalog);

        [DllImport("wintrust.dll", SetLastError = true)]
        internal static extern IntPtr CryptCATEnumerateMember(IntPtr catalog, IntPtr previousMember);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptCATAdminCalcHashFromFileHandle(
            IntPtr fileHandle,
            ref int hashSize,
            byte[]? hash,
            int flags);

        [StructLayout(LayoutKind.Sequential)]
        internal struct CryptCatMember
        {
            public uint StructSize;
            public IntPtr ReferenceTag;
            public IntPtr FileName;
            public Guid SubjectType;
            public uint MemberFlags;
            public IntPtr IndirectData;
            public uint CertVersion;
            public uint Reserved;
            public IntPtr ReservedHandle;
            public CryptBlob EncodedIndirectData;
            public CryptBlob EncodedMemberInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct CryptBlob
        {
            public uint Count;
            public IntPtr Data;
        }
    }
}

internal readonly record struct VerificationResult(bool IsValid, string Output);
