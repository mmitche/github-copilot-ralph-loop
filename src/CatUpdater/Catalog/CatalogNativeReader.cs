using System.Runtime.InteropServices;

namespace CatUpdater.Catalog;

internal static class CatalogNativeReader
{
    public static IReadOnlyDictionary<string, string> TryReadOriginalFileNames(string catalogPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var catalog = NativeMethods.CryptCATOpen(catalogPath, 0, IntPtr.Zero, 0, 0);
        if (catalog == IntPtr.Zero || catalog == NativeMethods.InvalidHandleValue)
        {
            return result;
        }

        try
        {
            IntPtr current = IntPtr.Zero;
            while (true)
            {
                current = NativeMethods.CryptCATEnumerateMember(catalog, current);
                if (current == IntPtr.Zero)
                {
                    break;
                }

                var member = Marshal.PtrToStructure<NativeMethods.CryptCatMember>(current);
                var referenceTag = PtrToStringBestEffort(member.ReferenceTag);
                var fileName = PtrToStringBestEffort(member.FileName);

                if (!string.IsNullOrWhiteSpace(referenceTag) && !string.IsNullOrWhiteSpace(fileName))
                {
                    result[referenceTag] = fileName;
                }
            }
        }
        finally
        {
            _ = NativeMethods.CryptCATClose(catalog);
        }

        return result;
    }

    private static string? PtrToStringBestEffort(IntPtr pointer)
    {
        if (pointer == IntPtr.Zero)
        {
            return null;
        }

        var unicode = Marshal.PtrToStringUni(pointer);
        if (!string.IsNullOrWhiteSpace(unicode))
        {
            return unicode;
        }

        return Marshal.PtrToStringAnsi(pointer);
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
