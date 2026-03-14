using System.Formats.Asn1;
using System.Security.Cryptography.Pkcs;
using System.Text;

namespace CatUpdater.Catalog;

public static class CatalogUpdater
{
    private const string SpcIndirectDataOid = "1.3.6.1.4.1.311.2.1.4";

    public static CatalogUpdateResult UpdateEntry(
        string catalogPath,
        string entryFileName,
        string replacementFilePath,
        string? outputCatalogPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(catalogPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(entryFileName);
        ArgumentException.ThrowIfNullOrWhiteSpace(replacementFilePath);

        if (!File.Exists(catalogPath))
        {
            throw new FileNotFoundException("Catalog file was not found.", catalogPath);
        }

        if (!File.Exists(replacementFilePath))
        {
            throw new FileNotFoundException("Replacement file was not found.", replacementFilePath);
        }

        var parsedCatalog = CatalogParser.ParseFile(catalogPath);
        var targetEntry = parsedCatalog.Entries
            .FirstOrDefault(entry => EntryMatchesFileName(entry, entryFileName));

        if (targetEntry is null)
        {
            var namesByReferenceTag = CatalogNativeReader.TryReadOriginalFileNames(catalogPath);
            var referenceTag = namesByReferenceTag
                .FirstOrDefault(pair =>
                    string.Equals(pair.Value, entryFileName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Path.GetFileName(pair.Value), entryFileName, StringComparison.OrdinalIgnoreCase))
                .Key;

            if (!string.IsNullOrWhiteSpace(referenceTag))
            {
                targetEntry = parsedCatalog.Entries
                    .FirstOrDefault(entry => string.Equals(entry.ReferenceTag, referenceTag, StringComparison.OrdinalIgnoreCase));
            }
        }

        if (targetEntry is null)
        {
            throw new InvalidOperationException($"Catalog entry '{entryFileName}' was not found.");
        }

        var newHash = CatalogHashComputer.ComputeForCatalogEntry(replacementFilePath, targetEntry);
        var newReferenceTag = BuildUpdatedReferenceTag(targetEntry.ReferenceTag, newHash);

        var patchedCtl = PatchCtlMember(
            parsedCatalog.CtlContentBytes,
            targetEntry.ReferenceTag,
            targetEntry.HashValue,
            newHash,
            newReferenceTag);

        var updatedCatalogBytes = ReplaceCatalogCtlContent(parsedCatalog.RawCatalogBytes, parsedCatalog.CtlContentBytes, patchedCtl);
        var destinationPath = string.IsNullOrWhiteSpace(outputCatalogPath) ? catalogPath : outputCatalogPath;
        File.WriteAllBytes(destinationPath, updatedCatalogBytes);

        return new CatalogUpdateResult(
            targetEntry.OriginalFileName ?? entryFileName,
            targetEntry.HashValue,
            newHash,
            targetEntry.ReferenceTag,
            newReferenceTag,
            destinationPath);
    }

    private static byte[] ReplaceCatalogCtlContent(
        ReadOnlySpan<byte> rawCatalog,
        ReadOnlySpan<byte> originalCtl,
        ReadOnlySpan<byte> patchedCtl)
    {
        if (originalCtl.Length != patchedCtl.Length)
        {
            throw new InvalidOperationException("Updated CTL payload length changed unexpectedly.");
        }

        var cms = new SignedCms();
        cms.Decode(rawCatalog.ToArray());
        if (cms.ContentInfo.ContentType.Value != "1.3.6.1.4.1.311.10.1")
        {
            throw new FormatException($"Unsupported CMS content type '{cms.ContentInfo.ContentType.Value}'.");
        }

        var start = FindUniqueSequence(rawCatalog, originalCtl);
        if (start < 0)
        {
            throw new FormatException("Unable to locate CTL payload bytes inside the catalog envelope.");
        }

        var updated = rawCatalog.ToArray();
        patchedCtl.CopyTo(updated.AsSpan(start, patchedCtl.Length));
        return updated;
    }

    private static byte[] PatchCtlMember(
        ReadOnlySpan<byte> ctlContent,
        string targetReferenceTag,
        ReadOnlySpan<byte> oldHash,
        ReadOnlySpan<byte> newHash,
        string newReferenceTag)
    {
        var members = new List<CatalogMemberEncoding>();
        CollectMembers(ctlContent.ToArray(), members);

        var targetMember = members.FirstOrDefault(member =>
            string.Equals(member.ReferenceTag, targetReferenceTag, StringComparison.OrdinalIgnoreCase));

        if (targetMember is null)
        {
            throw new InvalidOperationException($"Catalog member with reference tag '{targetReferenceTag}' was not found.");
        }

        var updatedMember = ReplaceMemberData(targetMember.EncodedMemberBytes, targetMember.RawReferenceTagBytes, oldHash, newHash, newReferenceTag);
        if (updatedMember.Length != targetMember.EncodedMemberBytes.Length)
        {
            throw new InvalidOperationException("Updated member length changed unexpectedly.");
        }

        var ctlBuffer = ctlContent.ToArray();
        var memberIndex = FindUniqueSequence(ctlBuffer, targetMember.EncodedMemberBytes);
        if (memberIndex < 0)
        {
            throw new InvalidOperationException("Unable to locate target member bytes in CTL payload.");
        }

        updatedMember.CopyTo(ctlBuffer.AsSpan(memberIndex, updatedMember.Length));
        return ctlBuffer;
    }

    private static byte[] ReplaceMemberData(
        ReadOnlySpan<byte> encodedMemberBytes,
        ReadOnlySpan<byte> currentReferenceTagRawBytes,
        ReadOnlySpan<byte> oldHash,
        ReadOnlySpan<byte> newHash,
        string newReferenceTag)
    {
        if (oldHash.Length != newHash.Length)
        {
            throw new InvalidOperationException("Hash length mismatch; update would invalidate DER lengths.");
        }

        var updated = encodedMemberBytes.ToArray();
        var hashOffset = FindFirstSequence(updated, oldHash);
        if (hashOffset < 0)
        {
            throw new InvalidOperationException("Unable to locate existing hash bytes in target member.");
        }

        newHash.CopyTo(updated.AsSpan(hashOffset, newHash.Length));

        var newReferenceTagRawBytes = IsAsciiHex(currentReferenceTagRawBytes)
            ? Encoding.ASCII.GetBytes(newReferenceTag)
            : Convert.FromHexString(newReferenceTag);

        if (newReferenceTagRawBytes.Length != currentReferenceTagRawBytes.Length)
        {
            throw new InvalidOperationException("Reference tag length mismatch; update would invalidate DER lengths.");
        }

        var referenceOffset = FindFirstSequence(updated, currentReferenceTagRawBytes);
        if (referenceOffset < 0)
        {
            throw new InvalidOperationException("Unable to locate existing reference tag bytes in target member.");
        }

        newReferenceTagRawBytes.CopyTo(updated.AsSpan(referenceOffset, newReferenceTagRawBytes.Length));
        return updated;
    }

    private static string BuildUpdatedReferenceTag(string currentReferenceTag, ReadOnlySpan<byte> newHash) =>
        IsHexString(currentReferenceTag)
            ? Convert.ToHexString(newHash)
            : currentReferenceTag;

    private static bool EntryMatchesFileName(CatalogEntry entry, string entryFileName)
    {
        if (string.Equals(entry.ReferenceTag, entryFileName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(entry.OriginalFileName))
        {
            if (MatchesFileName(entry.OriginalFileName, entryFileName))
            {
                return true;
            }
        }

        foreach (var attribute in entry.Attributes)
        {
            if (!string.IsNullOrWhiteSpace(attribute.Name) && MatchesFileName(attribute.Name, entryFileName))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(attribute.Value) && MatchesFileName(attribute.Value, entryFileName))
            {
                return true;
            }

            foreach (var value in attribute.EncodedValues)
            {
                if (ContainsLikelyFileName(value, entryFileName))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesFileName(string candidate, string fileName) =>
        string.Equals(candidate, fileName, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Path.GetFileName(candidate), fileName, StringComparison.OrdinalIgnoreCase);

    private static bool ContainsLikelyFileName(ReadOnlySpan<byte> encoded, string fileName)
    {
        var ascii = Encoding.ASCII.GetString(encoded);
        if (ascii.Contains(fileName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if ((encoded.Length & 1) != 0)
        {
            return false;
        }

        var utf16 = Encoding.Unicode.GetString(encoded);
        return utf16.Contains(fileName, StringComparison.OrdinalIgnoreCase);
    }

    private static void CollectMembers(ReadOnlyMemory<byte> encodedValue, List<CatalogMemberEncoding> members)
    {
        if (TryParseMember(encodedValue, out var member))
        {
            members.Add(member);
            return;
        }

        AsnReader containerReader;
        try
        {
            var reader = new AsnReader(encodedValue, AsnEncodingRules.DER);
            var tag = reader.PeekTag();

            if (tag.TagClass == TagClass.Universal && tag.TagValue == (int)UniversalTagNumber.Sequence)
            {
                containerReader = reader.ReadSequence();
            }
            else if (tag.TagClass == TagClass.Universal && tag.TagValue == (int)UniversalTagNumber.Set)
            {
                containerReader = reader.ReadSetOf();
            }
            else if (tag.IsConstructed)
            {
                containerReader = reader.ReadSequence(tag);
            }
            else
            {
                return;
            }

            reader.ThrowIfNotEmpty();
        }
        catch (AsnContentException)
        {
            return;
        }

        while (containerReader.HasData)
        {
            CollectMembers(containerReader.ReadEncodedValue(), members);
        }
    }

    private static bool TryParseMember(ReadOnlyMemory<byte> encodedValue, out CatalogMemberEncoding member)
    {
        member = default!;
        AsnReader memberReader;

        try
        {
            var reader = new AsnReader(encodedValue, AsnEncodingRules.DER);
            var tag = reader.PeekTag();
            if (tag.TagClass != TagClass.Universal || tag.TagValue != (int)UniversalTagNumber.Sequence)
            {
                return false;
            }

            memberReader = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
        }
        catch (AsnContentException)
        {
            return false;
        }

        if (!memberReader.HasData || !memberReader.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
        {
            return false;
        }

        var referenceTagRawBytes = memberReader.ReadOctetString();
        var referenceTag = DecodeReferenceTag(referenceTagRawBytes);
        if (!memberReader.HasData)
        {
            return false;
        }

        AsnReader attributeReader;
        var attributeTag = memberReader.PeekTag();
        if (attributeTag.TagClass == TagClass.Universal && attributeTag.TagValue == (int)UniversalTagNumber.Set)
        {
            attributeReader = memberReader.ReadSetOf();
        }
        else if (attributeTag.TagClass == TagClass.Universal && attributeTag.TagValue == (int)UniversalTagNumber.Sequence)
        {
            attributeReader = memberReader.ReadSequence();
        }
        else
        {
            return false;
        }

        var hasSpcIndirectData = false;
        while (attributeReader.HasData)
        {
            var attributeSequence = attributeReader.ReadSequence();
            var oid = attributeSequence.ReadObjectIdentifier();
            if (oid == SpcIndirectDataOid)
            {
                hasSpcIndirectData = true;
            }

            _ = attributeSequence.ReadEncodedValue();
            attributeSequence.ThrowIfNotEmpty();
        }

        if (!hasSpcIndirectData)
        {
            return false;
        }

        memberReader.ThrowIfNotEmpty();
        member = new CatalogMemberEncoding(referenceTag, referenceTagRawBytes, encodedValue.ToArray());
        return true;
    }

    private static string DecodeReferenceTag(ReadOnlySpan<byte> referenceTagBytes) =>
        IsAsciiHex(referenceTagBytes)
            ? Encoding.ASCII.GetString(referenceTagBytes)
            : Convert.ToHexString(referenceTagBytes);

    private static bool IsHexString(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (!Uri.IsHexDigit(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAsciiHex(ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            if ((b is >= (byte)'0' and <= (byte)'9') ||
                (b is >= (byte)'A' and <= (byte)'F') ||
                (b is >= (byte)'a' and <= (byte)'f'))
            {
                continue;
            }

            return false;
        }

        return true;
    }

    private static int FindUniqueSequence(ReadOnlySpan<byte> source, ReadOnlySpan<byte> target)
    {
        if (target.IsEmpty || source.Length < target.Length)
        {
            return -1;
        }

        var first = source.IndexOf(target);
        if (first < 0)
        {
            return -1;
        }

        var secondStart = first + 1;
        if (secondStart <= source.Length - target.Length &&
            source[secondStart..].IndexOf(target) >= 0)
        {
            return -1;
        }

        return first;
    }

    private static int FindFirstSequence(ReadOnlySpan<byte> source, ReadOnlySpan<byte> target)
    {
        if (target.IsEmpty || source.Length < target.Length)
        {
            return -1;
        }

        return source.IndexOf(target);
    }

    private sealed record CatalogMemberEncoding(
        string ReferenceTag,
        byte[] RawReferenceTagBytes,
        byte[] EncodedMemberBytes);
}

public sealed record CatalogUpdateResult(
    string EntryFileName,
    byte[] OldHash,
    byte[] NewHash,
    string OldReferenceTag,
    string NewReferenceTag,
    string OutputCatalogPath);
