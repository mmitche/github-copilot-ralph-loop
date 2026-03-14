using System.Formats.Asn1;
using System.Security.Cryptography.Pkcs;
using System.Text;

namespace CatUpdater.Catalog;

public static class CatalogParser
{
    private const string SpcIndirectDataOid = "1.3.6.1.4.1.311.2.1.4";
    private const string CatNameValueOid = "1.3.6.1.4.1.311.12.2.1";
    private const int MinimumCandidateStringLength = 3;

    public static CatalogFile ParseFile(string catalogPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(catalogPath);
        var parsed = Parse(File.ReadAllBytes(catalogPath));

        var namesByReferenceTag = CatalogNativeReader.TryReadOriginalFileNames(catalogPath);
        if (namesByReferenceTag.Count == 0)
        {
            return parsed;
        }

        var updatedEntries = parsed.Entries
            .Select(entry =>
            {
                if (!string.IsNullOrWhiteSpace(entry.OriginalFileName))
                {
                    return entry;
                }

                return namesByReferenceTag.TryGetValue(entry.ReferenceTag, out var fileName)
                    ? entry with { OriginalFileName = fileName }
                    : entry;
            })
            .ToList();

        return parsed with { Entries = updatedEntries };
    }

    public static CatalogFile Parse(ReadOnlySpan<byte> catalogBytes)
    {
        if (catalogBytes.IsEmpty)
        {
            throw new ArgumentException("Catalog bytes must not be empty.", nameof(catalogBytes));
        }

        var cms = new SignedCms();
        cms.Decode(catalogBytes.ToArray());
        var ctlContent = cms.ContentInfo.Content;
        if (ctlContent.Length == 0)
        {
            throw new FormatException("Catalog PKCS#7 envelope has no CTL content.");
        }

        var entries = ParseCtlMembers(ctlContent);
        return new CatalogFile(catalogBytes.ToArray(), ctlContent.ToArray(), entries);
    }

    private static IReadOnlyList<CatalogEntry> ParseCtlMembers(ReadOnlyMemory<byte> ctlContent)
    {
        var members = new List<CatalogEntry>();
        CollectMembersFromEncoded(ctlContent.ToArray(), members);

        var deduplicated = members
            .GroupBy(static entry => entry.ReferenceTag, StringComparer.OrdinalIgnoreCase)
            .Select(static group => group.First())
            .ToList();

        if (deduplicated.Count == 0)
        {
            throw new FormatException("No catalog members with SPC indirect hash data were found.");
        }

        return deduplicated;
    }

    private static void CollectMembersFromEncoded(ReadOnlyMemory<byte> encodedValue, List<CatalogEntry> members)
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
            CollectMembersFromEncoded(containerReader.ReadEncodedValue(), members);
        }
    }

    private static bool TryParseMember(ReadOnlyMemory<byte> encodedValue, out CatalogEntry member)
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

        var referenceTagBytes = memberReader.ReadOctetString();
        var referenceTag = DecodeReferenceTag(referenceTagBytes);

        if (!memberReader.HasData)
        {
            return false;
        }

        AsnReader attributeReader;
        var nextTag = memberReader.PeekTag();
        if (nextTag.TagClass == TagClass.Universal && nextTag.TagValue == (int)UniversalTagNumber.Set)
        {
            attributeReader = memberReader.ReadSetOf();
        }
        else if (nextTag.TagClass == TagClass.Universal && nextTag.TagValue == (int)UniversalTagNumber.Sequence)
        {
            attributeReader = memberReader.ReadSequence();
        }
        else
        {
            return false;
        }

        var attributes = ParseAttributes(attributeReader);
        memberReader.ThrowIfNotEmpty();

        var hashValue = Array.Empty<byte>();
        var hashAlgorithmOid = string.Empty;
        string? indirectDataContentTypeOid = null;
        string? originalFileName = null;

        foreach (var attribute in attributes)
        {
            if (attribute.Oid == SpcIndirectDataOid && attribute.EncodedValues.Count > 0)
            {
                var hashInfo = ParseSpcIndirectData(attribute.EncodedValues[0]);
                hashAlgorithmOid = hashInfo.AlgorithmOid;
                hashValue = hashInfo.Hash;
                indirectDataContentTypeOid = hashInfo.ContentTypeOid;
            }

            if (attribute.Oid == CatNameValueOid)
            {
                if (!string.IsNullOrWhiteSpace(attribute.Name) &&
                    string.Equals(attribute.Name, "File", StringComparison.OrdinalIgnoreCase))
                {
                    originalFileName = attribute.Value;
                }
                else if (IsLikelyFilename(attribute.Value))
                {
                    originalFileName = attribute.Value;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(originalFileName))
        {
            foreach (var attribute in attributes)
            {
                originalFileName = TryExtractFilenameFromAttribute(attribute);
                if (!string.IsNullOrWhiteSpace(originalFileName))
                {
                    break;
                }
            }
        }

        if (hashValue.Length == 0 || string.IsNullOrWhiteSpace(hashAlgorithmOid))
        {
            return false;
        }

        member = new CatalogEntry(
            referenceTag,
            hashValue,
            hashAlgorithmOid,
            originalFileName,
            attributes,
            indirectDataContentTypeOid,
            encodedValue.ToArray());
        return true;
    }

    private static IReadOnlyList<CatalogAttribute> ParseAttributes(AsnReader attributesReader)
    {
        var attributes = new List<CatalogAttribute>();

        while (attributesReader.HasData)
        {
            var attributeSequence = attributesReader.ReadSequence();
            var oid = attributeSequence.ReadObjectIdentifier();
            var valuesReader = attributeSequence.ReadSetOf();

            var encodedValues = new List<byte[]>();
            while (valuesReader.HasData)
            {
                encodedValues.Add(valuesReader.ReadEncodedValue().ToArray());
            }

            valuesReader.ThrowIfNotEmpty();
            attributeSequence.ThrowIfNotEmpty();

            var (name, value) = oid == CatNameValueOid
                ? ParseNameValueAttribute(encodedValues)
                : (null, (string?)null);

            attributes.Add(new CatalogAttribute(oid, encodedValues, name, value));
        }

        attributesReader.ThrowIfNotEmpty();
        return attributes;
    }

    private static (string? Name, string? Value) ParseNameValueAttribute(IReadOnlyList<byte[]> encodedValues)
    {
        foreach (var encodedValue in encodedValues)
        {
            var strings = ExtractLikelyStrings(encodedValue);
            if (strings.Count == 0)
            {
                continue;
            }

            if (strings.Count == 1)
            {
                return (null, strings[0]);
            }

            return (strings[0], strings[1]);
        }

        return (null, null);
    }

    private static (string AlgorithmOid, byte[] Hash, string? ContentTypeOid) ParseSpcIndirectData(ReadOnlyMemory<byte> encodedValue)
    {
        var reader = new AsnReader(encodedValue, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();

        string? contentTypeOid = null;
        var data = sequence.ReadSequence();
        if (data.HasData)
        {
            contentTypeOid = data.ReadObjectIdentifier();
        }

        while (data.HasData)
        {
            _ = data.ReadEncodedValue();
        }

        var digestInfo = sequence.ReadSequence();

        var algorithmIdentifier = digestInfo.ReadSequence();
        var algorithmOid = algorithmIdentifier.ReadObjectIdentifier();
        while (algorithmIdentifier.HasData)
        {
            _ = algorithmIdentifier.ReadEncodedValue();
        }

        var hash = digestInfo.ReadOctetString();
        digestInfo.ThrowIfNotEmpty();

        while (sequence.HasData)
        {
            _ = sequence.ReadEncodedValue();
        }

        sequence.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        return (algorithmOid, hash, contentTypeOid);
    }

    private static string DecodeReferenceTag(ReadOnlySpan<byte> referenceTagBytes)
    {
        if (referenceTagBytes.Length == 0)
        {
            throw new FormatException("Catalog member has an empty reference tag.");
        }

        if (IsAsciiHex(referenceTagBytes))
        {
            return Encoding.ASCII.GetString(referenceTagBytes);
        }

        return Convert.ToHexString(referenceTagBytes);
    }

    private static bool IsAsciiHexByte(byte value) =>
        (value is >= (byte)'0' and <= (byte)'9') ||
        (value is >= (byte)'A' and <= (byte)'F') ||
        (value is >= (byte)'a' and <= (byte)'f');

    private static bool IsAsciiHex(ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            if (!IsAsciiHexByte(b))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLikelyFilename(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var fileName = Path.GetFileName(value);
        if (!string.Equals(fileName, value, StringComparison.Ordinal))
        {
            return false;
        }

        return fileName.Contains('.', StringComparison.Ordinal) &&
               fileName.IndexOfAny(Path.GetInvalidFileNameChars()) < 0;
    }

    private static List<string> ExtractLikelyStrings(ReadOnlySpan<byte> data)
    {
        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var asciiBuilder = new StringBuilder();
        foreach (var value in data)
        {
            if (value is >= 32 and <= 126)
            {
                asciiBuilder.Append((char)value);
            }
            else
            {
                AddCandidate(asciiBuilder.ToString(), candidates);
                asciiBuilder.Clear();
            }
        }

        AddCandidate(asciiBuilder.ToString(), candidates);

        var unicodeBuilder = new StringBuilder();
        for (var i = 0; i + 1 < data.Length; i += 2)
        {
            var low = data[i];
            var high = data[i + 1];
            if (high == 0 && low is >= 32 and <= 126)
            {
                unicodeBuilder.Append((char)low);
            }
            else
            {
                AddCandidate(unicodeBuilder.ToString(), candidates);
                unicodeBuilder.Clear();
            }
        }

        AddCandidate(unicodeBuilder.ToString(), candidates);
        return candidates.ToList();
    }

    private static void AddCandidate(string candidate, ISet<string> candidates)
    {
        if (candidate.Length < MinimumCandidateStringLength)
        {
            return;
        }

        var trimmed = candidate.Trim();
        if (trimmed.Length < MinimumCandidateStringLength)
        {
            return;
        }

        candidates.Add(trimmed);
    }

    private static string? TryExtractFilenameFromAttribute(CatalogAttribute attribute)
    {
        if (IsLikelyFilename(attribute.Value))
        {
            return attribute.Value;
        }

        foreach (var encoded in attribute.EncodedValues)
        {
            foreach (var candidate in ExtractLikelyStrings(encoded))
            {
                if (IsLikelyFilename(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }
}
