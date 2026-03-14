namespace CatUpdater.Catalog;

public sealed record CatalogFile(
    byte[] RawCatalogBytes,
    byte[] CtlContentBytes,
    IReadOnlyList<CatalogEntry> Entries);

public sealed record CatalogEntry(
    string ReferenceTag,
    byte[] HashValue,
    string HashAlgorithmOid,
    string? OriginalFileName,
    IReadOnlyList<CatalogAttribute> Attributes,
    string? IndirectDataContentTypeOid,
    byte[] EncodedMemberBytes);

public sealed record CatalogAttribute(
    string Oid,
    IReadOnlyList<byte[]> EncodedValues,
    string? Name,
    string? Value);
