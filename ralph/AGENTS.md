# AGENTS.md for CatUpdater — Windows Catalog File Updater

## Project Overview
This is a C# .NET 10 console application that updates file entries in Windows .cat (catalog) files.
Given an existing **unsigned** .cat file and one or more replacement files, the tool recomputes the file hash and updates the corresponding catalog entry — without requiring the original source files, makecat.exe, or the .cdf file.

## Tech Stack
- .NET 10 (net10.0), C#
- Windows-only (uses Windows crypto structures and PE format)
- xUnit for testing
- `System.Formats.Asn1` — ASN.1 DER reading/writing
- `System.Security.Cryptography.Pkcs` — PKCS#7 / CMS parsing (SignedCms)
- `System.Security.Cryptography` — hash computation (SHA-1, SHA-256)
- `System.Reflection.PortableExecutable` — PE header parsing for Authenticode hashing

## Setup Instructions
- .NET 10 SDK on Windows
- Windows SDK tools for test fixture generation: `makecat.exe`, `signtool.exe`
- No additional NuGet packages beyond the .NET 10 SDK (except `System.CommandLine` for CLI parsing)

## Key Commands

### Build & Run
```bash
dotnet restore
dotnet build
```

### Run the tool
```bash
dotnet run --project src/CatUpdater -- --catalog <path.cat> --entry <filename> --file <new-file-path>
```

### Run tests
```bash
dotnet test
```

## Project Structure
```
src/CatUpdater/              — Console app: CLI entry point + catalog manipulation logic
tests/CatUpdater.Tests/      — Unit and integration tests
tests/CatUpdater.Tests/Fixtures/ — Test fixture helpers (makecat invocation, .cdf generation)
```

## Key Concepts

### .cat File Format
A .cat file is a **PKCS#7 SignedData** structure (CMS envelope). Even unsigned catalogs use this envelope.
The embedded content is a **Certificate Trust List (CTL)** encoded in ASN.1 DER:

```
CatalogList ::= SEQUENCE {
    dwSubjectVersion    UTF8String,          -- e.g. "1"
    catalogListId       OBJECT IDENTIFIER,   -- 1.3.6.1.4.1.311.12.1.1 or .3
    utcNotAfter         UTCTime,
    catalogListMembers  SEQUENCE OF CatalogListMember,
    catalogAttributes   [0] SET OF Attribute OPTIONAL
}

CatalogListMember ::= SEQUENCE {
    referenceTag    OCTET STRING,   -- typically hex-encoded hash
    attributes      SET OF Attribute
}
```

Each member's attributes can include:
- **SPC_INDIRECT_DATA** (`1.3.6.1.4.1.311.2.1.4`) — contains the file hash + hash algorithm
- **CAT_NAMEVALUE** (`1.3.6.1.4.1.311.12.2.1`) — name/value pair (e.g., original filename, OS attribute)
- **CAT_MEMBERINFO** (`1.3.6.1.4.1.311.12.2.2`) — member GUID + certificate version

### Important OIDs
| OID | Name |
|-----|------|
| `1.3.6.1.4.1.311.12.1.1` | szOID_CATALOG_LIST |
| `1.3.6.1.4.1.311.12.1.3` | szOID_CATALOG_LIST_MEMBER_V2 |
| `1.3.6.1.4.1.311.2.1.4`  | SPC_INDIRECT_DATA_OBJID |
| `1.3.6.1.4.1.311.2.1.15` | SPC_PE_IMAGE_DATA_OBJID |
| `1.3.6.1.4.1.311.12.2.1` | CAT_NAMEVALUE_OBJID |
| `1.3.6.1.4.1.311.12.2.2` | CAT_MEMBERINFO_OBJID |

### Authenticode PE Hashing
For PE files, Authenticode hashing excludes specific regions:
1. The PE Checksum field (4 bytes at offset `optionalHeaderOffset + 64`)
2. The Certificate Table directory entry (8 bytes in the data directory)
3. The Attribute Certificate Table data (at end of file, if present)

Everything else is hashed in order. Use `PEReader` to locate these offsets.

### Flat File Hashing
For non-PE files, simply hash the entire file content with the algorithm specified in the catalog entry.

## Coding Conventions
- Use nullable reference types (`<Nullable>enable</Nullable>`)
- Use implicit usings (`<ImplicitUsings>enable</ImplicitUsings>`)
- Warnings as errors (`<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`)
- Follow idiomatic C# / .NET 10 best practices
- Prefer stock .NET APIs over P/Invoke where possible
- Windows-only P/Invoke is acceptable where no managed alternative exists

## Testing Expectations
- **Fixture generation**: use `makecat.exe` to create real .cat files from .cdf definitions
- **Integration tests**: full parse → update → write → verify pipeline
- **Unit tests**: individual parsing and hash computation components
- **Graceful skipping**: tests requiring Windows SDK tools should skip (not fail) if tools aren't found
- **Verification**: use signtool or P/Invoke to wintrust.dll to validate catalog entries

## Boundaries
- Only handles **unsigned** .cat files (no signature preservation or re-signing)
- Does **not** recreate catalogs from scratch — only updates existing entries
- Does **not** require the original .cdf or all original source files
- Windows-only — no cross-platform support needed
- Do not modify ralph/ directory files except learnings.md and state/progress.txt