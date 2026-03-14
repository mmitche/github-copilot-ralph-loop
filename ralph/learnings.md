# Learnings

## Technical Insights
- `dotnet new sln --format slnx` reliably creates a `.slnx` solution file compatible with `dotnet sln ... add`.
- WinTrust catalog handles from `CryptCATOpen` are raw `IntPtr`; wrap usage in `try/finally` and call `CryptCATClose` explicitly (cannot use `using var` on `nint`).
- makecat-generated CTL payloads are easiest to parse by recursively walking ASN.1 and selecting member sequences containing `SPC_INDIRECT_DATA` (`1.3.6.1.4.1.311.2.1.4`).
- Some catalogs do not populate per-member original filename attributes; parser should keep filename nullable while still surfacing all member attributes.
- `CryptCATAdminCalcHashFromFileHandle2` produces catalog-compatible member hashes for both PE and non-PE files and avoids makecat parity issues.
- Authenticode PE hashing requires zeroing checksum/certificate directory fields in-hash, not removing those bytes from the digest stream.
- With `System.CommandLine` 2.0.0, use `new Option<T>("--name")` plus `Description = ...`; passing description as the second constructor argument is treated as aliases.
- For makecat-generated fixtures where filename metadata may be sparse, integration tests can match entries by recomputing each entry-specific catalog hash against candidate files.

## Blockers & Resolutions
- None in this iteration.
