# dupefinder

A fast, zero-dependency duplicate file finder for macOS.

Detects duplicates by **SHA-256 content hash** — never by filename. Files are first
grouped by size (cheap O(n) filter), then hashed in parallel across all available CPU
cores using a built-in thread pool.

## Requirements

- macOS (uses CommonCrypto — pre-installed on every Mac)
- Xcode Command Line Tools: `xcode-select --install`

## Build

```sh
make
```

Or directly (one command, no package manager):

```sh
clang++ -std=c++17 -O2 -o dupefinder dupefinder.cpp
```

## Usage

```sh
# Scan ~/Downloads (default when no argument given)
./dupefinder

# Scan a specific directory
./dupefinder /path/to/directory
```

## Example output

```
Scanning: /Users/alice/Documents
Found 214 regular file(s).
12 candidate file(s) share a size — hashing content...
Using 10 thread(s).
Hashed 12 file(s) in 0.04 s.

Found 2 duplicate group(s).  Total recoverable: 5.1 MB

[Group 1]  3 copies  |  2.0 MB each  |  4.0 MB recoverable
  /Users/alice/Documents/report.pdf
  /Users/alice/Documents/backup/report.pdf
  /Users/alice/Downloads/report.pdf

[Group 2]  2 copies  |  104.0 KB each  |  104.0 KB recoverable
  /Users/alice/Documents/logo.png
  /Users/alice/Documents/assets/logo.png
```

Diagnostic messages (scanning progress, thread count, timing) go to stderr so you
can redirect stdout to a file without mixing them in:

```sh
./dupefinder ~/Desktop > report.txt
```

## Error handling

| Situation | Behaviour |
|---|---|
| Permission-denied directory | Silently skipped (`skip_permission_denied`) |
| Unreadable file | Warning to stderr; file skipped |
| Symbolic links | Always ignored |
| Empty files | Always ignored |
| Empty directory | Reports "No files found" |
| Non-existent path | Error message, exits with code 1 |

## How it works

1. `std::filesystem::recursive_directory_iterator` walks the tree, collecting all
   regular non-empty non-symlink files.
2. Files are grouped by byte size — only groups with ≥ 2 members can contain
   duplicates (eliminates most files without any I/O).
3. A thread pool (`std::thread::hardware_concurrency()` workers) hashes all
   remaining candidates via `CC_SHA256` (CommonCrypto).
4. Files with identical SHA-256 hashes are reported as duplicate groups, sorted by
   recoverable space descending.

Zero external dependencies — only the C++17 standard library and CommonCrypto.
# dupe-finder
