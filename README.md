# Octoparse-Experiment — Binary Forensic Inspector

A client-side binary forensic analysis workspace built around the imported `IsmayilOfficial/Octoparse-Experiment` repository. Because both `.otd` files are encrypted Octoparse Desktop task definitions with no runnable web source code, this tool provides browser-local inspection, entropy analysis, block diffing, cryptanalysis diagnostics, pattern scanning, reusable byte-range bookmarks, and multi-file comparison.

All analysis runs locally in the browser with `localStorage` persistence—no backend or external uploads required.

---

## Screenshots

### Overview & Checksums
View file inventory, SHA-256 / CRC32 / Adler-32 checksums, Chi-square uniformity tests, saved offset annotations, saved byte ranges, forensic findings, and one-click HTML / Markdown / JSON report or workspace snapshot exports.

![Overview dashboard showing analyzed repository files, checksums, and export controls](docs/screenshots/overview.png)

### Hex Dump, Range Selection & Data Decoder
Click-and-drag, `Shift + Click`, enter `Start`/`End`/`Length`, use `-16`/`-1`/`+1`/`+16` end nudges, or apply quick presets to inspect any byte slice. Highlighted slices compute live Shannon entropy, CRC32 (IEEE), Adler-32, SHA-256, Chi-square, unique/null/ASCII percentages, and can be copied, downloaded, or saved as reusable named range bookmarks.

![Hex Inspector with the shared 192-byte prefix highlighted showing slice checksums, entropy bar, and bookmark form](docs/screenshots/hex-range-selection.png)

### Entropy & Diff Heatmap (Dark Mode)
Visualize per-block Shannon entropy, block match/divergence, and byte-delta magnitude alongside an interactive sliding window entropy chart (`64B`–`512B` window, `16B`–`64B` step) with ciphertext/compressed threshold bands, File B overlay, and annotation markers.

![Dark mode Entropy Heatmap and Sliding Window Entropy Chart comparing the two .otd files](docs/screenshots/heatmap-dark.png)

### Cryptanalysis & Slice Lab
Check block alignment (`mod 8/16/32`), ECB duplicate 16B/8B blocks, PKCS#7/zero-tail padding, Index of Coincidence, serial correlation, autocorrelation lags (1–32 bytes), and test single-byte XOR keys (with ranked ASCII candidates) or Base64 encoding/decoding on any slice.

![Cryptanalysis view with Index of Coincidence, autocorrelation lag chart, and XOR slice preview](docs/screenshots/cryptanalysis.png)

### Multi-File Workspace & Arbitrary Pair Compare
Drag and drop additional local `.otd` or binary files (up to 20 MB) to analyze them across every tab—Heatmap, Hex & Decoder, Cryptanalysis, Pattern Scanner, Block Diff, and ASCII Strings—and assign any two files as **File A** and **File B** for synchronized pair comparisons.

![Upload & Compare workspace showing the active comparison pair and multi-file library](docs/screenshots/upload-compare.png)

---

## Verified Repository Findings

Both original `.otd` files remain unmodified in the repository root and in `public/repo/`.

| File | Size | 16B Blocks | Entropy (b/B) | Chi-Square (df=255) | CRC32 | Adler-32 | SHA-256 |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `WorldCup2018YouTube_VideoInformation_Copy.otd` | 4,992 B | 312 | 7.9634 | 253.8 | `19DB1F42` | `29A8C706` | `5201ba531c113dce6ed252735c7cc1e1d1f2b24b93a59429fad3f54cb10c968c` |
| `Worldcup2018YouTube_Comment_Copy.otd` | 6,832 B | 427 | 7.9692 | 291.7 | `CB426ECA` | `2FEF2922` | `43ae6145dbeb7dab6ea832322e0b4068a3987dfd5d44bab89483ed7b7005434f` |

- **Shared identical prefix (`0x0000–0x00BF`)**: First `192 B` (`12 × 16` blocks) match byte-for-byte (`H = 6.9266 b/B`, `CRC32 = CF1E0211`, `Adler-32 = 806F5E0D`, `Chi-Square = 269.3`, `136/256` unique bytes, `34.4%` printable ASCII).
- **Encrypted payload characteristics**: High entropy (~7.96–7.97 b/B), 16-byte aligned lengths, zero duplicate 16-byte blocks within either file, and uniform byte distribution consistent with encrypted task data.
- **Decrypting `.otd` files**: Requires Octoparse Desktop (`New → Import Tasks`) or an authenticated Octoparse CLI session.

---

## Key Features

- **Multi-file workspace**: Upload local binary files and switch or compare any arbitrary File A / File B pair across Overview, Heatmap, Hex & Decoder, Cryptanalysis, Pattern Scanner, Block Diff, and ASCII Strings.
- **Granular byte range selection & reusable bookmarks**: Select any slice via click-and-drag, `Shift + Click`, direct offset/length inputs, nudges, or presets, then save named ranges with their CRC32, Adler-32, and entropy stats.
- **Pattern scanner**: Search files with built-in or custom `localStorage`-persisted hex masks (supporting `??` wildcards) and ASCII literals, with CSV export and one-click jump to Hex Inspector.
- **Bookmarks drawer & `Cmd/Ctrl+K` quick jump**: Search and filter saved offset annotations and named byte ranges, jump straight to offsets (e.g., `0x00C0`), toggle theme, or trigger exports from the keyboard.
- **Workspace snapshot import/export**: Save or restore annotations, named ranges, custom scanner rules, workflow schemas, theme preference, active comparison pair, and uploaded files (up to 256 KB embedded) as a single JSON snapshot.
- **Report exports**: Export standalone HTML (with inline SVG histograms), Markdown, JSON, CSV (strings, sliding entropy, scanner matches), or raw binary slices.
- **Light & dark themes**: Persisted class-based theme toggle across all views.

---

## Local Development

```bash
npm install
npm run dev       # Starts Vite dev server on http://localhost:3000
npm run lint      # Runs TypeScript type-checking (tsc --noEmit)
npm run build     # Creates production build in dist/
```
