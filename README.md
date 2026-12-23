# Octoparse-Experiment — Binary Forensic Inspector

A client-side binary forensic analysis workspace built around the imported `IsmayilOfficial/Octoparse-Experiment` repository. Because both `.otd` files are encrypted Octoparse Desktop task definitions with no runnable web source code, this tool provides browser-local inspection, an auto-segmented binary region map & triage summary, a custom binary struct template parser overlay, non-destructive in-memory hex editing with undo/redo and IPS import/export, patch diff tables in HTML/Markdown/JSON reports, synchronized 3-pane hex diffing, side-by-side saved range comparison, deep File A vs File B statistical charts, 2D byte digraph & Hilbert spatial maps, Kasiski repeating-key XOR analysis, a chained transform & decoding recipe lab, raw-byte regex & hex wildcard scanning with persistent custom rules, embedded signature carving with zlib/deflate/gzip inflate probing, inline block entropy sparklines, Python/C/YARA slice snippet export, ASCII/UTF-16LE/UTF-16BE string extraction, entropy heatmaps, reusable byte-range bookmarks, and multi-file comparison.

All analysis runs locally in the browser with `localStorage` persistence—no backend or external uploads required.

---

## Screenshots

### Overview, Region Map & Checksums
View file inventory, SHA-256 / CRC32 / Adler-32 checksums, Chi-square uniformity tests, an **Auto-Segmented Binary Region Map** with triage verdict (`Padding`, `ASCII`, `Structured`, `Dense`, `Compressed`, `High-Entropy`), saved offset annotations, saved byte ranges, forensic findings, and one-click HTML / Markdown / JSON report exports (including **In-Memory Byte Patches** diff tables) or workspace snapshot backups.

![Overview dashboard showing analyzed repository files, checksums, and export controls](docs/screenshots/overview.png)

### Synchronized 3-Pane Hex Diff, Range Compare & Deep Statistics
Compare any File A / File B pair byte-by-byte with synchronized scrolling, live `A ⊕ B` XOR delta view, `Prev Diff` / `Next Diff` contiguous mismatch region jumps (highlighting the exact `0x00C0` boundary after the shared 192-byte prefix), JSON diff export, side-by-side **Range Compare** for saved byte-range bookmarks (or header/body presets), and deep statistical comparisons (Pearson correlation, XOR entropy, mean Hamming distance, mod-16 lane entropy, and bit-density profiles).

![Synchronized 3-pane hex diff showing File A, File B, and A XOR B delta at the 0x00C0 divergence boundary](docs/screenshots/block-diff.png)

![Side-by-side Range Compare aligned from relative byte +0x000 with similarity, Hamming, entropy, CRC32, and XOR delta](docs/screenshots/range-compare.png)

![Deep Statistical Comparison showing Pearson correlation, XOR entropy, mod-16 lane entropy, and Hamming distance charts](docs/screenshots/diff-deep-stats.png)

### 2D Byte Digraph & Hilbert Space-Filling Map
Visualize adjacent byte transitions (`b[i] → b[i+1]`) across a 256×256 thermal digraph (`Full`, `0–191`, or `192+` scope, with CSV export) alongside a 2D Hilbert space-filling map (`Byte Class`, `Byte Value`, or `Diff vs B`) that preserves spatial locality and jumps straight to Hex Inspector on click.

![2D Byte Digraph and Hilbert Space-Filling Map showing uniform encrypted distribution](docs/screenshots/byte-maps.png)

### Hex Dump, Struct Parser, In-Memory Hex Editor & Snippets
Click-and-drag, `Shift + Click`, enter `Start`/`End`/`Length`, use `-16`/`-1`/`+1`/`+16` end nudges, or apply quick presets to inspect any byte slice. Toggle **Struct Parser** to parse live C-like binary templates (`u8`, `i8`, `u16le/be`, `i16le/be`, `u32le/be`, `i32le/be`, `f32le/be`, `bytes[N]`, `hex[N]`, `ascii[N]`) from built-in presets or custom definitions anchored at `0x0000` or the current offset, with click-to-highlight rows and color overlays right on the hex table. Toggle **Edit Mode** for non-destructive in-memory byte editing with emerald diff highlights, Undo/Redo, Revert, **Import IPS** patch files (standard and RLE hunks), and **Patched `.bin`**, **IPS**, **JSON**, or **Diff `.txt`** export. An inline **Block Entropy Sparkline** directly above the offset header highlights cryptographic vs. structured regions at a glance, and highlighted slices compute live Shannon entropy, CRC32 (IEEE), Adler-32, SHA-256, Chi-square, unique/null/ASCII percentages, save as reusable named range bookmarks, and export ready-to-paste **Python**, **C**, and **YARA** snippets.

![Hex Inspector with inline block entropy sparkline, highlighted 192-byte prefix, checksums, bookmark form, and YARA snippet export](docs/screenshots/hex-range-selection.png)

![In-memory Hex Editor showing modified bytes highlighted in emerald, undo/redo controls, and Patched .bin / IPS / JSON / Diff .txt exports](docs/screenshots/hex-editor.png)

### Entropy & Diff Heatmap (Dark Mode)
Visualize per-block Shannon entropy, block match/divergence, and byte-delta magnitude alongside an interactive sliding window entropy chart (`64B`–`512B` window, `16B`–`64B` step) with ciphertext/compressed threshold bands, File B overlay, and annotation markers.

![Dark mode Entropy Heatmap and Sliding Window Entropy Chart comparing the two .otd files](docs/screenshots/heatmap-dark.png)

### Pattern Scanner, Raw-Byte Regex Search & Signature Carver
Run ad-hoc raw-byte regular expressions (`\x41\xD7.{2}\x3F`), hex masks with `??` or nibble wildcards (`4?`), or ASCII queries—and save any of them as persistent `localStorage` rules (also preserved in JSON workspace snapshots). Includes embedded container/archive magic header detection (PNG, ZIP, Gzip, Zlib, PDF, SQLite, ELF, PE, etc.), `.bin` carving, and browser-native `zlib` / `raw deflate` / `gzip` inflate probes.

![Pattern Scanner with Quick Regex & Hex Wildcard Search, live matches, saved REGEX rule, and Embedded Signatures Carver](docs/screenshots/scanner-regex-search.png)

![Pattern Scanner with Embedded Signatures & Carver and Zlib/Deflate/Gzip Inflate Probe](docs/screenshots/scanner-carver.png)

### Cryptanalysis, Kasiski & Chained Transform Recipe Lab
Check block alignment (`mod 8/16/32`), ECB duplicate 16B/8B blocks, PKCS#7/zero-tail padding, Index of Coincidence, serial correlation, and autocorrelation lags (1–32 bytes), rank repeating XOR key lengths (2–24 bytes) via normalized Hamming distance, column IoC, and Kasiski trigram spacing, and chain reversible decoding steps (`XOR`, `ADD`, `SUB`, `ROL`, `NOT`, `Reverse`, `Swap16`, `Base64`, `Hex`, `Zlib`/`Deflate`/`Gzip`) with per-step size, entropy, and CRC32 readouts.

![Cryptanalysis view with Index of Coincidence, autocorrelation lag chart, and XOR slice preview](docs/screenshots/cryptanalysis.png)

![Kasiski Key-Length Estimator and Repeating-Key XOR tester showing Hamming distance, column IoC, and key recovery](docs/screenshots/cryptanalysis-kasiski.png)

![Chained Transform & Decoding Recipe Lab with presets, step ordering, live entropy/CRC32 tracking, and ASCII/Hex previews](docs/screenshots/cryptanalysis-recipe.png)

### Multi-File Workspace & Arbitrary Pair Compare
Drag and drop additional local `.otd` or binary files (up to 20 MB) to analyze them across every tab—Heatmap, Byte Maps, Hex & Decoder, Cryptanalysis, Pattern Scanner, Block Diff, and ASCII Strings—and switch **File A** and **File B** globally from the sidebar or Upload & Compare tab.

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

- **Multi-file workspace & global pair switcher**: Upload local binary files and switch or swap any arbitrary **File A / File B** pair right from the sidebar across Heatmap, Byte Maps, Hex & Decoder, Cryptanalysis, Pattern Scanner, Block Diff, and ASCII Strings.
- **Synchronized 3-pane hex diff, range compare & deep stats**: Compare File A, File B, and `A ⊕ B` XOR delta side-by-side with `Prev Diff` / `Next Diff` span navigation, compare any two saved byte ranges aligned from byte `+0x000`, and inspect Pearson correlation, XOR entropy, mod-16 lane entropy, and Hamming distance charts.
- **2D Byte Digraph & Hilbert Map**: Render 256×256 byte-pair transition density plots (with CSV export) and clickable Hilbert space-filling curves (`Byte Class`, `Byte Value`, `Diff vs B`).
- **Kasiski, Repeating-Key XOR & Chained Transform Recipe Lab**: Rank candidate key lengths (2–24 bytes), test repeating keys, and chain persisted transform steps (`XOR`, `ADD`, `SUB`, `ROL`, `NOT`, `Reverse`, `Swap16`, `Base64`, `Hex`, `Zlib`/`Deflate`/`Gzip`) with per-step entropy/CRC32 tracking and `.bin` export.
- **In-memory hex editor, IPS import/export & patch reports**: Edit bytes non-destructively inside Hex & Decoder with undo/redo, zero-range fill, live recalculated checksums/entropy, modified byte highlights, **Import IPS** patch loading (including RLE hunks), export to patched `.bin`, binary **IPS**, **JSON**, or diff `.txt`, and automatic **In-Memory Byte Patches** diff tables in HTML, Markdown, and JSON reports.
- **Custom binary struct template parser overlay**: Parse C-like field definitions with built-in header presets (`Octoparse Header Probe`, `Generic TLV Header`, `ZIP Local Header`), `localStorage` persistence, `0x0000` vs. anchor offset base, click-to-highlight ranges, and toggleable hex color overlays.
- **Auto-segmented binary region map & triage summary**: Automatically classify windows (`32B`–`256B`) using small-sample-normalized entropy into `Padding`, `Plaintext ASCII`, `Structured / Header`, `Dense`, `Likely Compressed`, and `High-Entropy / Crypto` segments with an interactive bar, triage verdict, JSON export, and one-click Hex Inspector jumps.
- **ASCII, UTF-16LE & UTF-16BE string extractor**: Scan raw bytes across both even and odd alignments for printable ASCII and wide UTF-16LE/BE sequences with encoding filter counts, byte-accurate hex highlights, and enriched CSV export.
- **Granular byte range selection, sparkline & code snippets**: View an inline Block Entropy Sparkline directly above the Hex Inspector offset header, select any slice, save named bookmarks, and generate copy-ready **Python**, **C**, and **YARA** snippets.
- **Regex, hex wildcard & signature carving scanner**: Run quick raw-byte regex, hex wildcard (including nibble masks like `4?`), or ASCII searches, save any mode as persistent rules, carve embedded file signatures, and run `zlib` / `raw deflate` / `gzip` inflate probes at any offset.
- **Bookmarks drawer & `Cmd/Ctrl+K` quick jump**: Search and filter saved offset annotations and named byte ranges, jump straight to offsets (e.g., `0x00C0`), toggle theme, or trigger exports from the keyboard.
- **Workspace snapshot & forensic reports**: Import/export full JSON workspace snapshots, or export standalone HTML (with inline SVG histograms), Markdown, and JSON reports including saved offset annotations, saved byte ranges, and active in-memory byte patches.
- **Light & dark themes**: Persisted class-based theme toggle across all views.

---

## Local Development

```bash
npm install
npm run dev       # Starts Vite dev server on http://localhost:3000
npm run lint      # Runs TypeScript type-checking (tsc --noEmit)
npm run build     # Creates production build in dist/
```
