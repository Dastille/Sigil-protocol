# Roadmap

The order of planned work on Sigil. Each step is finished, with tests and measurements,
before the next one starts. The `.sg1` format changes only for a large measured gain;
new behaviour is opt-in, and every Sigil Archive made so far keeps opening.

| Step | Work | Status |
|---|---|---|
| 1 | Classic single seals stream: Inscribe, open, Mend and Scry read a window at a time instead of the whole file. | Done |
| 2 | Quick fixes: a Tome lists every path it leaves out (`--fail-on-skip` to refuse instead); `mount` reads large members one chunk star at a time; large Tome members are listed as files, not nests; a test that failed by chance now checks leaks soundly. | Done |
| 3 | Measure how fragile a Tome's folder list is: how much damage to the list loses which files ([docs/TOME-LIST-DAMAGE.md](docs/TOME-LIST-DAMAGE.md)). | Done |
| 4 | Opt-in restore of whatever can be saved from a damaged Tome, with a full report of what was lost and a non-zero exit code (`sigil unseal --salvage`, exit 7). | Done |
| 5 | Keep file permissions, modified times and empty folders in Tomes (on by default; restored without set-ID bits and within the umask unless asked), and dotfiles as an opt-in (`--dotfiles`). Vault records permission-only changes. | Done |
| 6 | Measure chunk sharing between versions: fixed-size chunks against content-defined chunks, and the extra repair data that shared chunks need ([docs/CHUNK-SHARING.md](docs/CHUNK-SHARING.md)). | Done |
| 7 | Repair head-to-head against RAR recovery records and PAR2 on the same damage ([docs/REPAIR-HEAD-TO-HEAD.md](docs/REPAIR-HEAD-TO-HEAD.md)). | Done |
| 8 | v0.9.0 release with signed checksums. | Done |
| 9 | Signed builds for Windows and macOS. | Planned |
| 10 | Self-extracting Sigil Archive (opens without Sigil installed). | Planned |
| 11 | Per-key access rights: several keys on one vault with different rights. Write by signature (no `.sg1` change), then optional read separation per folder ([docs/ACCESS-AND-MOUNT-DESIGN.md](docs/ACCESS-AND-MOUNT-DESIGN.md)). | In progress. Done: write rights for a whole vault (`sigil vault access`, [docs/ACCESS-RIGHTS.md](docs/ACCESS-RIGHTS.md)). Remaining: rights per file inside a folder vault, read separation per file (Tier B), prune/remove with write rights, the shared-file layout, outside review |
| 12 | Read-only mount of a vault or Tome on Windows, as Linux has ([docs/ACCESS-AND-MOUNT-DESIGN.md](docs/ACCESS-AND-MOUNT-DESIGN.md)). | In progress. Done: write rights for a whole vault (`sigil vault access`, [docs/ACCESS-RIGHTS.md](docs/ACCESS-RIGHTS.md)). Remaining: rights per file inside a folder vault, read separation per file (Tier B), prune/remove with write rights, the shared-file layout, outside review |
| 13 | Repair data that reaches across chunks, for files over 4 MiB: bursts, a lost front and cut tails that RAR or PAR2 recover and Sigil does not ([docs/CHUNK-LOCAL-REPAIR-DESIGN.md](docs/CHUNK-LOCAL-REPAIR-DESIGN.md)). First steps need no `.sg1` change (balanced chunks). | Done as opt-ins: balanced chunks (`seal --even-chunks`, no `.sg1` change) and cross-chunk repair (`seal --cross-chunk-repair`, pack version 3, same stored size; [docs/CROSS-CHUNK-REPAIR.md](docs/CROSS-CHUNK-REPAIR.md)). The default layout is unchanged |

## Names

| Name | Meaning |
|---|---|
| Sigil Archive | A `.sg1` file |
| Tome | A `.sg1` of a whole folder |
| Codex | A `name.sigil/` folder (a Vault, a Constellation or a signed log) |
| Ward | A lock (passphrase or key) |
| Channel, mana | Sending with spare pieces |
| Inscribe | Make a Sigil Archive |
| Scry | Check |
| Mend | Repair |
| Frost Rune | Cold storage |

Details of finished work are in [CHANGELOG.md](CHANGELOG.md).
