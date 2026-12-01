# TWIA

This repository contains the Java benchmarks for *TWIA: Temporal-Window Auditing for Cloud Storage Services with Individual File Deletion and Global Summation Attack Resistance*. It includes TWIA and a reproduction of the time-based cloud storage auditing scheme by Wang et al. [IEEE Transactions on Information Forensics and Security, 2024](https://doi.org/10.1109/TIFS.2024.3449095).

| File | Purpose |
| --- | --- |
| [TWIAExperiments.java](TWIAExperiments.java) | TWIA tag generation, proof generation, verification, auditing after deletion, and group-count sensitivity. |
| [WangExperiments.java](WangExperiments.java) | Tag generation, proof generation, and verification for the Wang baseline. |
| [type-a.properties](type-a.properties) | Shared Type A pairing parameters with a 512-bit base field and a 160-bit prime-order subgroup. |

## Build and run

Use a JDK with `javac` and jPBC 2.0.0. The programs use the pure Java pairing backend. The benchmarks were tested with OpenJDK 17. [jPBC 2.0.0 release](https://sourceforge.net/projects/jpbc/files/jpbc_2_0_0/)

From the repository root, place the JARs at `lib/jpbc-api-2.0.0.jar` and `lib/jpbc-plaf-2.0.0.jar`, then compile both programs.

```sh
mkdir out
javac -cp "lib/*" -d out TWIAExperiments.java WangExperiments.java
```

### Quick check

The `smoke` mode creates small temporary input files and runs each program's experiment modes. Each result row reports the number of proofs that passed verification, such as `ok=20/20`.

**macOS or Linux**

```sh
java -cp "out:lib/*" TWIAExperiments smoke
java -cp "out:lib/*" WangExperiments smoke
```

**Windows**

```powershell
java -cp "out;lib/*" TWIAExperiments smoke
java -cp "out;lib/*" WangExperiments smoke
```

### Full benchmarks

For a full run, put `File_1.txt` through `File_100.txt` in a data directory. Each file must have at least 19,000 bytes. The programs read the files as raw bytes and interpret each consecutive 19-byte block as an unsigned integer in the scalar field. Use the same input directory for both schemes.

The commands below assume the input directory is named `file` and run every benchmark with 20 repetitions per configuration. Run the two programs in sequence when collecting timings.

**macOS or Linux**

```sh
java -cp "out:lib/*" TWIAExperiments all file 20
java -cp "out:lib/*" WangExperiments all file 20
```

**Windows**

```powershell
java -cp "out;lib/*" TWIAExperiments all file 20
java -cp "out;lib/*" WangExperiments all file 20
```

Replace `file` with the path to your dataset and quote it if it contains spaces. To run a subset, replace `all` with `tag-proof` or `verify`. TWIA also supports `post-delete` and `gamma`. Use `--help` to see the accepted arguments.

## Reading the results

Each result line reports mean wall-clock latency in milliseconds and the verification success count. Here, `n` is the number of files included in the workload, `s` is the number of blocks per file, `c` is the number of challenged block positions per file, and `gamma` is the number of auditing groups in TWIA.

| Manuscript figure | Output rows | Timing columns |
| --- | --- | --- |
| Fig. 4(a–b), tag generation | `tag-proof-blocks`, `tag-proof-files` | `taggen_ms` |
| Fig. 5(a), auditing after deletion in TWIA | `post-delete` | `proofgen_ms`, `proofverify_ms` |
| Fig. 5(b), group-count sensitivity in TWIA | `gamma` | `proofgen_ms`, `proofverify_ms` |
| Fig. 6(a–b), proof generation | `tag-proof-blocks`, `tag-proof-files` | `proofgen_ms` |
| Fig. 7(a–b), proof verification | `verify-blocks`, `verify-files` | `proofverify_ms` |

- `taggen_ms` includes reading data, computing tags, and writing tags. For Wang, it includes generation of both block tags and auxiliary tags.
- `proofgen_ms` starts after the challenged blocks and tags, including Wang's auxiliary tags, have been loaded and decoded.
- `proofverify_ms` measures verification of an already generated proof. The verification sweeps reuse tags generated once during setup.
- `post-delete` removes designated file indices from TWIA's active set and measures subsequent audit latency over the remaining files.

The tag and proof generation sweeps use all block positions (`c = s`). The verification sweeps use `s = 1000`. For the block-count sweeps, there are 50 files and the swept block count is 200, 400, 600, 800, or 1000. For the file-count sweeps, there are 20, 40, 60, 80, or 100 files and 500 challenged positions per file. TWIA uses two groups in both sweeps.

The two TWIA sensitivity tests start with 50 files and challenge 500 positions per file (`s = c = 500`). The `post-delete` mode removes 0, 5, 10, 15, 20, or 25 files and uses two groups. The `gamma` mode varies the number of groups over 2, 5, 10, 25, and 50.
