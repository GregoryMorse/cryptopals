# Ordered mathematical dispositions: Challenges 9-16

The second ordered pass is accepted on the mathematical oracle/data domains
below. With the first pass, the ledger has sixteen accepted mathematical
rows and fifty remaining. Native/manual/reference source bindings are
pinned separately; no fresh native execution is claimed here.

| Challenge | Complete mathematical statement | Domain |
| --- | --- | --- |
| 9 | Manual PKCS#7 padding returns the prescribed suffix, is aligned and includes a full block when already aligned. | Block size 1-255; arbitrary byte list, including empty data. |
| 10 | Manual CBC over the proved AES permutation decrypts every encrypted block list and preserves lengths. | Complete 16-byte blocks; arbitrary 16-byte key and IV; padding is separate. |
| 11 | Both branches of the two-run ECB/CBC classifier are correct, with no random-collision exception. | Fixed chosen probe; prefix length 5-10; arbitrary key, IV, prefix/suffix bytes and earlier CBC state. |
| 12 | Ciphertext-length observations derive block and suffix lengths; exhaustive byte dictionaries recover the complete suffix, including empty. | Fixed-key deterministic AES-ECB suffix oracle; public finite probe cap 256. |
| 13 | The two chosen profiles' block layout composes with AES inversion and strict unpadding to the complete administrator profile for every key. | The explicit sanitized profile grammar and chosen benign email layouts. |
| 14 | Actual finite ciphertext comparison discovers prefix metadata, normalizes the dictionary/length observations and recovers the entire suffix. | Fixed-key/prefix/suffix ECB oracle; distinct chosen markers; actual padded block counts. The suffix/padding tail may vary with trial padding. |
| 15 | Unpadding accepts exactly the aligned positive repeated-count suffixes and returns their original prefix, in both directions. | Block size 1-255; all byte lists and possible result lists, including malformed/empty inputs. |
| 16 | Editing the preceding ciphertext block gives the exact arbitrary desired next plaintext block; the administrator marker and sanitization properties are separately proved. | Known aligned target plaintext block with an editable preceding ciphertext block; complete CBC framing. |

The eight `Set2ChallengeLedger.no_bad_9` through `no_bad_16` declarations
prove the full specified bad events empty. Option-valued recovery includes
no output and wrong output. The classifier proof covers both missed ECB
and false-positive CBC. Padding validation covers false acceptance and
false rejection of every well-formed suffix. Source-level exceptions or
physical runtime errors are not silently included in these mathematical
events; native release validation is a separate requirement.

Thus the whole mathematical event has probability zero for any law on
the admitted byte/oracle domain. Oracle setup randomness does not require
an IID or collision approximation because the proofs quantify over every
admitted key/state/prefix. Fixed-oracle semantics remain explicit.

The new [S2-R1 source receipt](benchmarks/challenge-set2-entry-math-proofs.json)
checks 105 exact names, including 19 new declarations. Its union with the
earlier Set 1 receipt has 310 distinct names and 37 source files. Every
Set 2 source was freshly checked at 2,048 MiB, with a maximum recorded Job
peak of 1,877.531 MiB. This receipt union is not R11's combined publication.

Evidence: [the second-eight disposition receipt](benchmarks/challenge-prefix-09-16.json).
Next ordered challenge: **17**. The full mathematical ledger, R10.4e.2,
A6e.2, R11 and the larger 66-challenge goal remain open.
