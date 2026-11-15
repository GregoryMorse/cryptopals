# Checked MD4 source corpus for the paper audit

The focused source checkpoint checks the existing mathematical MD4 corpus:
**151 source modules**, of which **144 were rebuilt** and seven shared
prerequisites reused by exact source hash. The joined standard-axiom query
checks **2,041 exact public names in 144 root modules**. These are existing
results, not 2,041 newly added theorems or a replacement global count.

The corpus covers word algebra, the complete implemented differential
path, signed corrections and interference shields, Naito incremental/reset
selection, byte encoding, independent padded-digest verification and finite
zero-input completion. Every accepted source build has zero diagnostics.
The full name query took 13.418 seconds and used only standard axioms.

New source checks initially used an OS-enforced 2048 MiB cap and Lean's
separate -M2048 flag. Where the OS cap was exhausted, the exact source,
log and measured job failure were retained before a successful 3072 MiB
retry. The joined query reused that contained-import failure baseline,
started at 3072 MiB and peaked at 3043.285 MiB. Reused shared-source
evidence is labelled separately; no fresh OS measurement is invented.

This closes the existing-corpus source/name portion of W1 in
[the P19-P20 worksheet](MD4_PAPER_SCOPE_WORK.md). It does **not** accept
the two papers or close R10.4b.4. In particular:

- The collision implication assumes all 126 implemented conditions.
  The corrected paper-path theorem must remove the two source-only a5
  shields, retaining Wang's 122 conditions plus Naito's two corrections.
- New counted-search/work and primary-table/errata additions require
  their own source/name checks and a final result-level paper manifest.
- Concrete fresh-block population laws and average runtime are not
  established by the finite fair-bit model or successful fixtures.
- Unavailable fresh primary-version comparisons stay explicit.

The source-shaped completion theorem already makes the actual modeled
wrong-or-none event empty for every finite supplied starting-block prefix.
That valid stronger implementation route is preserved while the broader
paper theorem is repaired. A paper-model assumption is unnecessary for
this source-completion guarantee.

No native Python/C# route ran or changed, and all six protected drafts
were excluded. This focused rebuild is not the R11 fresh combined
mathematical build. Published baseline remains 8,691; A6e.2 and the full
1-66 goal stay open.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_paper_source.py verify
```
