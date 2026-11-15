# Complete generated-solver failure bounds

The [32-name checkpoint](benchmarks/collision-probability-source-checkpoint.json)
closes **R10.4b.3/E4 and step E** on the domains below. It extends the
[43-name actual-request component](COLLISION_REQUEST_WORK.md), the
[manual fresh allocator](COLLISION_FRESHNESS_REPAIR.md) and the
[retry/construction components](COLLISION_COMPOSITION_COMPONENTS_WORK.md).
Primary-paper acceptance **F remains open**. This is a mathematical
checkpoint, with no Python/C# execution or implementation change.

## Exact statements and premises

`CollisionReliabilityPublic.herding_failure_count` and
`herding_failure_probability` bound the complete herding result's
**wrong-or-none** event, not merely one search attempt. The population is
65536, the diamond depth is at most ten, the input leaf list has `2^depth`
entries, and the ordinary length field admits
`128 * (prefix_block_count + 1 + depth) < 2^64`.

Every returned result has the committed padded digest, the correct block
count, and the actual supplied prefix followed by its bridge and saved
path. For 16-byte input blocks it also has exactly
`16 * (prefix_block_count + 1 + depth)` bytes and preserves the flattened
byte prefix. The commitment expression depends on the diamond and prefix
length; the offline construction does not consume the prefix contents.

`expandable_failure_count` and `expandable_failure_probability` give the
corresponding complete second-preimage bound for **2 <= levels <= 12**.
Every result's original is the actual counter-generated `2^levels`-block
target. Its forged bytes are distinct, have the same length, and give the
same ordinary padded digest. The proved level-1 admission exception remains
excluded rather than silently counted as successful.

Both rational bounds require a nonempty finite sample space and conclude

```text
bad_count / sample_space_count <= 1 / 2^128
```

The integer statements need no nonempty-space assumption and conclude
`bad_count * 2^128 <= sample_space_count`.

## Source event correspondence

The source-shaped public functions consume the actual scoped retry
constructors and actual bridge search/final guards. A generic
`wrongOrNone` set counts absence or an incorrect returned value. Unconditional
source correctness proves that its event equals actual absence of a result.
The source's absence event is then covered by:

1. Offline constructor exhaustion, already bounded by
   `1023 * 2^-138` through actual reached retry requests.
2. A reached online bridge request that misses every occupied target,
   bounded by `2^-138` through its observed source output vector.

The bridge context stores its actual state, occupied target set, candidate
list and proved list length. Repeated target states count once. Its budget
is `ceil(S / occupied_count) * 138`, including the singleton case. Target
positivity is derived on the admitted domain. The herding allocator skips
the actual prefix inputs; its distinctness and exclusion properties are
checked. Expandable candidate distinctness and separation from stage,
dummy, target and padding domains are checked as well.

The final integer union theorem derives the exact allocation
`(1023 + 1) * 2^-138 = 2^-128`. It requires no independence between the
offline and online failure events. Final path, root, length, distinctness
and digest guards are included through the complete source correspondence.

## Distribution boundary

The two offline `FreshModel` arguments and the online `BridgeFreshModel`
describe conditional uniform fresh coordinates on each actual reached
context fiber. Each supplies a bijection to `local_tape * remaining_data`
and coordinate agreement with the actual compression outputs. The model
has **no numerical failure-tail field**; checked finite counts derive the
tails. All these laws are explicit theorem arguments, with no custom axiom.

This conditional mathematics does not prove the law for concrete
truncated AES. Distinct compression inputs do not alone prove independent
uniform outputs for that concrete primitive. Existing native routes still
need the retry/allocation/admission follow-ups described in the
[native handoff](COLLISION_NATIVE_HANDOFF.md). Do not claim those native
changes or their whole challenge guarantees are already implemented.

## Verification and remaining gate

The final source check has zero diagnostics and takes **11.738 compiler
seconds**. The fresh literal-name standard-axiom query checks all **32 names**
in **9.270 seconds**. Both use a **3072 MiB OS cap**, with a 2048 MiB Lean
internal cap; the largest job peak is **2366.887 MiB**. The receipt pins the
contained-import lower-cap failure and labels its reuse explicitly.
Development failures and exact source/import/configuration hashes are
retained. No exact-target 2048 MiB OS attempt is claimed.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_probability.py verify
```

Next is **F**: primary P16-P18 versions/sections, required algorithm
variants, supported costs, confirmed versus suspected errata and the
consolidated native handoff. E4 does not close R10.4b.3, R10.4b, A6e.2 or
the whole goal. R11 still owns the fresh combined mathematical source build
and deduplicated publication count; the published baseline remains 8,691.
