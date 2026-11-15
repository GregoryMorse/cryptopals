# Actual reached requests and offline failure probabilities

This component checks **43 exact theorem names in three modules** inside
the still-open R10.4b.3/E4. The
[receipt](benchmarks/collision-request-source-checkpoint.json) retains
zero-diagnostic source checks, the fresh exact-name standard-axiom audit,
source/import hashes, development failures and memory evidence. It extends
the [fresh allocator](COLLISION_FRESHNESS_REPAIR.md) and
[composition components](COLLISION_COMPOSITION_COMPONENTS_WORK.md).

## Source query domains and conditional counting

`CollisionRequestProtocol` generates the actual prefix-hashing query list.
It proves its length and block projection, then derives the manual bridge
allocator's count, distinctness, width and exclusion properties from the
ordinary 64-bit padding admission. Offline diamond construction depends
only on its two counter domains; bridge-domain separation excludes these
offline inputs and the padding inputs. This avoids materializing an
unnecessarily large offline query log.

The probability interface partitions a finite sample space by the actual
reached request context. An explicit bijection identifies each context
fiber with a uniform local tape times its remaining coordinates. It must
also identify those tape coordinates with the source's observed outputs.
The checked local bad-tape count then gives the global request-event bound.
Numeric error bounds are derived, rather than supplied as model premises.
Different requests may be correlated on the same global sample space.

The bijection and coordinate agreement are the explicit fresh-output law.
Input freshness alone does not establish this law for concrete AES.

## Actual generated offline constructors

`CollisionRequestDiamond` produces the context immediately before each
actual scoped retry. It proves both directions of the correspondence:
offline build failure occurs exactly when a reached request exhausts its
retry tape. Actual task numbers are below 1023, with at most 511 forbidden
parents. The checked 23-attempt local bound is transferred through the
context law and joined without assuming independence between requests:

```text
offline_failure_count * 2^138 <= 1023 * sample_space_count
```

`CollisionRequestExpandable` gives the same source-context correspondence
for the generated expandable constructor. Its actual task numbers are
below twelve and its forbidden-parent lists are empty. It proves the same
conservative 1023-request bound for the shared final allocation. Both
modules expose the law as a structure argument, with no custom axiom.

## Remaining parent gate

The online bridge and final wrong-or-none bounds remain open. Next:

1. Instantiate the reached-context counting interface for the actual
   occupied-target bridge, with positive target count and its computed
   `ceil(S/m) * 138` candidate budget.
2. Join actual solver no-result to offline exhaustion or online bridge
   exhaustion. Prove that every returned result has the required message,
   length, distinctness or prefix, and ordinary padded digest properties.
3. Combine `1023 * 2^-138` offline and `2^-138` online to bound the whole
   wrong-or-none event by `2^-128`, under the named fresh-coordinate laws.
4. Accept the P16-P18 primary-paper scopes, costs and evidence-backed
   errata, and publish the exact native follow-up. This component does not
   certify existing Python/C# retries or native probability guarantees.

The retained source checks total **194.880 compiler seconds**; the fresh
query takes **9.428 seconds**. Each run uses a 3072 MiB OS cap and 2048 MiB
Lean internal cap. The largest retained job peak is **2366.832 MiB**.
The contained-import lower-cap failure justifies the OS cap; no exact-target
2048 MiB OS attempt is claimed. No native code changed or ran. The full
paper gate, A6e.2 and the whole goal remain open; R11 owns the fresh combined
source build and updated deduplicated publication count.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_requests.py verify
```
