import Rsa39StrongUnitBridge
import Rsa39StrongRoots

/-!
The source base count equals the disjoint sum of actual unit-group root
fibers. This closes the predicate/cardinality bridge without any composite
quarter-count premise. The modulus-nine certificate keeps the full-base
and totient denominators separate at their exceptional small boundary.
-/

namespace Cryptopals.Rsa39StrongGroupSource

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongUnitBridge
open Cryptopals.Rsa39StrongRoots

theorem passingUnits_eq_strongRoots (modulus : Nat) [NeZero modulus] :
    passingUnits modulus = strongRoots (splitTwos (modulus - 1)).1
      (splitTwos (modulus - 1)).2 (-1 : (ZMod modulus)ˣ) := by
  classical
  ext unit
  simp only [passingUnits_mem, strongRoots_mem, ResidueStrongPass,
    Units.ext_iff, Units.val_pow_eq_pow_val, Units.val_one, Units.coe_neg_one]

theorem source_root_sum (modulus : Nat) [NeZero modulus]
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    (fullPassingSamples modulus).card =
      (powerRoots (splitTwos (modulus - 1)).1 (1 : (ZMod modulus)ˣ)).card +
        ∑ count ∈ Finset.range (splitTwos (modulus - 1)).2,
          (powerRoots ((splitTwos (modulus - 1)).1 * 2^count) (-1 : (ZMod modulus)ˣ)).card := by
  have : Fact (2 < modulus) := ⟨by omega⟩
  have hMinus : (-1 : (ZMod modulus)ˣ) ≠ 1 := by
    intro hEqual
    have hCasts := congrArg (fun unit : (ZMod modulus)ˣ => (unit : ZMod modulus)) hEqual
    exact ZMod.neg_one_ne_one (by simpa only [Units.coe_neg_one, Units.val_one] using hCasts)
  rw [fullPassingSamples_card_units modulus hModulus hOdd, passingUnits_eq_strongRoots]
  exact strongRoots_card _ _ _ (by simp) hMinus

theorem nine_base_counts : (fullPassingSamples 9).card = 2 ∧
    (passingSamples 9).card = 0 ∧ Nat.totient 9 = 6 := by
  decide +kernel

theorem nine_denominator_boundary :
    4 * (fullPassingSamples 9).card = 9 - 1 ∧
      ¬4 * (fullPassingSamples 9).card ≤ Nat.totient 9 := by
  rw [nine_base_counts.1, nine_base_counts.2.2]
  norm_num

end Cryptopals.Rsa39StrongGroupSource
