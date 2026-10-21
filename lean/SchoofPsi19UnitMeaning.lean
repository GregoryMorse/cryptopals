import SchoofPsi19P2ZUnit
import SchoofPsi19P4ZUnit
import SchoofPsi19P8ZUnit
import SchoofPsi19P16ZUnit
import SchoofPsi19P17ZUnit
import SchoofPsi19F2ZUnit
import SchoofPsi19F4ZUnit
import SchoofPsi19F8ZUnit
import SchoofPsi19TotalZUnit
import SchoofPsi19RhsZUnit
import SchoofPsi19JacobianMeaning

namespace Cryptopals.SchoofPsi19UnitMeaning

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem nonzero_of_checked_inverse
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (value inverse : Pair (List Int))
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x)
    (checked : Cryptopals.SchoofPsi19FastPair.pairMul value inverse =
      ⟨[1], []⟩) :
    integerPairAt field hom x y value ≠ 0 := by
  have product := Cryptopals.SchoofPsi19FastPair.pairMul_at_root
    hom x y value inverse root curve
  rw [checked] at product
  have one : integerPairAt field hom x y (⟨[1], []⟩ : Pair (List Int)) = 1 := by
    simp [integerPairAt, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

end Cryptopals.SchoofPsi19UnitMeaning
