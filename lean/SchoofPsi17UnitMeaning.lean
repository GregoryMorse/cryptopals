import SchoofPsi17TwoZUnit
import SchoofPsi17FourZUnit
import SchoofPsi17EightZUnit
import SchoofPsi17TenZUnit
import SchoofPsi17FirstTwoZUnit
import SchoofPsi17FirstFourZUnit
import SchoofPsi17FirstEightZUnit
import SchoofPsi17FirstFiveZUnit
import SchoofPsi17FirstThirteenZUnit
import SchoofPsi17TotalZUnit
import SchoofPsi17JacobianMeaning

/-! Kernel-checked quotient inverses certify finite projective points
    at every classical Psi-17 root on the curve. -/
namespace Cryptopals.SchoofPsi17UnitMeaning

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem nonzero_of_checked_inverse
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (value inverse : Pair (List Int))
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (checked : Cryptopals.SchoofPsi17FastPair.pairMul value inverse =
      ⟨[1], []⟩) :
    integerPairAt field hom x y value ≠ 0 := by
  have product := Cryptopals.SchoofPsi17FastPair.pairMul_at_root
    hom x y value inverse root curve
  rw [checked] at product
  have one : integerPairAt field hom x y (⟨[1], []⟩ : Pair (List Int)) = 1 := by
    simp [integerPairAt, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

end Cryptopals.SchoofPsi17UnitMeaning
