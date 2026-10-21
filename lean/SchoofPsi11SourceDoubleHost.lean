import SchoofPsi11JacobianMeaning

/-! A checked source doubling with nonzero output takes the ordinary
    doubling branch of the complete host operation. -/
namespace Cryptopals.SchoofPsi11SourceDoubleHost

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11JacobianMeaning
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem checked_double_is_host_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x)
    (input output : SourcePoint)
    (checked : sourceDouble curveA input = output)
    (finite : (denotePoint hom x y output).z ≠ 0) :
    denotePoint hom x y output =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y input) := by
  let p := denotePoint hom x y input
  have meaning := source_double_at_root hom x y root curve curveA input
  rw [checked] at meaning
  have a := scalar_at_root hom x y (-95051)
  change denotePair hom x y curveA = hom (-95051 : ZMod field) at a
  rw [a] at meaning
  have output_finite : (double (hom (-95051 : ZMod field)) p).z ≠ 0 := by
    rw [← meaning]
    exact finite
  have input_z : p.z ≠ 0 := by
    intro zero
    apply output_finite
    simp [double, zero]
  have input_y : p.y ≠ 0 := by
    intro zero
    apply output_finite
    simp [double, zero]
  rw [show doubleHost (hom (-95051 : ZMod field)) p =
      double (hom (-95051 : ZMod field)) p by
        simp [doubleHost, input_z, input_y]]
  exact meaning

end Cryptopals.SchoofPsi11SourceDoubleHost
