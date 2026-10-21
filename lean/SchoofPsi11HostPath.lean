import SchoofPsi11SourceDoubleHost
import SchoofPsi11SourceAddHost
import SchoofPsi11SourceDouble
import SchoofPsi11SourceTwoDouble
import SchoofPsi11SourceFirstDouble
import SchoofPsi11SourceThreeAdd
import SchoofPsi11SourceSevenAdd
import SchoofPsi11SourceTargetAdd
import SchoofPsi11SourceCandidateAdd
import SchoofPsi11ScanUnitMeaning

/-! The certified Ψ₁₁ coordinate path uses the actual host branches. -/
namespace Cryptopals.SchoofPsi11HostPath

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11JacobianMeaning
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

private def curveCondition {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) : Prop :=
  y * y =
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x

theorem two_z_nonzero_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    (denotePoint hom x y two).z ≠ 0 := by
  have hy := Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  have base : (2 : ZMod field) ≠ 0 := by decide
  have h2 : hom (2 : ZMod field) ≠ 0 := by
    simpa using (RingHom.injective hom).ne base
  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
    Cryptopals.SchoofPsi11SourceData.twoZ ≠ 0
  simpa [Cryptopals.SchoofPsi11SourceData.twoZ,
    Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty] using
    mul_ne_zero h2 hy

theorem two_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y two =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y origin) :=
  Cryptopals.SchoofPsi11SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve origin two
    Cryptopals.SchoofPsi11SourceDouble.matches_two
    (two_z_nonzero_at_root hom x y root curve)

theorem four_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y four =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y two) := by
  have hy := Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  apply Cryptopals.SchoofPsi11SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve two four
    Cryptopals.SchoofPsi11SourceTwoDouble.matches_four
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11SourceData.fourZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.four_z_nonzero_at_root
    hom x y root hy

theorem first_double_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y firstDoubled =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y first) := by
  have hy := Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  apply Cryptopals.SchoofPsi11SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve first firstDoubled
    Cryptopals.SchoofPsi11SourceFirstDouble.first_double_matches_data
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11SourceData.firstDoubleZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.first_double_z_nonzero_at_root
    hom x y root hy

theorem three_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y three =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y origin) (denotePoint hom x y two) := by
  have hy := Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  apply Cryptopals.SchoofPsi11SourceAddHost.checked_add_is_host_at_root
    hom x y root curve origin two three
    Cryptopals.SchoofPsi11SourceThreeAdd.matches_scan
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11SourceData.threeZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.three_z_nonzero_at_root
    hom x y root hy

theorem seven_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y seven =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y three) (denotePoint hom x y four) := by
  apply Cryptopals.SchoofPsi11SourceAddHost.checked_add_is_host_at_root
    hom x y root curve three four seven
    Cryptopals.SchoofPsi11SourceSevenAdd.matches_scan
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11ScanData.sevenZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.seven_z_nonzero_at_root
    hom x y root

theorem target_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y target =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y second) (denotePoint hom x y seven) := by
  apply Cryptopals.SchoofPsi11SourceAddHost.checked_add_is_host_at_root
    hom x y root curve second seven target
    Cryptopals.SchoofPsi11SourceTargetAdd.matches_scan
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11ScanData.targetZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.target_z_nonzero_at_root
    hom x y root

theorem candidate_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y candidate =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y first)
        (denotePoint hom x y firstDoubled) := by
  have hy := Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  apply Cryptopals.SchoofPsi11SourceAddHost.checked_add_is_host_at_root
    hom x y root curve first firstDoubled candidate
    Cryptopals.SchoofPsi11SourceCandidateAdd.matches_scan
  change Cryptopals.SchoofIntegerCertificate.integerPairAt
    field hom x y Cryptopals.SchoofPsi11ScanData.candidateZ ≠ 0
  exact Cryptopals.SchoofPsi11ScanUnitMeaning.candidate_z_nonzero_at_root
    hom x y root hy

end Cryptopals.SchoofPsi11HostPath
