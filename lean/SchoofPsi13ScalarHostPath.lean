import SchoofPsi13SourceDoubleHost
import SchoofPsi13SourceAddHost
import SchoofPsi13ScalarTwo
import SchoofPsi13ScalarThree
import SchoofPsi13ScalarFour
import SchoofPsi13ScalarSix
import SchoofPsi13ScalarSeven
import SchoofPsi13ScalarUnitMeaning

/-! Each checked small-scalar calculation selects the actual complete
    projective group-law branch at every Psi-13 root. -/
namespace Cryptopals.SchoofPsi13ScalarHostPath

open Cryptopals.SchoofPsi13JacobianSource (SourcePoint)
open Cryptopals.SchoofPsi13JacobianMeaning
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

private def curveCondition {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) : Prop :=
  y * y =
    (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x

theorem two_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    (denotePoint hom x y two).z ≠ 0 := by
  have hy := Cryptopals.SchoofPsi13ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : hom (2 : ZMod field) ≠ 0 := by
    simpa using (RingHom.injective hom).ne twoBase
  change denotePair hom x y ⟨[], [2]⟩ ≠ 0
  simpa [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty] using
    mul_ne_zero twoNonzero hy

theorem two_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y two =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y origin) :=
  Cryptopals.SchoofPsi13SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve origin two
    Cryptopals.SchoofPsi13ScalarTwo.checked
    (two_z_nonzero hom x y root curve)

theorem three_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y three =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y origin) (denotePoint hom x y two) :=
  Cryptopals.SchoofPsi13SourceAddHost.checked_add_is_host_at_root
    hom x y root curve origin two three
    Cryptopals.SchoofPsi13ScalarThree.checked
    (Cryptopals.SchoofPsi13ScalarUnitMeaning.three_z_nonzero
      hom x y root curve)

theorem four_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y four =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y two) :=
  Cryptopals.SchoofPsi13SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve two four
    Cryptopals.SchoofPsi13ScalarFour.checked
    (Cryptopals.SchoofPsi13ScalarUnitMeaning.four_z_nonzero
      hom x y root curve)

theorem six_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y six =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y three) :=
  Cryptopals.SchoofPsi13SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve three six
    Cryptopals.SchoofPsi13ScalarSix.checked
    (Cryptopals.SchoofPsi13ScalarUnitMeaning.six_z_nonzero
      hom x y root curve)

theorem seven_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : curveCondition hom x y) :
    denotePoint hom x y seven =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y three) (denotePoint hom x y four) :=
  Cryptopals.SchoofPsi13SourceAddHost.checked_add_is_host_at_root
    hom x y root curve three four seven
    Cryptopals.SchoofPsi13ScalarSeven.checked
    (Cryptopals.SchoofPsi13ScalarUnitMeaning.seven_z_nonzero
      hom x y root)

end Cryptopals.SchoofPsi13ScalarHostPath
