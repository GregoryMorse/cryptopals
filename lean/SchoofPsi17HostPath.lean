import SchoofPsi17SourceDoubleHost
import SchoofPsi17SourceAddHost
import SchoofPsi17Finite
import SchoofPsi17ScalarTwo
import SchoofPsi17ScalarFour
import SchoofPsi17ScalarEight
import SchoofPsi17ScalarTen
import SchoofPsi17ScalarFirstTwo
import SchoofPsi17ScalarFirstFour
import SchoofPsi17ScalarFirstEight
import SchoofPsi17ScalarFirstFive
import SchoofPsi17ScalarFirstThirteen
import SchoofPsi17TotalAddFinal

/-! Each checked source point selects the actual complete
    projective group-law branch at every Psi-17 root. -/
namespace Cryptopals.SchoofPsi17HostPath

open Cryptopals.SchoofPsi17JacobianMeaning
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem two_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.two =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17JacobianSource.origin) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17JacobianSource.origin Cryptopals.SchoofPsi17ScalarData.two
    Cryptopals.SchoofPsi17ScalarTwo.checked
    (Cryptopals.SchoofPsi17Finite.two_finite hom x y root curve)

theorem four_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.four =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.two) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.two Cryptopals.SchoofPsi17ScalarData.four
    Cryptopals.SchoofPsi17ScalarFour.checked
    (Cryptopals.SchoofPsi17Finite.four_finite hom x y root curve)

theorem eight_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.eight =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.four) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.four Cryptopals.SchoofPsi17ScalarData.eight
    Cryptopals.SchoofPsi17ScalarEight.checked
    (Cryptopals.SchoofPsi17Finite.eight_finite hom x y root curve)

theorem ten_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.ten =
      addHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.two) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.eight) :=
  Cryptopals.SchoofPsi17SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.two Cryptopals.SchoofPsi17ScalarData.eight Cryptopals.SchoofPsi17ScalarData.ten
    Cryptopals.SchoofPsi17ScalarTen.checked
    (Cryptopals.SchoofPsi17Finite.ten_finite hom x y root curve)

theorem firstTwo_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstTwo =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17JacobianSource.first) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17JacobianSource.first Cryptopals.SchoofPsi17ScalarData.firstTwo
    Cryptopals.SchoofPsi17ScalarFirstTwo.checked
    (Cryptopals.SchoofPsi17Finite.firstTwo_finite hom x y root curve)

theorem firstFour_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstFour =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstTwo) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.firstTwo Cryptopals.SchoofPsi17ScalarData.firstFour
    Cryptopals.SchoofPsi17ScalarFirstFour.checked
    (Cryptopals.SchoofPsi17Finite.firstFour_finite hom x y root curve)

theorem firstEight_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstEight =
      doubleHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstFour) :=
  Cryptopals.SchoofPsi17SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.firstFour Cryptopals.SchoofPsi17ScalarData.firstEight
    Cryptopals.SchoofPsi17ScalarFirstEight.checked
    (Cryptopals.SchoofPsi17Finite.firstEight_finite hom x y root curve)

theorem firstFive_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstFive =
      addHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17JacobianSource.first) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstFour) :=
  Cryptopals.SchoofPsi17SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17JacobianSource.first Cryptopals.SchoofPsi17ScalarData.firstFour Cryptopals.SchoofPsi17ScalarData.firstFive
    Cryptopals.SchoofPsi17ScalarFirstFive.checked
    (Cryptopals.SchoofPsi17Finite.firstFive_finite hom x y root curve)

theorem firstThirteen_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstThirteen =
      addHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstFive) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.firstEight) :=
  Cryptopals.SchoofPsi17SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17ScalarData.firstFive Cryptopals.SchoofPsi17ScalarData.firstEight Cryptopals.SchoofPsi17ScalarData.firstThirteen
    Cryptopals.SchoofPsi17ScalarFirstThirteen.checked
    (Cryptopals.SchoofPsi17Finite.firstThirteen_finite hom x y root curve)

theorem total_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi17JacobianSource.total =
      addHost (hom (-95051 : ZMod field)) (denotePoint hom x y Cryptopals.SchoofPsi17JacobianSource.second) (denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.ten) :=
  Cryptopals.SchoofPsi17SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi17JacobianSource.second Cryptopals.SchoofPsi17ScalarData.ten Cryptopals.SchoofPsi17JacobianSource.total
    Cryptopals.SchoofPsi17TotalAddFinal.checked
    (Cryptopals.SchoofPsi17Finite.total_finite hom x y root curve)

end Cryptopals.SchoofPsi17HostPath
