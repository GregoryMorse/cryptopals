import SchoofPsi19SourceDoubleHost
import SchoofPsi19SourceAddHost
import SchoofPsi19UnitMeaning
import SchoofPsi19CircuitP2Final
import SchoofPsi19CircuitP4Final
import SchoofPsi19CircuitP8Final
import SchoofPsi19CircuitP16Final
import SchoofPsi19CircuitP17Final
import SchoofPsi19CircuitF2Final
import SchoofPsi19CircuitF4Final
import SchoofPsi19CircuitF8Final
import SchoofPsi19CircuitTotalFinal

namespace Cryptopals.SchoofPsi19HostPath
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource
open Cryptopals.SchoofPsi19JacobianMeaning

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem p2_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p2 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.origin) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p2).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19P2ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19P2ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19JacobianSource.origin Cryptopals.SchoofPsi19ScalarData.p2
    Cryptopals.SchoofPsi19CircuitP2Final.checked finite

theorem p4_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p4 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p2) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p4).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19P4ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19P4ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19ScalarData.p2 Cryptopals.SchoofPsi19ScalarData.p4
    Cryptopals.SchoofPsi19CircuitP4Final.checked finite

theorem p8_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p8 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p4) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p8).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19P8ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19P8ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19ScalarData.p4 Cryptopals.SchoofPsi19ScalarData.p8
    Cryptopals.SchoofPsi19CircuitP8Final.checked finite

theorem p16_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p16 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p8) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p16).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19P16ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19P16ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19ScalarData.p8 Cryptopals.SchoofPsi19ScalarData.p16
    Cryptopals.SchoofPsi19CircuitP16Final.checked finite

theorem p17_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p17 =
      Cryptopals.SchoofProjective.addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.origin)
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p16) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p17).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19P17ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19P17ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19JacobianSource.origin Cryptopals.SchoofPsi19ScalarData.p16 Cryptopals.SchoofPsi19ScalarData.p17
    Cryptopals.SchoofPsi19CircuitP17Final.checked finite

theorem f2_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f2 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.first) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f2).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19F2ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19F2ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19JacobianSource.first Cryptopals.SchoofPsi19ScalarData.f2
    Cryptopals.SchoofPsi19CircuitF2Final.checked finite

theorem f4_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f4 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f2) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f4).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19F4ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19F4ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19ScalarData.f2 Cryptopals.SchoofPsi19ScalarData.f4
    Cryptopals.SchoofPsi19CircuitF4Final.checked finite

theorem f8_is_host_double
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f8 =
      Cryptopals.SchoofProjective.doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f4) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f8).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19F8ZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19F8ZUnit.checked
  exact Cryptopals.SchoofPsi19SourceDoubleHost.checked_double_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19ScalarData.f4 Cryptopals.SchoofPsi19ScalarData.f8
    Cryptopals.SchoofPsi19CircuitF8Final.checked finite

theorem total_is_host_add
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.total =
      Cryptopals.SchoofProjective.addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.second)
        (denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p17) := by
  have finite : (denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.total).z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y
      Cryptopals.SchoofPsi19TotalZUnit.value ≠ 0
    exact Cryptopals.SchoofPsi19UnitMeaning.nonzero_of_checked_inverse
      hom x y _ _ root curve Cryptopals.SchoofPsi19TotalZUnit.checked
  exact Cryptopals.SchoofPsi19SourceAddHost.checked_add_is_host_at_root
    hom x y root curve Cryptopals.SchoofPsi19JacobianSource.second Cryptopals.SchoofPsi19ScalarData.p17 Cryptopals.SchoofPsi19JacobianSource.total
    Cryptopals.SchoofPsi19CircuitTotalFinal.checked finite

end Cryptopals.SchoofPsi19HostPath
