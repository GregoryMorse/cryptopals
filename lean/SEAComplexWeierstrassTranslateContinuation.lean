import SEAComplexWeierstrassTranslateUniqueness

import Mathlib.Tactic

set_option autoImplicit false

/-! Equality of two locally equal Weierstrass translates continues across
the connected complement of their two discrete pole sets. -/
namespace Cryptopals.SEAComplexWeierstrassTranslateContinuation

open SEAComplexPeriodPair
open SEAComplexWeierstrassTranslateUniqueness
open scoped Topology

def regularShiftDomain (α : UpperHalfPlane) (z w : ℂ) : Set ℂ :=
  {t | z + t ∉ (basePeriodPair α).lattice ∧
    w + t ∉ (basePeriodPair α).lattice}

theorem normalized_equal_coordinates_imply_translate_eqOn
    (α : UpperHalfPlane) (z w : ℂ)
    (regularZ : z ∉ (basePeriodPair α).lattice)
    (regularW : w ∉ (basePeriodPair α).lattice)
    (sameP : (basePeriodPair α).weierstrassP z =
      (basePeriodPair α).weierstrassP w)
    (sameDerivative : (basePeriodPair α).derivWeierstrassP z =
      (basePeriodPair α).derivWeierstrassP w) :
    Set.EqOn
      (fun t => (basePeriodPair α).weierstrassP (z + t))
      (fun t => (basePeriodPair α).weierstrassP (w + t))
      (regularShiftDomain α z w) := by
  let L := basePeriodPair α
  let f : ℂ → ℂ := fun t => L.weierstrassP (z + t)
  let g : ℂ → ℂ := fun t => L.weierstrassP (w + t)
  let A : Set ℂ := (fun t => z + t) ⁻¹' (L.lattice : Set ℂ)
  let B : Set ℂ := (fun t => w + t) ⁻¹' (L.lattice : Set ℂ)
  have latticeCountable : (L.lattice : Set ℂ).Countable :=
    Set.countable_coe_iff.mp (countable_of_Lindelof_of_discrete (X := L.lattice))
  have unionCountable : (A ∪ B).Countable :=
    (latticeCountable.preimage (fun _ _ h => add_left_cancel h)).union
      (latticeCountable.preimage (fun _ _ h => add_left_cancel h))
  have connected : IsPreconnected (regularShiftDomain α z w) := by
    have h : IsPreconnected (A ∪ B)ᶜ :=
      (Set.Countable.isConnected_compl_of_one_lt_rank (by simp) unionCountable).2
    convert h using 1
    ext t
    simp [regularShiftDomain, A, B, L, Set.mem_preimage]
  have zeroRegular : (0 : ℂ) ∈ regularShiftDomain α z w := by
    simpa [regularShiftDomain] using And.intro regularZ regularW
  have analyticF : AnalyticOnNhd ℂ f (regularShiftDomain α z w) := by
    intro t ht
    have hreg : z + t ∉ L.lattice := ht.1
    have hp := L.analyticOnNhd_weierstrassP (z + t) hreg
    simpa only [f, Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun u : ℂ => z + u) t) rfl
  have analyticG : AnalyticOnNhd ℂ g (regularShiftDomain α z w) := by
    intro t ht
    have hreg : w + t ∉ L.lattice := ht.2
    have hp := L.analyticOnNhd_weierstrassP (w + t) hreg
    simpa only [g, Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun u : ℂ => w + u) t) rfl
  have hLocal := normalized_equal_coordinates_imply_local_translate_eq α z w
    regularZ regularW sameP sameDerivative
  exact analyticF.eqOn_of_preconnected_of_eventuallyEq analyticG
    connected zeroRegular hLocal

end Cryptopals.SEAComplexWeierstrassTranslateContinuation
