import SEAComplexWeierstrassImmersion

import Mathlib.Analysis.Calculus.InverseFunctionTheorem.Deriv
import Mathlib.Tactic

set_option autoImplicit false

/-! The complex inverse function theorem turns the proved nonvanishing of a
Weierstrass coordinate derivative into local injectivity. -/
namespace Cryptopals.SEAComplexWeierstrassLocalInjectivity

open SEAComplexPeriodPair
open SEAComplexWeierstrassImmersion
open scoped Topology

private theorem locally_injective_of_strict_deriv {f : ℂ → ℂ}
    {f' z : ℂ} (hf : HasStrictDerivAt f f' z) (nonzero : f' ≠ 0) :
    ∃ s : Set ℂ, s ∈ 𝓝 z ∧ Set.InjOn f s := by
  let g : ℂ → ℂ := hf.localInverse f f' z nonzero
  have hleft : ∀ᶠ w in 𝓝 z, g (f w) = w := hf.eventually_left_inverse nonzero
  refine ⟨{w | g (f w) = w}, hleft, ?_⟩
  intro a ha b hb equal
  calc
    a = g (f a) := ha.symm
    _ = g (f b) := by rw [equal]
    _ = b := hb

theorem normalized_coordinates_locally_injective (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    ∃ s : Set ℂ, s ∈ 𝓝 z ∧ s ⊆ ((basePeriodPair α).lattice : Set ℂ)ᶜ ∧
      Set.InjOn
        (fun w => ((basePeriodPair α).weierstrassP w,
          (basePeriodPair α).derivWeierstrassP w)) s := by
  let L := basePeriodPair α
  have hOpen : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 z :=
    L.isClosed_lattice.isOpen_compl.mem_nhds regular
  rcases normalized_coordinate_derivative_nonzero α z regular with hP | hP'
  · have hstrict : HasStrictDerivAt L.weierstrassP (L.derivWeierstrassP z) z := by
      simpa only [L.deriv_weierstrassP] using
        (L.analyticOnNhd_weierstrassP z regular).hasStrictDerivAt
    obtain ⟨s, hs, hinj⟩ := locally_injective_of_strict_deriv hstrict hP
    refine ⟨s ∩ (L.lattice : Set ℂ)ᶜ, Filter.inter_mem hs hOpen,
      Set.inter_subset_right, ?_⟩
    intro a ha b hb equal
    exact hinj ha.1 hb.1 (congrArg Prod.fst equal)
  · have hstrict : HasStrictDerivAt L.derivWeierstrassP
        (deriv L.derivWeierstrassP z) z :=
      (L.analyticOnNhd_derivWeierstrassP z regular).hasStrictDerivAt
    obtain ⟨s, hs, hinj⟩ := locally_injective_of_strict_deriv hstrict hP'
    refine ⟨s ∩ (L.lattice : Set ℂ)ᶜ, Filter.inter_mem hs hOpen,
      Set.inter_subset_right, ?_⟩
    intro a ha b hb equal
    exact hinj ha.1 hb.1 (congrArg Prod.snd equal)

end Cryptopals.SEAComplexWeierstrassLocalInjectivity
