import ProjectiveCycleParity

set_option autoImplicit false

/-! The orbit quotient counts every cycle, including singleton fixed points. -/
namespace Cryptopals.PermutationOrbitCount

open Equiv Function

abbrev Orbits {T : Type*} (sigma : Perm T) := Quotient (Perm.SameCycle.setoid sigma)

noncomputable def component {T : Type*} [Fintype T] [DecidableEq T] (sigma : Perm T)
    (x : T) : sigma.cycleFactorsFinset ⊕ fixedPoints sigma :=
  if h : sigma x = x then Sum.inr ⟨x, h⟩
  else Sum.inl ⟨sigma.cycleOf x, Perm.cycleOf_mem_cycleFactorsFinset_iff.mpr
    (Perm.mem_support.mpr h)⟩

theorem same_cycle_component {T : Type*} [Fintype T] [DecidableEq T]
    (sigma : Perm T) (x y : T) :
    sigma.SameCycle x y ↔ component sigma x = component sigma y := by
  classical
  constructor
  · intro h
    by_cases hx : sigma x = x
    · have hy : sigma y = y := h.apply_eq_self_iff.mp hx
      simp only [component, dite_eq_left hx, dite_eq_left hy, Sum.inr.injEq]
      exact Subtype.ext (h.eq_of_left hx)
    · have hy : sigma y ≠ y := mt h.apply_eq_self_iff.mpr hx
      simp only [component, dite_eq_right hx, dite_eq_right hy, Sum.inl.injEq, Subtype.mk.injEq]
      exact h.cycleOf_eq
  · intro h
    by_cases hx : sigma x = x <;> by_cases hy : sigma y = y
    · have same : (⟨x, hx⟩ : fixedPoints sigma) = ⟨y, hy⟩ := by
        simpa only [component, dite_eq_left hx, dite_eq_left hy, Sum.inr.injEq] using h
      exact (congrArg Subtype.val same).sameCycle sigma
    · simp only [component, dite_eq_left hx, dite_eq_right hy, Sum.inr_ne_inl] at h
    · simp only [component, dite_eq_right hx, dite_eq_left hy, Sum.inl_ne_inr] at h
    · apply (Perm.sameCycle_iff_cycleOf_eq_of_mem_support
        (Perm.mem_support.mpr hx) (Perm.mem_support.mpr hy)).mpr
      simpa only [component, dite_eq_right hx, dite_eq_right hy, Sum.inl.injEq, Subtype.mk.injEq] using h

theorem component_surjective {T : Type*} [Fintype T] [DecidableEq T]
    (sigma : Perm T) : Surjective (component sigma) := by
  classical
  intro c
  cases c with
  | inr fixed =>
    have fixedEq : sigma fixed.val = fixed.val := fixed.property
    exact ⟨fixed.val, by rw [component, dite_eq_left fixedEq]⟩
  | inl cycle =>
    obtain ⟨x, hx⟩ := (Perm.mem_cycleFactorsFinset_iff.mp cycle.property).1.nonempty_support
    have equal := Perm.cycle_is_cycleOf hx cycle.property
    have moving : sigma x ≠ x := Perm.mem_support.mp
      (sigma.support_cycleOf_le x (by rw [← equal]; exact hx))
    exact ⟨x, by simp [component, moving, ← equal]⟩

noncomputable def orbitEquiv {T : Type*} [Fintype T] [DecidableEq T] (sigma : Perm T) :
    Orbits sigma ≃ sigma.cycleFactorsFinset ⊕ fixedPoints sigma := by
  classical
  let toComponent : Orbits sigma → sigma.cycleFactorsFinset ⊕ fixedPoints sigma :=
    Quotient.lift (component sigma) (fun x y h => (same_cycle_component sigma x y).mp h)
  apply Equiv.ofBijective toComponent
  constructor
  · intro a b
    induction a using Quotient.inductionOn with | h x =>
      induction b using Quotient.inductionOn with | h y =>
        intro same
        exact Quotient.sound ((same_cycle_component sigma x y).mpr same)
  · intro c
    obtain ⟨x, same⟩ := component_surjective sigma c
    exact ⟨Quotient.mk _ x, same⟩

theorem orbit_card {T : Type*} [Fintype T] [DecidableEq T] (sigma : Perm T) :
    Nat.card (Orbits sigma) = ProjectiveCycleParity.cycleCount sigma := by
  classical
  rw [Nat.card_congr (orbitEquiv sigma), Nat.card_eq_fintype_card, Fintype.card_sum]
  simp only [ProjectiveCycleParity.cycleCount, Perm.cycleType_def, Multiset.card_map,
    Finset.card_val, Fintype.card_coe]

end Cryptopals.PermutationOrbitCount
