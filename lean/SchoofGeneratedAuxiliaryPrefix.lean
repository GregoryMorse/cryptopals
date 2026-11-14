import SchoofOddSelectorPublic
import SchoofAuxiliaryPrefix
import SEAControllerObservationDomain

set_option autoImplicit false
set_option Elab.async false

/-! The actual bounded odd-selector return supplies the typed mathematical
prefix and the controller's exact skeleton readiness. Typed conversion
is a proof representation, not another native primality scan to be run. -/
namespace Cryptopals.SchoofGeneratedAuxiliaryPrefix

open SchoofPrimeResidue SchoofGeneralSource SchoofOddSelectorProgram
open SchoofOddSelectorMeaning SchoofOddSelectorPublic

variable {p : Nat} [Fact (Nat.Prime p)]

theorem skeleton_ready (steps : List (Auxiliary p)) (modulus : Nat) (coprime : CoprimePrefix steps modulus) :
    SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton steps) modulus := by
  induction steps generalizing modulus with
  | nil => trivial
  | cons step rest ih =>
      have positive : (0 : Int) < step.ell := by dsimp only [Auxiliary.ell]; omega
      change 0 < (step.ell : Int) ∧ Nat.Prime (step.ell : Int).toNat ∧
        modulus.Coprime (step.ell : Int).toNat ∧
        SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton rest) (modulus*(step.ell : Int).toNat)
      simp only [Int.toNat_natCast]
      exact ⟨positive, step.prime, coprime.1, ih (modulus*step.ell) coprime.2⟩

structure ReadyPrefix (csharp : Bool) (target cutoff : Nat) (values : List Nat) (steps : List (Auxiliary p)) : Prop where
  raw : Meaning p target cutoff 2 1 (fuel target) (compute csharp p target) values
  converted : SchoofAuxiliaryPrefix.convertPrefix p values = some steps
  indices : steps.map Auxiliary.ell = values
  coprime : CoprimePrefix steps 1
  ready : SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton steps) 1
  wide : 2*target < (steps.map Auxiliary.ell).prod
  length : steps.length ≤ fuel target
  bounded : ∀ step ∈ steps, step.ell ≤ cutoff
  work : (compute csharp p target).work ≤ SchoofOddSelectorWork.budget csharp p target cutoff

theorem complete (csharp : Bool) (target cutoff : Nat) (valid : 5 ≤ p) (large : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff p)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    ∃ values steps, ReadyPrefix (p := p) csharp target cutoff values steps := by
  obtain ⟨values, meaning⟩ := SchoofOddSelectorMeaning.compute_complete csharp p target cutoff valid large wide room fuelFits
  obtain ⟨steps, converted, coprime, indices⟩ := SchoofAuxiliaryPrefix.convert_prefix_correct p values 2 1 (by decide) meaning.valid
  have product := meaning.product
  simp only [Nat.one_mul] at product
  have lengths := congrArg List.length indices
  simp only [List.length_map] at lengths
  refine ⟨values, steps, meaning, converted, indices, coprime, skeleton_ready steps 1 coprime, ?_, ?_, ?_,
    SchoofOddSelectorWork.complete_cost csharp p target cutoff large wide room⟩
  · rw [indices, ← product]
    exact meaning.wide
  · have length := meaning.length
    omega
  · intro step member
    have present : step.ell ∈ values := by rw [← indices]; exact List.mem_map.mpr ⟨step, member, rfl⟩
    exact meaning.bounded step.ell present

theorem generic_complete (csharp : Bool) (target : Nat) (valid : 5 ≤ p)
    (room : csharp = true → 4*genericCutoff p target ≤ 2147483647) :
    ∃ values steps, ReadyPrefix (p := p) csharp target (genericCutoff p target) values steps := by
  have threshold := SchoofPrimeProductBound.threshold (max p (target+1))
  exact complete csharp target (genericCutoff p target) valid (by unfold genericCutoff; omega)
    (SchoofPrimeProductBound.generic_stopping_target p target (by omega)) room
    (fun host => generic_fuel_fits p target (room host))

theorem curve_complete (csharp : Bool) (target : Nat) (valid : 5 ≤ p) (within : target ≤ 4*p)
    (room : csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ values steps, ReadyPrefix (p := p) csharp target (curveCutoff p) values steps := by
  have threshold := SchoofPrimeProductBound.threshold p
  have product := SchoofPrimeProductBound.product_wide p (by omega)
  exact complete csharp target (curveCutoff p) valid (by unfold curveCutoff; omega)
    (by unfold curveCutoff; omega) room (fun host => curve_fuel_fits p target within (room host))

theorem curve_complete_bits (csharp : Bool) (target : Nat) (valid : 5 ≤ p) (within : target ≤ 4*p)
    (bits : csharp = true → p.size ≤ 33550335) :
    ∃ values steps, ReadyPrefix (p := p) csharp target (curveCutoff p) values steps :=
  curve_complete csharp target valid within (fun host => SchoofPrimeProductBound.int32_search_domain p (bits host))

end Cryptopals.SchoofGeneratedAuxiliaryPrefix
