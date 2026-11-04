import SEAElkiesInitializedRetry
import SEABezoutUniformWork
import SEAFreshMembershipWork

set_option autoImplicit false
set_option Elab.async false

/-! Ordered checked-wrapper tail after the public guards. The gcd report
includes the derivative/cubic preparation exactly once. The subsequent
prepared Bezout specification reuses those arrays without charging their
preparation again. Fresh torsion membership runs only after a returned
eigenvalue, using a separate factory/cache. Every rejected prefix is paid. -/
namespace Cryptopals.SEAElkiesCheckedTail

open SEAElkiesOriginalImageInputs SEAKernelGcdRawFinish

structure Report where
  answer : Option Nat
  cost : Nat
  membershipCalls : Nat

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
variable (field : 3 < p) (level : 3 ≤ ell) (positive : 0 < low.length)

noncomputable def compute : Report :=
  let screens := SEAKernelGcdScreens.compute csharp p a b low
  if passed : screens.accepted=true then
    let external := SEABezoutOrderedChecks.prepared csharp p a b low positive
    if external.accepted then
      let scan := SEAElkiesInitializedRetry.execute csharp p a b ell low level positive field passed
      match scan.answer with
      | none => ⟨none,screens.work+external.cost+scan.cost+6,0⟩
      | some value =>
          let membership := SEAFreshMembershipWork.compute csharp p a b ell (some low)
          ⟨if membership.result=some true then some value else none,
            screens.work+external.cost+scan.cost+membership.cost+8,1⟩
    else ⟨none,screens.work+external.cost+3,0⟩
  else ⟨none,screens.work+1,0⟩

noncomputable def budget : Nat :=
  let h := height p a b low 1 none
  SEAKernelGcdScreens.budget p h h (kernel low).length+
    SEABezoutUniformWork.budget p h (kernel low).length+
    SEAElkiesInitializedRetry.budget csharp p a b ell low level positive+
    SEAFreshMembershipWork.budget csharp p h h (kernel low).length ell+8

attribute [local irreducible] SEAKernelGcdScreens.compute SEABezoutOrderedChecks.prepared
  SEAElkiesInitializedRetry.execute SEAFreshMembershipWork.compute

theorem complete_cost : (compute csharp p a b ell low field level positive).cost ≤
    budget csharp p a b ell low level positive := by
  let h := height p a b low 1 none
  have params := parameter_bits p a b low 1 none
  have bounded := (original_modulus_bounded p a b low 1 none).2
  have screenCost := SEAKernelGcdScreens.complete_cost csharp p h h a b params.1 params.2.1 low bounded
  have externalCost := SEABezoutUniformWork.prepared_complete_cost csharp p h a b low positive bounded
  have memberCost := SEAFreshMembershipWork.complete_monic_cost csharp p h h a b ell low params.1 params.2.1 bounded
  unfold compute
  dsimp only
  by_cases passed : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true
  · rw [dite_eq_left passed]
    by_cases external : (SEABezoutOrderedChecks.prepared csharp p a b low positive).accepted=true
    · rw [ite_eq_left external]
      have scanCost := SEAElkiesInitializedRetry.complete_cost csharp p a b ell low level positive field passed
      cases (SEAElkiesInitializedRetry.execute csharp p a b ell low level positive field passed).answer <;>
        dsimp only <;> unfold budget <;> dsimp only [h] at * <;> omega
    · rw [ite_eq_right external]
      dsimp only
      unfold budget
      dsimp only [h] at *
      omega
  · rw [dite_eq_right passed]
    dsimp only
    unfold budget
    dsimp only [h] at *
    omega

theorem gcd_rejection_prefix (rejected : (SEAKernelGcdScreens.compute csharp p a b low).accepted≠true) :
    compute csharp p a b ell low field level positive=
      ⟨none,(SEAKernelGcdScreens.compute csharp p a b low).work+1,0⟩ := by
  simp only [compute,dite_eq_right rejected]

theorem bezout_rejection_prefix (passed : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true)
    (rejected : (SEABezoutOrderedChecks.prepared csharp p a b low positive).accepted=false) :
    compute csharp p a b ell low field level positive=⟨none,
      (SEAKernelGcdScreens.compute csharp p a b low).work+
      (SEABezoutOrderedChecks.prepared csharp p a b low positive).cost+3,0⟩ := by
  simp only [compute,dite_eq_left passed,rejected,Bool.false_eq_true,ite_false]

theorem empty_scan_skips_membership (passed : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true)
    (external : (SEABezoutOrderedChecks.prepared csharp p a b low positive).accepted=true)
    (empty : (SEAElkiesInitializedRetry.execute csharp p a b ell low level positive field passed).answer=none) :
    (compute csharp p a b ell low field level positive).membershipCalls=0 := by
  simp only [compute,dite_eq_left passed,ite_eq_left external,empty]

theorem returned_iff (value : Nat) :
    (compute csharp p a b ell low field level positive).answer=some value ↔
      ∃ passed : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true,
        (SEABezoutOrderedChecks.prepared csharp p a b low positive).accepted=true ∧
        (SEAElkiesInitializedRetry.execute csharp p a b ell low level positive field passed).answer=some value ∧
        (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true := by
  unfold compute
  dsimp only
  by_cases passed : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true
  · rw [dite_eq_left passed]
    by_cases external : (SEABezoutOrderedChecks.prepared csharp p a b low positive).accepted=true
    · rw [ite_eq_left external]
      cases answer : (SEAElkiesInitializedRetry.execute csharp p a b ell low level positive field passed).answer with
      | none =>
          constructor
          · intro impossible; cases impossible
          · rintro ⟨_,_,same,_⟩
            rw [answer] at same
            cases same
      | some found =>
          dsimp only
          by_cases member : (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true
          · simp only [ite_eq_left member,Option.some.injEq]
            constructor
            · intro equal
              exact ⟨passed,external,by simpa only [equal] using answer,member⟩
            · rintro ⟨other,_,same,_⟩
              rw [answer] at same
              exact Option.some.inj same
          · simp only [ite_eq_right member]
            constructor
            · intro impossible; cases impossible
            · rintro ⟨_,_,_,impossible⟩
              exact False.elim (member impossible)
    · rw [ite_eq_right external]
      constructor
      · intro impossible; cases impossible
      · rintro ⟨_,impossible,_⟩
        exact False.elim (external impossible)
  · rw [dite_eq_right passed]
    constructor
    · intro impossible; cases impossible
    · rintro ⟨impossible,_⟩
      exact False.elim (passed impossible)

theorem returned_bound (value : Nat) (returned : (compute csharp p a b ell low field level positive).answer=some value) :
    value < ell := by
  obtain ⟨passed,_,scan,_⟩ := (returned_iff csharp p a b ell low field level positive value).mp returned
  exact SEAElkiesInitializedRetry.returned_bound csharp p a b ell low level positive field passed value scan

theorem returned_membership (value : Nat) (returned : (compute csharp p a b ell low field level positive).answer=some value) :
    (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true :=
  ((returned_iff csharp p a b ell low field level positive value).mp returned).choose_spec.2.2

theorem returned_division_factor (value : Nat)
    (returned : (compute csharp p a b ell low field level positive).answer=some value) :
    SEAKernelGcdMeaning.parent p low ∣
      (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) :=
  ((SEAFreshMembershipWork.accepted_iff_division_factor csharp p a b ell low).mp
    (returned_membership csharp p a b ell low field level positive value returned)).2

end Cryptopals.SEAElkiesCheckedTail
