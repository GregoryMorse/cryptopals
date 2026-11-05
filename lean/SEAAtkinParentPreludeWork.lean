import SEAElkiesCheckedGuards
import SEAElkiesParentJInverseWork
import SEAElkiesParentSpecialJWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual Atkin prelude. Unlike the Elkies parent, this source has
no precision/kernel boundary before relation generation. Its later
all-roots guard is a distinct executed phase. None represents an argument
exception; some none represents the special-j deferral. -/
namespace Cryptopals.SEAAtkinParentPreludeWork

open SEAFieldScalarWork

structure Report where
  result : Option (Option Int)
  work : Nat

def parameterBits (a b : Int) : Nat := max a.natAbs.size b.natAbs.size
def denominator (host : Bool) (p : Nat) (a b : Int) : Int :=
  normalize host p (SchoofCurveGuardWork.discriminant a b)

def compute (host : Bool) (p ell : Nat) (a b : Int) : Report :=
  let header := SEAMembershipHeaderWork.compute host p ell
  if header.accepted then
    let curve := SEAElkiesCheckedGuards.curve host p a b
    if curve.accepted then
      let j := SEAElkiesParentJInverseWork.compute host p a (denominator host p a b)
      match j.value with
      | none => ⟨none,header.work+curve.work+j.work+3⟩
      | some value =>
          let special := SEAElkiesParentSpecialJWork.compute host p value
          ⟨if special.accepted then some (some value) else some none,
            header.work+curve.work+j.work+special.work+5⟩
    else ⟨none,header.work+curve.work+2⟩
  else ⟨none,header.work+1⟩

def budget (p ell : Nat) (a b : Int) : Nat := SEAKernelHeaderWork.budget p ell+
  SEAElkiesCheckedGuards.curveBudget p (parameterBits a b)+
  SEAElkiesParentJInverseWork.budget p (parameterBits a b) p.size+
  SEAElkiesParentSpecialJWork.budget p p.size+5

attribute [local irreducible] SEAMembershipHeaderWork.compute SEAElkiesCheckedGuards.curve
  SEAElkiesParentJInverseWork.compute SEAElkiesParentSpecialJWork.compute

theorem denominator_canonical (host : Bool) (p : Nat) (positive : 0<p) (a b : Int) :
    0≤denominator host p a b ∧ denominator host p a b<p := normalize_canonical host p positive _

theorem denominator_bits (host : Bool) (p : Nat) (positive : 0<p) (a b : Int) :
    (denominator host p a b).natAbs.size≤p.size := normalize_bits host p positive _

theorem reached_inverse_exists (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (curve : (SEAElkiesCheckedGuards.curve host p a b).accepted=true) :
    ∃ value,(SEAElkiesParentJInverseWork.compute host p a (denominator host p a b)).value=some value := by
  have nonzero := (SEAElkiesCheckedGuards.curve_accepted_iff host p (Fact.out : Nat.Prime p).pos a b).mp curve
  apply SEAElkiesParentJInverseWork.prime_nonzero_succeeds
  unfold denominator
  rw [normalize_field host p (Fact.out : Nat.Prime p).pos]
  intro zero
  exact nonzero (Int.emod_eq_zero_of_dvd ((ZMod.intCast_zmod_eq_zero_iff_dvd _ p).mp zero))

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (compute host p ell a b).work≤budget p ell a b := by
  have headerCost := SEAMembershipHeaderWork.complete_cost host p ell
  have curveCost := SEAElkiesCheckedGuards.curve_cost host p (parameterBits a b)
    (Fact.out : Nat.Prime p).pos a b (Nat.le_max_left _ _) (Nat.le_max_right _ _)
  have jCost := SEAElkiesParentJInverseWork.complete_cost host p (parameterBits a b) p.size a
    (denominator host p a b) (Nat.le_max_left _ _) (denominator_bits host p (Fact.out : Nat.Prime p).pos a b)
  unfold compute
  dsimp only
  split_ifs with header curve
  · cases found : (SEAElkiesParentJInverseWork.compute host p a (denominator host p a b)).value with
    | none => dsimp only; unfold budget; omega
    | some value =>
        have valid := SEAElkiesParentJInverseWork.returned_canonical host p a (denominator host p a b) value found
        have bits := SchoofCrtStepWork.canonical_bits value p p.size valid.2 (Nat.le_refl _)
        have specialCost := SEAElkiesParentSpecialJWork.complete_cost host p p.size (Fact.out : Nat.Prime p).pos value bits
        dsimp only
        unfold budget
        omega
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega

theorem returned_inputs (host : Bool) (p ell : Nat) (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) :
    (SEAMembershipHeaderWork.compute host p ell).accepted=true ∧
    (SEAElkiesCheckedGuards.curve host p a b).accepted=true ∧
    (SEAElkiesParentJInverseWork.compute host p a (denominator host p a b)).value=some value ∧
    (SEAElkiesParentSpecialJWork.compute host p value).accepted=true := by
  unfold compute at returned
  dsimp only at returned
  split_ifs at returned with header curve
  · cases found : (SEAElkiesParentJInverseWork.compute host p a (denominator host p a b)).value with
    | none => rw [found] at returned; cases returned
    | some j =>
        rw [found] at returned
        dsimp only at returned
        split_ifs at returned with special
        · have equal := Option.some.inj (Option.some.inj returned)
          subst value
          exact ⟨header,curve,rfl,special⟩
        · cases returned

end Cryptopals.SEAAtkinParentPreludeWork
