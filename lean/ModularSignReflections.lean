import CanonicalResidueMultiplication
import CrtJointResidueCounts

/-! Sign classes under translations of negation, with exact counts on full periods. -/

namespace Cryptopals.ModularSignReflections

theorem group_reflection_iff {G : Type*} [AddCommGroup G] (shift value : G) :
    shift - value = value ∨ shift - value = -value ↔ shift = 0 ∨ value + value = shift := by
  have fixed : shift - value = value ↔ value + value = shift := by
    rw [sub_eq_iff_eq_add]
    exact eq_comm
  have opposite : shift - value = -value ↔ shift = 0 := by
    rw [sub_eq_iff_eq_add, neg_add_cancel]
  rw [fixed, opposite, or_comm]

def PreservesSignClass (period shift value : Nat) : Prop :=
  (shift : ZMod period) - (value : ZMod period) = (value : ZMod period) ∨
    (shift : ZMod period) - (value : ZMod period) = -(value : ZMod period)

instance (period shift value : Nat) : Decidable (PreservesSignClass period shift value) :=
  inferInstanceAs (Decidable (
    (shift : ZMod period) - (value : ZMod period) = (value : ZMod period) ∨
      (shift : ZMod period) - (value : ZMod period) = -(value : ZMod period)))

theorem preserves_sign_iff (period shift value : Nat) :
    PreservesSignClass period shift value ↔ period ∣ shift ∨ 2 * value ≡ shift [MOD period] := by
  rw [PreservesSignClass, group_reflection_iff, ZMod.natCast_eq_zero_iff, ← Nat.cast_add,
    ZMod.natCast_eq_natCast_iff, two_mul]

theorem preserves_every_sign_iff (period shift : Nat) :
    (∀ value : Nat, PreservesSignClass period shift value) ↔ period ∣ shift := by
  constructor
  · intro preserves
    rcases (preserves_sign_iff period shift 0).1 (preserves 0) with divides | fixed
    · exact divides
    · rw [Nat.mul_zero] at fixed
      exact Nat.modEq_zero_iff_dvd.mp fixed.symm
  · intro divides value
    exact (preserves_sign_iff period shift value).2 (Or.inl divides)

/-- A period dividing the shift places no restriction on a sign class. -/
def activePeriod (period shift : Nat) : Nat :=
  if period ∣ shift then 1 else period

theorem active_period_pos (period shift : Nat) (positive : 0 < period) :
    0 < activePeriod period shift := by
  by_cases divides : period ∣ shift <;> simp [activePeriod, divides, positive]

theorem active_period_dvd (period shift : Nat) : activePeriod period shift ∣ period := by
  by_cases divides : period ∣ shift <;> simp [activePeriod, divides]

theorem active_period_iff (period shift value : Nat) :
    PreservesSignClass period shift value ↔ 2 * value ≡ shift [MOD activePeriod period shift] := by
  by_cases divides : period ∣ shift <;> simp [preserves_sign_iff, activePeriod, divides, Nat.modEq_one]

theorem simultaneous_iff (left right shift value : Nat) :
    PreservesSignClass left shift value ∧ PreservesSignClass right shift value ↔
      2 * value ≡ shift [MOD (activePeriod left shift).lcm (activePeriod right shift)] := by
  rw [active_period_iff, active_period_iff]
  exact ⟨fun ⟨first, second⟩ => Nat.mod_lcm first second,
    fun both => ⟨both.of_dvd (Nat.dvd_lcm_left _ _), both.of_dvd (Nat.dvd_lcm_right _ _)⟩⟩

def congruenceIndices (period bound coefficient target : Nat) : Finset (Fin bound) :=
  Finset.univ.filter (fun input => coefficient * input.val ≡ target [MOD period])

theorem congruence_card_one_period (period coefficient target : Nat) (positive : 0 < period) :
    (congruenceIndices period period coefficient target).card =
      if period.gcd coefficient ∣ target then period.gcd coefficient else 0 := by
  let _ : NeZero period := ⟨positive.ne'⟩
  let wanted : Fin period := ⟨target % period, Nat.mod_lt _ positive⟩
  have membership (input : Fin period) :
      input ∈ congruenceIndices period period coefficient target ↔
        CanonicalResidueMultiplication.scale period coefficient input = wanted := by
    change input ∈ (Finset.univ.filter (fun value : Fin period =>
      coefficient * value.val ≡ target [MOD period])) ↔
        CanonicalResidueMultiplication.scale period coefficient input = wanted
    exact ⟨fun member => Fin.ext (Finset.mem_filter.mp member).2,
      fun equal => Finset.mem_filter.mpr ⟨Finset.mem_univ _, congrArg Fin.val equal⟩⟩
  rw [← Fintype.card_coe, ← Nat.card_eq_fintype_card]
  have matching : Nat.card ↥(congruenceIndices period period coefficient target) =
      Nat.card {input : Fin period // CanonicalResidueMultiplication.scale period coefficient input = wanted} :=
    Nat.card_congr (Equiv.subtypeEquivRight membership)
  rw [matching, CanonicalResidueMultiplication.fiber_card]
  change (if period.gcd coefficient ∣ target % period then period.gcd coefficient else 0) = _
  simp only [Nat.dvd_mod_iff (Nat.gcd_dvd_left period coefficient)]

theorem congruence_card_full_periods (period bound coefficient target : Nat)
    (positive : 0 < period) (divides : period ∣ bound) :
    (congruenceIndices period bound coefficient target).card =
      (bound / period) * (if period.gcd coefficient ∣ target then period.gcd coefficient else 0) := by
  let projection (input : Fin bound) : Fin period :=
    ⟨input.val % period, Nat.mod_lt _ positive⟩
  let allowed := congruenceIndices period period coefficient target
  have same (input : Fin bound) :
      coefficient * (projection input).val ≡ target [MOD period] ↔
        coefficient * input.val ≡ target [MOD period] := by
    have agrees : coefficient * (projection input).val ≡ coefficient * input.val [MOD period] :=
      (Nat.mod_modEq input.val period).mul_left coefficient
    exact ⟨fun first => agrees.symm.trans first, fun second => agrees.trans second⟩
  have maps : (↑(congruenceIndices period bound coefficient target) : Set (Fin bound)).MapsTo
      projection (↑allowed) := by
    intro input valid
    have original : coefficient * input.val ≡ target [MOD period] := by
      simpa [congruenceIndices] using valid
    have reduced := (same input).2 original
    simpa [allowed, congruenceIndices] using reduced
  calc
    (congruenceIndices period bound coefficient target).card =
        ∑ residue ∈ allowed, ((congruenceIndices period bound coefficient target).filter
          (fun input => projection input = residue)).card :=
      Finset.card_eq_sum_card_fiberwise maps
    _ = ∑ _ ∈ allowed, bound / period := by
      apply Finset.sum_congr rfl
      intro residue valid
      have original : coefficient * residue.val ≡ target [MOD period] := by
        simpa [allowed, congruenceIndices] using valid
      have equal : ((congruenceIndices period bound coefficient target).filter
          (fun input => projection input = residue)) =
          BoundedCongruenceCounts.fiber period bound residue.val := by
        ext input
        simp only [congruenceIndices, BoundedCongruenceCounts.fiber, Finset.mem_filter,
          Finset.mem_univ, true_and]
        constructor
        · rintro ⟨_, matching⟩
          exact congrArg Fin.val matching
        · intro matching
          have reduced : projection input = residue := Fin.ext matching
          exact ⟨(same input).1 (reduced.symm ▸ original), reduced⟩
      rw [equal, CrtJointResidueCounts.full_fiber_card period bound residue.val positive divides residue.isLt]
    _ = _ := by
      simp [allowed, congruence_card_one_period period coefficient target positive, Nat.mul_comm]

def jointIndices (left right shift : Nat) : Finset (Fin (left.lcm right)) :=
  Finset.univ.filter (fun input =>
    PreservesSignClass left shift input.val ∧ PreservesSignClass right shift input.val)

theorem joint_card (left right shift : Nat) (leftPositive : 0 < left) (rightPositive : 0 < right) :
    let period := (activePeriod left shift).lcm (activePeriod right shift)
    (jointIndices left right shift).card =
      (left.lcm right / period) * (if period.gcd 2 ∣ shift then period.gcd 2 else 0) := by
  let period := (activePeriod left shift).lcm (activePeriod right shift)
  change (jointIndices left right shift).card =
    (left.lcm right / period) * (if period.gcd 2 ∣ shift then period.gcd 2 else 0)
  have equal : jointIndices left right shift = congruenceIndices period (left.lcm right) 2 shift := by
    ext input
    simp only [jointIndices, congruenceIndices, Finset.mem_filter, Finset.mem_univ, true_and]
    exact simultaneous_iff left right shift input.val
  have positive : 0 < period :=
    Nat.lcm_pos (active_period_pos left shift leftPositive) (active_period_pos right shift rightPositive)
  have divides : period ∣ left.lcm right := Nat.lcm_dvd
    ((active_period_dvd left shift).trans (Nat.dvd_lcm_left left right))
    ((active_period_dvd right shift).trans (Nat.dvd_lcm_right left right))
  rw [equal, congruence_card_full_periods period _ 2 shift positive divides]

theorem joint_preserves_every_sign_iff (left right shift : Nat)
    (leftPositive : 0 < left) (rightPositive : 0 < right) :
    (∀ value : Fin (left.lcm right),
      PreservesSignClass left shift value.val ∧ PreservesSignClass right shift value.val) ↔
      left.lcm right ∣ shift := by
  rw [Nat.lcm_dvd_iff]
  constructor
  · intro all
    let zero : Fin (left.lcm right) := ⟨0, Nat.lcm_pos leftPositive rightPositive⟩
    have zero_divides (period : Nat) (preserved : PreservesSignClass period shift 0) : period ∣ shift := by
      rcases (preserves_sign_iff period shift 0).1 preserved with divides | fixed
      · exact divides
      · rw [Nat.mul_zero] at fixed
        exact Nat.modEq_zero_iff_dvd.mp fixed.symm
    exact ⟨zero_divides left (all zero).1, zero_divides right (all zero).2⟩
  · rintro ⟨leftDivides, rightDivides⟩ input
    exact ⟨(preserves_sign_iff left shift input.val).2 (Or.inl leftDivides),
      (preserves_sign_iff right shift input.val).2 (Or.inl rightDivides)⟩

end Cryptopals.ModularSignReflections
