import RC4ReferenceSelectiveJoint

set_option maxRecDepth 4096

/-! Integer form of the fresh RC4 histogram guard. Python and C# use
    these same exact count, winner-gap, and XOR-distance comparisons. -/
namespace Cryptopals.RC4ReferenceObservableGuard

open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Rows := Fin 2 → Byte → Nat

structure DiscreteGuard (rows : Rows) (mode : Fin 2 → Byte) : Prop where
  lower : ∀ position value, 137209261181 ≤ rows position value
  upper : ∀ position value, rows position value ≤ 142391746746
  modeGap : ∀ position value, value ≠ mode position →
    rows position value + 2592348203 ≤ rows position (mode position)
  xorDistance : ∀ position shift,
    (∑ value : Byte,
      |((rows position (value ^^^ shift) : Int) -
        (rows position value : Int))|) ≤ 82427965852

def guardBool (rows : Rows) (mode : Fin 2 → Byte) : Bool :=
  (List.finRange 2).all fun position =>
    ((List.finRange 256).all fun value =>
      decide (137209261181 ≤ rows position value) &&
      decide (rows position value ≤ 142391746746) &&
      (decide (value = mode position) ||
        decide (rows position value + 2592348203 ≤
          rows position (mode position)))) &&
    ((List.finRange 256).all fun shift =>
      decide ((∑ value : Byte,
        |((rows position (value ^^^ shift) : Int) -
          (rows position value : Int))|) ≤ 82427965852))

def firstMax (row : Byte → Nat) : Byte :=
  (List.finRange 256).foldl
    (fun best candidate => if row best < row candidate then candidate else best)
    0

private theorem fold_max_keeps_current
    (row : Byte → Nat) (values : List Byte) (current : Byte) :
    row current ≤ row (values.foldl
      (fun best candidate => if row best < row candidate then candidate else best)
      current) := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      simp only [List.foldl_cons]
      by_cases larger : row current < row next
      · simp only [larger, ↓reduceIte]
        exact (Nat.le_of_lt larger).trans (ih next)
      · simp only [larger, ↓reduceIte]
        exact ih current

private theorem fold_max_covers_member
    (row : Byte → Nat) (values : List Byte) (current value : Byte)
    (member : value ∈ values) :
    row value ≤ row (values.foldl
      (fun best candidate => if row best < row candidate then candidate else best)
      current) := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      rcases List.mem_cons.mp member with rfl | hrest
      · simp only [List.foldl_cons]
        by_cases larger : row current < row value
        · simp only [larger, ↓reduceIte]
          exact fold_max_keeps_current row rest value
        · simp only [larger, ↓reduceIte]
          exact (Nat.le_of_not_gt larger).trans
            (fold_max_keeps_current row rest current)
      · simp only [List.foldl_cons]
        exact ih _ hrest

theorem first_max_ge (row : Byte → Nat) (value : Byte) :
    row value ≤ row (firstMax row) := by
  exact fold_max_covers_member row (List.finRange 256) 0 value
    (List.mem_finRange value)

def hostGuardBool (rows : Rows) : Bool :=
  ((List.finRange 2).all fun position =>
    decide ((∑ value : Byte, rows position value) = sampleCount)) &&
  guardBool rows (fun position => firstMax (rows position))

theorem guard_bool_iff (rows : Rows) (mode : Fin 2 → Byte) :
    guardBool rows mode = true ↔ DiscreteGuard rows mode := by
  simp only [guardBool, List.all_eq_true, Bool.and_eq_true,
    Bool.or_eq_true, decide_eq_true_iff]
  constructor
  · intro h
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro position value
      exact (h position (List.mem_finRange position)).1 value
        (List.mem_finRange value) |>.1.1
    · intro position value
      exact (h position (List.mem_finRange position)).1 value
        (List.mem_finRange value) |>.1.2
    · intro position value different
      have alternative := (h position (List.mem_finRange position)).1
        value (List.mem_finRange value) |>.2
      rcases alternative with equal | gap
      · exact False.elim (different equal)
      · exact gap
    · intro position shift
      exact (h position (List.mem_finRange position)).2
        shift (List.mem_finRange shift)
  · intro guard position _
    constructor
    · intro value _
      refine ⟨⟨guard.lower position value,
        guard.upper position value⟩, ?_⟩
      by_cases equal : value = mode position
      · exact Or.inl equal
      · exact Or.inr (guard.modeGap position value equal)
    · intro shift _
      exact guard.xorDistance position shift

theorem discrete_implies_observed
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte)
    (guard : DiscreteGuard
      (RC4ReferenceSelectiveJoint.rowCount keys reference) mode) :
    RC4ReferenceSelectiveJoint.ObservedGuard keys reference mode := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro position value
    exact_mod_cast guard.lower position value
  · intro position value
    exact_mod_cast guard.upper position value
  · intro position value different
    have h := guard.modeGap position value different
    have cast :
        (RC4ReferenceSelectiveJoint.rowCount keys reference position value : ℝ) +
          2592348203 ≤
        RC4ReferenceSelectiveJoint.rowCount keys reference position
          (mode position) := by
      exact_mod_cast h
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    dsimp [RC4ReferenceSelectiveJoint.table]
    rw [← sub_div]
    apply (div_le_div_iff_of_pos_right positive).mpr
    linarith
  · intro position shift
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    have term (value : Byte) :
        |RC4ReferenceSelectiveJoint.table keys reference position
            (value ^^^ shift) -
          RC4ReferenceSelectiveJoint.table keys reference position value| =
        (|((RC4ReferenceSelectiveJoint.rowCount keys reference position
            (value ^^^ shift) : Int) -
          (RC4ReferenceSelectiveJoint.rowCount keys reference position value :
            Int))| : ℝ) / sampleCount := by
      dsimp [RC4ReferenceSelectiveJoint.table]
      rw [← sub_div, abs_div, abs_of_pos positive]
      congr 1
    simp_rw [term]
    rw [← Finset.sum_div]
    apply (div_le_div_iff_of_pos_right positive).mpr
    exact_mod_cast guard.xorDistance position shift

theorem observed_implies_discrete
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte)
    (guard : RC4ReferenceSelectiveJoint.ObservedGuard
      keys reference mode) :
    DiscreteGuard
      (RC4ReferenceSelectiveJoint.rowCount keys reference) mode := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro position value
    exact_mod_cast guard.lower position value
  · intro position value
    exact_mod_cast guard.upper position value
  · intro position value different
    have h := guard.modeGap position value different
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    dsimp [RC4ReferenceSelectiveJoint.table] at h
    rw [← sub_div] at h
    have scaled := (div_le_div_iff_of_pos_right positive).mp h
    have cast :
        (RC4ReferenceSelectiveJoint.rowCount keys reference position value : ℝ) +
          2592348203 ≤
        RC4ReferenceSelectiveJoint.rowCount keys reference position
          (mode position) := by
      linarith
    exact_mod_cast cast
  · intro position shift
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    have term (value : Byte) :
        |RC4ReferenceSelectiveJoint.table keys reference position
            (value ^^^ shift) -
          RC4ReferenceSelectiveJoint.table keys reference position value| =
        (|((RC4ReferenceSelectiveJoint.rowCount keys reference position
            (value ^^^ shift) : Int) -
          (RC4ReferenceSelectiveJoint.rowCount keys reference position value :
            Int))| : ℝ) / sampleCount := by
      dsimp [RC4ReferenceSelectiveJoint.table]
      rw [← sub_div, abs_div, abs_of_pos positive]
      congr 1
    have h := guard.xorDistance position shift
    simp_rw [term] at h
    rw [← Finset.sum_div] at h
    have scaled := (div_le_div_iff_of_pos_right positive).mp h
    have cast :
        (∑ value : Byte,
          (|((RC4ReferenceSelectiveJoint.rowCount keys reference position
              (value ^^^ shift) : Int) -
            (RC4ReferenceSelectiveJoint.rowCount keys reference position value :
              Int))| : ℝ)) ≤ 82427965852 := by
      exact scaled
    exact_mod_cast cast

theorem guard_bool_iff_observed
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte) :
    guardBool (RC4ReferenceSelectiveJoint.rowCount keys reference) mode = true ↔
      RC4ReferenceSelectiveJoint.ObservedGuard
        keys reference mode := by
  rw [guard_bool_iff]
  exact ⟨discrete_implies_observed keys reference mode,
    observed_implies_discrete keys reference mode⟩

theorem row_count_total
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (position : Fin 2) :
    (∑ value : Byte,
      RC4ReferenceSelectiveJoint.rowCount keys reference position value) =
        sampleCount := by
  exact RC4BernoulliCalibration.bin_count_total _

theorem first_max_eq_guard_mode
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte)
    (guard : RC4ReferenceSelectiveJoint.ObservedGuard
      keys reference mode) (position : Fin 2) :
    firstMax (RC4ReferenceSelectiveJoint.rowCount keys reference position) =
      mode position := by
  let row := RC4ReferenceSelectiveJoint.rowCount keys reference position
  let candidate := firstMax row
  by_contra different
  have discrete := observed_implies_discrete keys reference mode guard
  have gap := discrete.modeGap position candidate different
  have maximal := first_max_ge row (mode position)
  dsimp [row, candidate] at gap maximal
  omega

theorem fixed_mode_guard_implies_host_bool
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte)
    (guard : RC4ReferenceSelectiveJoint.ObservedGuard
      keys reference mode) :
    hostGuardBool (RC4ReferenceSelectiveJoint.rowCount keys reference) =
      true := by
  have modes : (fun position => firstMax
      (RC4ReferenceSelectiveJoint.rowCount keys reference position)) =
        mode := by
    funext position
    exact first_max_eq_guard_mode keys reference mode guard position
  have accepted :
      RC4ReferenceSelectiveJoint.ObservedGuard keys reference
        (fun position => firstMax
          (RC4ReferenceSelectiveJoint.rowCount keys reference position)) := by
    rwa [modes]
  have totals :
      ((List.finRange 2).all fun position =>
        decide ((∑ value : Byte,
          RC4ReferenceSelectiveJoint.rowCount keys reference position value) =
            sampleCount)) = true := by
    apply List.all_eq_true.mpr
    intro position _
    exact decide_eq_true_iff.mpr
      (row_count_total keys reference position)
  have guard_true := (guard_bool_iff_observed keys reference _).mpr
    accepted
  simp only [hostGuardBool, totals, Bool.true_and]
  exact guard_true

theorem host_guard_bool_iff_observed
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) :
    hostGuardBool (RC4ReferenceSelectiveJoint.rowCount keys reference) = true ↔
      RC4ReferenceSelectiveJoint.ObservedGuard keys reference
        (fun position => firstMax
          (RC4ReferenceSelectiveJoint.rowCount keys reference position)) := by
  have totals :
      ((List.finRange 2).all fun position =>
        decide ((∑ value : Byte,
          RC4ReferenceSelectiveJoint.rowCount keys reference position value) =
            sampleCount)) = true := by
    apply List.all_eq_true.mpr
    intro position _
    exact decide_eq_true_iff.mpr
      (row_count_total keys reference position)
  simp only [hostGuardBool, totals, Bool.true_and,
    guard_bool_iff_observed]

theorem bool_accepted_event_mass_eq
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    (mass : Reference × Attack → ℝ)
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (mode : Reference → Fin 2 → Byte)
    (failure : Reference → Attack → Prop) :
    RC4AffinityJoint.eventMass mass (fun pair =>
      guardBool (RC4ReferenceSelectiveJoint.rowCount keys pair.1)
          (mode pair.1) = true ∧ failure pair.1 pair.2) =
    RC4AffinityJoint.eventMass mass (fun pair =>
      RC4ReferenceSelectiveJoint.ObservedGuard keys pair.1
        (mode pair.1) ∧ failure pair.1 pair.2) := by
  congr 1
  funext pair
  exact propext (and_congr_left fun _ =>
    guard_bool_iff_observed keys pair.1 (mode pair.1))

theorem host_bool_accepted_event_mass_eq
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    (mass : Reference × Attack → ℝ)
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (failure : Reference → Attack → Prop) :
    RC4AffinityJoint.eventMass mass (fun pair =>
      hostGuardBool
        (RC4ReferenceSelectiveJoint.rowCount keys pair.1) = true ∧
      failure pair.1 pair.2) =
    RC4AffinityJoint.eventMass mass (fun pair =>
      RC4ReferenceSelectiveJoint.ObservedGuard keys pair.1
        (fun position => firstMax
          (RC4ReferenceSelectiveJoint.rowCount keys pair.1 position)) ∧
      failure pair.1 pair.2) := by
  congr 1
  funext pair
  exact propext (and_congr_left fun _ =>
    host_guard_bool_iff_observed keys pair.1)

end Cryptopals.RC4ReferenceObservableGuard
