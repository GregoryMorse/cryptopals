import IntegerCurveCoordinates
import ProjectiveIntegerLadder

set_option autoImplicit false

/-! A finite arithmetic coordinate filter. This proves the complete integer
Boolean and projected return, not a group-order interpretation of zero x.
The canonical input and fixed-width call domains are stated explicitly. -/
namespace Cryptopals.IntegerCoordinateFilter

structure Parameters where
  coefficient : Int
  total : Nat
  order : Nat
  width : Nat
  factors : List Nat

def projected (p : Nat) (params : Parameters) (input : Nat) : Nat :=
  ProjectiveIntegerLadder.ladder p params.coefficient input (params.total / params.order) params.width

def accepts (p : Nat) (params : Parameters) (input : Nat) : Bool :=
  let candidate := projected p params input
  decide (input ≠ 0) && !IntegerCurveCoordinates.accepts p params.coefficient 1 0 input &&
    decide (candidate ≠ 0) &&
    decide (ProjectiveIntegerLadder.ladder p params.coefficient candidate params.order params.width = 0) &&
    params.factors.all (fun q =>
      decide (ProjectiveIntegerLadder.ladder p params.coefficient candidate (params.order / q) params.width ≠ 0))

def probe (p : Nat) (params : Parameters) (input : Nat) : Option Nat :=
  if accepts p params input then some (projected p params input) else none

def scan (p : Nat) (params : Parameters) (fuel start : Nat) : Option (Nat × Nat) × Nat :=
  CoordinateSourceScan.scan (fun coordinate => probe p params (coordinate % p)) fuel start

variable (p : Nat) [Fact (Nat.Prime p)]

noncomputable def fieldAccepts (params : Parameters) (input : Nat) : Bool := by
  classical
  let u : ZMod p := input
  let candidate := MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) u
    (params.total / params.order) params.width
  exact decide (u ≠ 0 ∧ (¬∃ y : ZMod p, y ^ 2 = MontgomeryLadder.rhs (params.coefficient : ZMod p) u) ∧
    candidate ≠ 0 ∧ MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) candidate params.order params.width = 0 ∧
    ∀ q ∈ params.factors,
      MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) candidate (params.order / q) params.width ≠ 0)

theorem canonical_zero_iff (value : Nat) (within : value < p) :
    value = 0 ↔ (value : ZMod p) = 0 := by
  constructor
  · rintro rfl; exact Nat.cast_zero
  · intro zero
    have values := congrArg ZMod.val zero
    simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt within, ZMod.val_zero] using values

theorem ladder_zero_iff (a : Int) (input scalar width : Nat) :
    ProjectiveIntegerLadder.ladder p a input scalar width = 0 ↔
      MontgomeryLadder.hostLadderX (a : ZMod p) (input : ZMod p) scalar width = 0 := by
  have bounded : ProjectiveIntegerLadder.ladder p a input scalar width < p := by
    rw [ProjectiveIntegerLadder.ladder_value]
    exact ZMod.val_lt _
  have cast := canonical_zero_iff p _ bounded
  rw [ProjectiveIntegerLadder.ladder_field] at cast
  simpa only [Int.cast_natCast] using cast

theorem projected_field (params : Parameters) (input : Nat) :
    (projected p params input : ZMod p) =
      MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) (input : ZMod p)
        (params.total / params.order) params.width := by
  simpa only [projected, Int.cast_natCast] using
    ProjectiveIntegerLadder.ladder_field p params.coefficient input (params.total / params.order) params.width

theorem projected_bounded (params : Parameters) (input : Nat) : projected p params input < p := by
  rw [projected, ProjectiveIntegerLadder.ladder_value]
  exact ZMod.val_lt _

theorem projected_value (params : Parameters) (input : Nat) :
    projected p params input =
      (MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) (input : ZMod p)
        (params.total / params.order) params.width).val := by
  have values := congrArg ZMod.val (projected_field p params input)
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt (projected_bounded p params input)] using values

theorem curve_rejects_iff (large : 2 < p) (coefficient : Int) (input : Nat) :
    IntegerCurveCoordinates.accepts p coefficient 1 0 input = false ↔
      ¬∃ y : ZMod p, y ^ 2 = MontgomeryLadder.rhs (coefficient : ZMod p) (input : ZMod p) := by
  rw [IntegerCurveCoordinates.rejects_exact p large]
  simp only [Int.cast_one, Int.cast_zero, Int.cast_natCast, IntegerCurveCoordinates.polynomial,
    one_mul, add_zero, MontgomeryLadder.rhs, pow_succ, pow_zero, one_mul, mul_assoc]

theorem accepts_field (large : 2 < p) (params : Parameters) (input : Nat) (within : input < p) :
    accepts p params input = fieldAccepts p params input := by
  classical
  apply Bool.eq_iff_iff.2
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', List.all_eq_true, ne_eq,
    fieldAccepts, curve_rejects_iff p large, canonical_zero_iff p input within,
    canonical_zero_iff p _ (projected_bounded p params input), ladder_zero_iff p,
    projected_field p params input]
  tauto

theorem curve_coordinate_rejected (large : 2 < p) (params : Parameters) (input : Nat)
    (root : ∃ y : ZMod p, y ^ 2 = MontgomeryLadder.rhs (params.coefficient : ZMod p) (input : ZMod p)) :
    accepts p params input = false := by
  have belongs : IntegerCurveCoordinates.accepts p params.coefficient 1 0 input = true := by
    have notRejected := mt (curve_rejects_iff p large params.coefficient input).1 (not_not_intro root)
    cases found : IntegerCurveCoordinates.accepts p params.coefficient 1 0 input with
    | false => contradiction
    | true => rfl
  simp only [accepts, belongs, Bool.not_true, Bool.and_false, Bool.false_and]

omit [Fact (Nat.Prime p)] in
theorem probe_none_iff (params : Parameters) (input : Nat) :
    probe p params input = none ↔ accepts p params input = false := by
  cases accepted : accepts p params input <;> simp only [probe, accepted, Bool.false_eq_true,
    ↓reduceIte, reduceCtorEq]

omit [Fact (Nat.Prime p)] in
theorem probe_some_iff (params : Parameters) (input candidate : Nat) :
    probe p params input = some candidate ↔
      accepts p params input = true ∧ projected p params input = candidate := by
  cases accepted : accepts p params input <;> simp only [probe, accepted, Bool.false_eq_true,
    ↓reduceIte, reduceCtorEq, Option.some.injEq, false_and, true_and]

theorem probe_sound (large : 2 < p) (params : Parameters) (input candidate : Nat)
    (within : input < p) (found : probe p params input = some candidate) :
    fieldAccepts p params input = true ∧ candidate < p ∧
      (candidate : ZMod p) = MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) (input : ZMod p)
        (params.total / params.order) params.width := by
  obtain ⟨accepted, rfl⟩ := (probe_some_iff p params input candidate).1 found
  exact ⟨(accepts_field p large params input within).symm.trans accepted,
    projected_bounded p params input, projected_field p params input⟩

omit [Fact (Nat.Prime p)] in
theorem scan_count_le (params : Parameters) (fuel start : Nat) :
    (scan p params fuel start).2 ≤ fuel := CoordinateSourceScan.scan_count_le _ fuel start

omit [Fact (Nat.Prime p)] in
theorem scan_first (params : Parameters) (fuel start candidate next : Nat)
    (found : (scan p params fuel start).1 = some (candidate, next)) :
    ∃ offset < fuel, probe p params ((start + offset) % p) = some candidate ∧
      next = start + offset + 1 ∧ (scan p params fuel start).2 = offset + 1 ∧
      ∀ prior < offset, accepts p params ((start + prior) % p) = false := by
  obtain ⟨offset, before, accepted, cursor, count, earlier⟩ :=
    CoordinateSourceScan.success_details _ fuel start candidate next found
  exact ⟨offset, before, accepted, cursor, count,
    fun prior smaller => (probe_none_iff p params _).1 (earlier prior smaller)⟩

theorem scan_sound (large : 2 < p) (params : Parameters) (fuel start candidate next : Nat)
    (found : (scan p params fuel start).1 = some (candidate, next)) :
    ∃ input < p, fieldAccepts p params input = true ∧ candidate < p ∧
      (candidate : ZMod p) = MontgomeryLadder.hostLadderX (params.coefficient : ZMod p) (input : ZMod p)
        (params.total / params.order) params.width ∧
      start < next ∧ next ≤ start + fuel ∧ (scan p params fuel start).2 = next - start := by
  obtain ⟨offset, _, accepted, _, _, _⟩ := scan_first p params fuel start candidate next found
  have within := Nat.mod_lt (start + offset) (Fact.out : Nat.Prime p).pos
  obtain ⟨valid, bounded, projection⟩ := probe_sound p large params _ candidate within accepted
  have cursor := CoordinateSourceScan.success_cursor_bounds _ fuel start candidate next found
  exact ⟨_, within, valid, bounded, projection, cursor⟩

theorem full_scan_none_iff (large : 2 < p) (params : Parameters) (start : Nat) :
    (scan p params p start).1 = none ↔ ∀ input < p, fieldAccepts p params input = false := by
  rw [scan, CoordinateSourceScan.complete_field_scan p start _ (Fact.out : Nat.Prime p).pos]
  apply forall₂_congr
  intro input within
  rw [probe_none_iff, accepts_field p large params input within]

theorem full_scan_complete (large : 2 < p) (params : Parameters) (start input : Nat)
    (within : input < p) (accepted : fieldAccepts p params input = true) :
    ∃ candidate next, (scan p params p start).1 = some (candidate, next) := by
  have notNone : (scan p params p start).1 ≠ none := by
    intro absent
    have rejected := (full_scan_none_iff p large params start).1 absent input within
    rw [accepted] at rejected
    contradiction
  cases found : (scan p params p start).1 with
  | none => contradiction
  | some value => exact ⟨value.1, value.2, rfl⟩

theorem scan_before_witness (large : 2 < p) (params : Parameters) (start input : Nat)
    (within : input < p) (accepted : fieldAccepts p params input = true) :
    ∃ candidate next, (scan p params p start).1 = some (candidate, next) ∧
      (scan p params p start).2 ≤ CyclicCoordinateEnumeration.offsetFor p start input + 1 ∧
      next ≤ start + CyclicCoordinateEnumeration.offsetFor p start input + 1 := by
  obtain ⟨candidate, next, found⟩ := full_scan_complete p large params start input within accepted
  obtain ⟨offset, _, _, cursor, count, earlier⟩ := scan_first p params p start candidate next found
  have witness := CyclicCoordinateEnumeration.offset_within_and_hits p start input
    (Fact.out : Nat.Prime p).pos within
  have integerAccepted : accepts p params input = true :=
    (accepts_field p large params input within).trans accepted
  have before : offset ≤ CyclicCoordinateEnumeration.offsetFor p start input := by
    by_contra after
    have rejected := earlier (CyclicCoordinateEnumeration.offsetFor p start input) (by omega)
    rw [witness.2, integerAccepted] at rejected
    contradiction
  exact ⟨candidate, next, found, by omega, by omega⟩

omit [Fact (Nat.Prime p)] in
theorem exhausted_count (params : Parameters) (fuel start : Nat)
    (absent : (scan p params fuel start).1 = none) : (scan p params fuel start).2 = fuel :=
  CoordinateSourceScan.exhaustion_count _ fuel start absent

theorem cofactor_fits (params : Parameters) (totalWithin : params.total < 2 ^ params.width) :
    params.total / params.order < 2 ^ params.width :=
  (Nat.div_le_self _ _).trans_lt totalWithin

theorem divisor_call_fits (params : Parameters) (orderWithin : params.order < 2 ^ params.width) (q : Nat) :
    params.order / q < 2 ^ params.width := (Nat.div_le_self _ _).trans_lt orderWithin

omit [Fact (Nat.Prime p)] in
theorem checked_projection (params : Parameters) (width : params.width = p.size)
    (totalWithin : params.total < 2 ^ params.width) (input : Nat) :
    ProjectiveIntegerLadder.checkedLadder p params.coefficient input (params.total / params.order : Nat) =
      .ok (projected p params input) := by
  have fits := cofactor_fits params totalWithin
  rw [width] at fits
  simpa only [projected, width] using
    ProjectiveIntegerLadder.checked_natural p params.coefficient input _ fits

omit [Fact (Nat.Prime p)] in
theorem checked_period (params : Parameters) (width : params.width = p.size)
    (orderWithin : params.order < 2 ^ params.width) (candidate : Nat) :
    ProjectiveIntegerLadder.checkedLadder p params.coefficient candidate params.order =
      .ok (ProjectiveIntegerLadder.ladder p params.coefficient candidate params.order params.width) := by
  rw [width] at orderWithin
  simpa only [width] using
    ProjectiveIntegerLadder.checked_natural p params.coefficient candidate params.order orderWithin

omit [Fact (Nat.Prime p)] in
theorem checked_divisor (params : Parameters) (width : params.width = p.size)
    (orderWithin : params.order < 2 ^ params.width) (candidate q : Nat) :
    ProjectiveIntegerLadder.checkedLadder p params.coefficient candidate (params.order / q : Nat) =
      .ok (ProjectiveIntegerLadder.ladder p params.coefficient candidate (params.order / q) params.width) := by
  have fits := divisor_call_fits params orderWithin q
  rw [width] at fits
  simpa only [width] using
    ProjectiveIntegerLadder.checked_natural p params.coefficient candidate _ fits

omit [Fact (Nat.Prime p)] in
theorem probe_nonzero (params : Parameters) (input candidate : Nat)
    (found : probe p params input = some candidate) : candidate ≠ 0 := by
  obtain ⟨accepted, rfl⟩ := (probe_some_iff p params input candidate).1 found
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at accepted
  exact accepted.1.1.2

end Cryptopals.IntegerCoordinateFilter
