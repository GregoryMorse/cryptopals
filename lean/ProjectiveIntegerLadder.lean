import ManualModularPower
import MontgomeryLadder

set_option autoImplicit false

/-! Reduced signed-integer formulas for the projective ladder. Every square
and the final Fermat power use the explicit accumulator program. The
complete integer state refines the existing field program, including
degenerate states; no curve-membership or successful-run premise is used. -/
namespace Cryptopals.ProjectiveIntegerLadder

open Cryptopals.AffineCanonicalCoordinates

abbrev Pair := Nat × Nat
abbrev State := Pair × Pair

def importPair (p : Nat) (point : Pair) : ZMod p × ZMod p := (point.1, point.2)
def importState (p : Nat) (state : State) : (ZMod p × ZMod p) × (ZMod p × ZMod p) :=
  (importPair p state.1, importPair p state.2)

def CanonicalPair (p : Nat) (point : Pair) : Prop := point.1 < p ∧ point.2 < p
def CanonicalState (p : Nat) (state : State) : Prop := CanonicalPair p state.1 ∧ CanonicalPair p state.2

def doubleCoordinates (p : Nat) (a : Int) (point : Pair) : Pair :=
  let xSquared := normalize p ((point.1 : Int) * point.1)
  let zSquared := normalize p ((point.2 : Int) * point.2)
  (ManualModularPower.power p ((xSquared : Int) - zSquared) 2,
    normalize p (4 * (point.1 : Int) * point.2 * (xSquared + a * point.1 * point.2 + zSquared)))

def addCoordinates (p base : Nat) (left right : Pair) : Pair :=
  (ManualModularPower.power p ((left.1 : Int) * right.1 - (left.2 : Int) * right.2) 2,
    normalize p ((base : Int) * ManualModularPower.power p ((left.1 : Int) * right.2 - (left.2 : Int) * right.1) 2))

def step (p : Nat) (a : Int) (base : Nat) (bit : Bool) (state : State) : State :=
  let swapped := if bit then (state.2, state.1) else state
  let added := addCoordinates p base swapped.1 swapped.2
  let doubled := doubleCoordinates p a swapped.1
  let next := (doubled, added)
  if bit then (next.2, next.1) else next

def run (p : Nat) (a : Int) (base scalar width : Nat) : State :=
  (MontgomeryLadder.msbBits scalar width).foldl (fun state bit => step p a base bit state) ((1, 0), (base, 1))

def result (p : Nat) (state : State) : Nat :=
  normalize p ((state.1.1 : Int) * ManualModularPower.power p state.1.2 (p - 2))

def ladder (p : Nat) (a base : Int) (scalar width : Nat) : Nat :=
  result p (run p a (normalize p base) scalar width)

def checkedLadder (p : Nat) (a base scalar : Int) : Except Unit Nat :=
  if 0 ≤ scalar ∧ scalar.toNat.size ≤ p.size then .ok (ladder p a base scalar.toNat p.size) else .error ()

variable (p : Nat) [Fact (Nat.Prime p)]

theorem normalize_field (value : Int) : (normalize p value : ZMod p) = (value : ZMod p) := by
  rw [normalize_value, ZMod.natCast_zmod_val]

theorem double_field (a : Int) (point : Pair) :
    importPair p (doubleCoordinates p a point) =
      MontgomeryLadder.doubleXZ (a : ZMod p) (importPair p point) := by
  apply Prod.ext <;>
    simp [importPair, doubleCoordinates, MontgomeryLadder.doubleXZ, normalize_field,
      ManualModularPower.power_field]

theorem add_field (base : Nat) (left right : Pair) :
    importPair p (addCoordinates p base left right) =
      MontgomeryLadder.differentialAddXZ (base : ZMod p) (importPair p left) (importPair p right) := by
  apply Prod.ext <;>
    simp [importPair, addCoordinates, MontgomeryLadder.differentialAddXZ, normalize_field,
      ManualModularPower.power_field]

theorem step_field (a : Int) (base : Nat) (bit : Bool) (state : State) :
    importState p (step p a base bit state) =
      MontgomeryLadder.ladderStepHost (a : ZMod p) (base : ZMod p) bit (importState p state) := by
  cases bit <;> simp only [step, MontgomeryLadder.ladderStepHost, Bool.false_eq_true,
    ↓reduceIte, importState, double_field, add_field]

theorem fold_field (a : Int) (base : Nat) (bits : List Bool) (state : State) :
    importState p (bits.foldl (fun current bit => step p a base bit current) state) =
      bits.foldl (fun current bit => MontgomeryLadder.ladderStepHost (a : ZMod p) (base : ZMod p) bit current)
        (importState p state) := by
  induction bits generalizing state with
  | nil => rfl
  | cons bit remaining ih =>
      simp only [List.foldl_cons, ih, step_field]

theorem run_field (a : Int) (base scalar width : Nat) :
    importState p (run p a base scalar width) =
      MontgomeryLadder.hostLadderState (a : ZMod p) (base : ZMod p) scalar width := by
  rw [run, fold_field]
  simp only [MontgomeryLadder.hostLadderState, importState, importPair, Nat.cast_one, Nat.cast_zero]

theorem double_canonical (a : Int) (point : Pair) : CanonicalPair p (doubleCoordinates p a point) :=
  ⟨ManualModularPower.power_canonical p _ _, normalize_bounded p _⟩

theorem add_canonical (base : Nat) (left right : Pair) : CanonicalPair p (addCoordinates p base left right) := by
  unfold CanonicalPair addCoordinates
  constructor
  · exact ManualModularPower.power_canonical p _ _
  · dsimp only
    apply normalize_bounded

theorem step_canonical (a : Int) (base : Nat) (bit : Bool) (state : State) :
    CanonicalState p (step p a base bit state) := by
  cases bit
  · exact ⟨double_canonical p a state.1, add_canonical p base state.1 state.2⟩
  · exact ⟨add_canonical p base state.2 state.1, double_canonical p a state.2⟩

theorem fold_canonical (a : Int) (base : Nat) (bits : List Bool) (state : State)
    (initial : CanonicalState p state) :
    CanonicalState p (bits.foldl (fun current bit => step p a base bit current) state) := by
  induction bits generalizing state with
  | nil => exact initial
  | cons bit remaining ih => exact ih _ (step_canonical p a base bit state)

theorem run_canonical (a : Int) (base : Int) (scalar width : Nat) :
    CanonicalState p (run p a (normalize p base) scalar width) := by
  have one : (1 : Nat) < p := (Fact.out : Nat.Prime p).one_lt
  exact fold_canonical p a _ _ _ ⟨⟨one, (Fact.out : Nat.Prime p).pos⟩, ⟨normalize_bounded p base, one⟩⟩

theorem result_field (state : State) :
    (result p state : ZMod p) = MontgomeryLadder.hostProjectiveX (importState p state).1 := by
  simp only [result, normalize_field, Int.cast_mul, Int.cast_natCast, ManualModularPower.power_field,
    MontgomeryLadder.hostProjectiveX, importState, importPair, ZMod.card]

theorem ladder_field (a base : Int) (scalar width : Nat) :
    (ladder p a base scalar width : ZMod p) =
      MontgomeryLadder.hostLadderX (a : ZMod p) (base : ZMod p) scalar width := by
  rw [ladder, result_field, run_field, normalize_field]
  rfl

theorem ladder_value (a base : Int) (scalar width : Nat) :
    ladder p a base scalar width =
      (MontgomeryLadder.hostLadderX (a : ZMod p) (base : ZMod p) scalar width).val := by
  have same := congrArg ZMod.val (ladder_field p a base scalar width)
  have canonical : ladder p a base scalar width < p := by
    unfold ladder result
    apply normalize_bounded
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt canonical] using same

omit [Fact (Nat.Prime p)] in
theorem checked_rejects_iff (a base scalar : Int) : checkedLadder p a base scalar = .error () ↔
    scalar < 0 ∨ p.size < scalar.toNat.size := by
  unfold checkedLadder
  split <;> simp_all
  omega

omit [Fact (Nat.Prime p)] in
theorem checked_accepts_iff (a base scalar : Int) :
    (∃ value, checkedLadder p a base scalar = .ok value) ↔ 0 ≤ scalar ∧ scalar < (2 ^ p.size : Nat) := by
  unfold checkedLadder
  split
  next accepted =>
    have bounded := Nat.size_le.1 accepted.2
    simp only [Except.ok.injEq, exists_eq', true_iff]
    constructor
    · exact accepted.1
    · omega
  next rejected =>
    simp only [reduceCtorEq, exists_false, false_iff]
    intro claim
    apply rejected
    refine ⟨claim.1, Nat.size_le.2 ?_⟩
    omega

omit [Fact (Nat.Prime p)] in
theorem checked_natural (a base : Int) (scalar : Nat) (within : scalar < 2 ^ p.size) :
    checkedLadder p a base scalar = .ok (ladder p a base scalar p.size) := by
  have size := Nat.size_le.2 within
  simp only [checkedLadder, Int.natCast_nonneg, Int.toNat_natCast, size, and_self, ↓reduceIte]

theorem fixed_width_length (scalar width : Nat) : (MontgomeryLadder.msbBits scalar width).length = width := by
  simp [MontgomeryLadder.msbBits]

end Cryptopals.ProjectiveIntegerLadder
