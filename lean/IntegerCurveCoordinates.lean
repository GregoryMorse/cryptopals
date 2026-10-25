import IntegerQuadraticCharacter
import CoordinateSourceScan

set_option autoImplicit false

/-! Integer cubic-coordinate predicates and canonical lifts. The same cubic
includes short-Weierstrass and Montgomery equations. All inputs and
coefficients may be signed; the full finite scan carries its next cursor.
No group-order, protocol or sampling interpretation is used. -/
namespace Cryptopals.IntegerCurveCoordinates

open Cryptopals.AffineCanonicalCoordinates

def polynomial {R : Type*} [CommRing R] (a₂ a₁ a₀ input : R) : R :=
  input * input * input + a₂ * input * input + a₁ * input + a₀

def rawRhs (p : Nat) (a₂ a₁ a₀ input : Int) : Nat :=
  normalize p (polynomial a₂ a₁ a₀ input)

def rhs (p : Nat) (a₂ a₁ a₀ input : Int) : Nat :=
  rawRhs p a₂ a₁ a₀ (normalize p input)

def accepts (p : Nat) (a₂ a₁ a₀ input : Int) : Bool :=
  IntegerQuadraticCharacter.hasRoot p (rhs p a₂ a₁ a₀ input)

variable (p : Nat) [Fact (Nat.Prime p)]

theorem normalize_field (value : Int) : (normalize p value : ZMod p) = (value : ZMod p) := by
  rw [normalize_value, ZMod.natCast_zmod_val]

theorem raw_rhs_field (a₂ a₁ a₀ input : Int) :
    (rawRhs p a₂ a₁ a₀ input : ZMod p) =
      polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (input : ZMod p) := by
  simp only [rawRhs, normalize_field, polynomial, Int.cast_add, Int.cast_mul]

theorem rhs_field (a₂ a₁ a₀ input : Int) :
    (rhs p a₂ a₁ a₀ input : ZMod p) =
      polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (input : ZMod p) := by
  simp only [rhs, raw_rhs_field, Int.cast_natCast, normalize_field]

theorem rhs_bounded (a₂ a₁ a₀ input : Int) : rhs p a₂ a₁ a₀ input < p := by
  apply normalize_bounded

theorem raw_rhs_bounded (a₂ a₁ a₀ input : Int) : rawRhs p a₂ a₁ a₀ input < p :=
  normalize_bounded p _

theorem raw_rhs_eq_rhs (a₂ a₁ a₀ input : Int) : rawRhs p a₂ a₁ a₀ input = rhs p a₂ a₁ a₀ input := by
  have same := congrArg ZMod.val ((raw_rhs_field p a₂ a₁ a₀ input).trans
    (rhs_field p a₂ a₁ a₀ input).symm)
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt (raw_rhs_bounded p a₂ a₁ a₀ input),
    Nat.mod_eq_of_lt (rhs_bounded p a₂ a₁ a₀ input)] using same

omit [Fact (Nat.Prime p)] in
theorem rhs_periodic (a₂ a₁ a₀ input : Int) :
    rhs p a₂ a₁ a₀ (input % (p : Int)) = rhs p a₂ a₁ a₀ input := by
  have normalized : normalize p (input % (p : Int)) = normalize p input := by
    simp only [AffineCanonicalCoordinates.normalize, Int.emod_emod]
  simp only [rhs, normalized]

theorem accepts_exact (large : 2 < p) (a₂ a₁ a₀ input : Int) :
    accepts p a₂ a₁ a₀ input = true ↔
      ∃ ordinate : ZMod p, ordinate ^ 2 =
        polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (input : ZMod p) := by
  rw [accepts, IntegerQuadraticCharacter.has_root_iff p large, Int.cast_natCast, rhs_field]

theorem rejects_exact (large : 2 < p) (a₂ a₁ a₀ input : Int) :
    accepts p a₂ a₁ a₀ input = false ↔
      ¬∃ ordinate : ZMod p, ordinate ^ 2 =
        polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (input : ZMod p) := by
  rw [← accepts_exact p large]
  exact Bool.eq_false_iff

omit [Fact (Nat.Prime p)] in
theorem accepts_periodic (a₂ a₁ a₀ input : Int) :
    accepts p a₂ a₁ a₀ (input % (p : Int)) = accepts p a₂ a₁ a₀ input := by
  rw [accepts, rhs_periodic]
  rfl

theorem montgomery_zero (large : 2 < p) (a : Int) : accepts p a 1 0 0 = true := by
  apply (accepts_exact p large a 1 0 0).2
  exact ⟨0, by simp [polynomial]⟩

def root (a₂ a₁ a₀ input : Int) : Option Nat :=
  CanonicalRootSource.root p (rhs p a₂ a₁ a₀ input : ZMod p)

def lift (a₂ a₁ a₀ input : Int) : Option (Nat × Nat) :=
  (root p a₂ a₁ a₀ input).map (fun ordinate => (normalize p input, ordinate))

theorem root_none_iff (large : 2 < p) (a₂ a₁ a₀ input : Int) :
    root p a₂ a₁ a₀ input = none ↔ accepts p a₂ a₁ a₀ input = false := by
  rw [root, CanonicalRootSource.root_none_iff p large, rejects_exact p large, rhs_field]
  constructor
  · rintro nonsquare ⟨ordinate, equation⟩
    exact nonsquare ⟨ordinate, by simpa only [pow_two] using equation.symm⟩
  · rintro noRoot ⟨ordinate, equation⟩
    exact noRoot ⟨ordinate, by simpa only [pow_two] using equation.symm⟩

theorem lift_none_iff (large : 2 < p) (a₂ a₁ a₀ input : Int) :
    lift p a₂ a₁ a₀ input = none ↔ accepts p a₂ a₁ a₀ input = false := by
  rw [lift, Option.map_eq_none_iff, root_none_iff p large]

theorem lift_exists_iff (large : 2 < p) (a₂ a₁ a₀ input : Int) :
    (∃ point, lift p a₂ a₁ a₀ input = some point) ↔ accepts p a₂ a₁ a₀ input = true := by
  have none := lift_none_iff p large a₂ a₁ a₀ input
  cases found : lift p a₂ a₁ a₀ input <;> cases accepted : accepts p a₂ a₁ a₀ input <;> simp_all

theorem lift_sound (large : 2 < p) (a₂ a₁ a₀ input : Int) (point : Nat × Nat)
    (found : lift p a₂ a₁ a₀ input = some point) :
    point.1 = normalize p input ∧ point.1 < p ∧ point.2 < p ∧ point.2 ≤ p - point.2 ∧
      (point.2 : ZMod p) ^ 2 =
        polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (point.1 : ZMod p) := by
  obtain ⟨ordinate, rootFound, same⟩ := Option.map_eq_some_iff.1 found
  subst point
  obtain ⟨square, bounded, smaller⟩ := CanonicalRootSource.root_sound p large _ ordinate rootFound
  refine ⟨rfl, normalize_bounded p input, bounded, smaller, ?_⟩
  rw [rhs_field] at square
  simpa only [normalize_field] using square

theorem lift_periodic (a₂ a₁ a₀ input : Int) :
    lift p a₂ a₁ a₀ (input % (p : Int)) = lift p a₂ a₁ a₀ input := by
  simp only [lift, root, rhs_periodic, AffineCanonicalCoordinates.normalize, Int.emod_emod]

theorem montgomery_lift_zero (large : 2 < p) (a : Int) : lift p a 1 0 0 = some (0, 0) := by
  have square : (0 : ZMod p) * 0 = (rhs p a 1 0 0 : ZMod p) := by
    rw [rhs_field]
    simp [polynomial]
  have found := CanonicalRootSource.root_of_canonical_solution p large _ 0 square (by simp)
  simpa only [lift, root, ZMod.val_zero, AffineCanonicalCoordinates.normalize,
    Int.zero_emod, Int.toNat_zero, Option.map_some] using
    congrArg (Option.map (fun ordinate => (normalize p (0 : Int), ordinate))) found

def scan (a₂ a₁ a₀ : Int) (fuel start : Nat) : Option ((Nat × Nat) × Nat) × Nat :=
  CoordinateSourceScan.scan
    (fun coordinate => lift p a₂ a₁ a₀ (coordinate % p : Nat)) fuel start

theorem scan_cost_le (a₂ a₁ a₀ : Int) (fuel start : Nat) :
    (scan p a₂ a₁ a₀ fuel start).2 ≤ fuel :=
  CoordinateSourceScan.scan_count_le _ fuel start

theorem scan_first (large : 2 < p) (a₂ a₁ a₀ : Int) (fuel start : Nat)
    (point : Nat × Nat) (next : Nat) (found : (scan p a₂ a₁ a₀ fuel start).1 = some (point, next)) :
    ∃ offset < fuel, lift p a₂ a₁ a₀ ((start + offset) % p : Nat) = some point ∧
      next = start + offset + 1 ∧ (scan p a₂ a₁ a₀ fuel start).2 = offset + 1 ∧
      ∀ prior < offset, accepts p a₂ a₁ a₀ ((start + prior) % p : Nat) = false := by
  obtain ⟨offset, before, accepted, cursor, count, earlier⟩ :=
    CoordinateSourceScan.success_details _ fuel start point next found
  exact ⟨offset, before, accepted, cursor, count,
    fun prior within => (lift_none_iff p large _ _ _ _).1 (earlier prior within)⟩

theorem scan_sound (large : 2 < p) (a₂ a₁ a₀ : Int) (fuel start : Nat)
    (point : Nat × Nat) (next : Nat) (found : (scan p a₂ a₁ a₀ fuel start).1 = some (point, next)) :
    point.1 < p ∧ point.2 < p ∧ point.2 ≤ p - point.2 ∧
      (point.2 : ZMod p) ^ 2 =
        polynomial (a₂ : ZMod p) (a₁ : ZMod p) (a₀ : ZMod p) (point.1 : ZMod p) ∧
      start < next ∧ next ≤ start + fuel ∧ (scan p a₂ a₁ a₀ fuel start).2 = next - start := by
  obtain ⟨_, _, accepted, _, _, _⟩ := scan_first p large a₂ a₁ a₀ fuel start point next found
  have sound := lift_sound p large a₂ a₁ a₀ _ point accepted
  have cursor := CoordinateSourceScan.success_cursor_bounds _ fuel start point next found
  exact ⟨sound.2.1, sound.2.2.1, sound.2.2.2.1, sound.2.2.2.2, cursor⟩

theorem full_scan_none_iff (large : 2 < p) (a₂ a₁ a₀ : Int) (start : Nat) :
    (scan p a₂ a₁ a₀ p start).1 = none ↔
      ∀ coordinate < p, accepts p a₂ a₁ a₀ coordinate = false := by
  rw [scan, CoordinateSourceScan.complete_field_scan p start
    (fun coordinate : Nat => lift p a₂ a₁ a₀ coordinate) (Fact.out : Nat.Prime p).pos]
  exact forall₂_congr fun coordinate _ => lift_none_iff p large a₂ a₁ a₀ coordinate

theorem scan_exhaustion_cost (a₂ a₁ a₀ : Int) (fuel start : Nat)
    (absent : (scan p a₂ a₁ a₀ fuel start).1 = none) :
    (scan p a₂ a₁ a₀ fuel start).2 = fuel :=
  CoordinateSourceScan.exhaustion_count _ fuel start absent

theorem full_scan_complete (large : 2 < p) (a₂ a₁ a₀ : Int) (start coordinate : Nat)
    (within : coordinate < p) (accepted : accepts p a₂ a₁ a₀ coordinate = true) :
    (scan p a₂ a₁ a₀ p start).1 ≠ none := by
  intro absent
  have rejected := (full_scan_none_iff p large a₂ a₁ a₀ start).1 absent coordinate within
  rw [accepted] at rejected
  contradiction

theorem montgomery_scan_total (large : 2 < p) (a : Int) (start : Nat) :
    ∃ point next, (scan p a 1 0 p start).1 = some (point, next) := by
  have succeeds := full_scan_complete p large a 1 0 start 0
    (Fact.out : Nat.Prime p).pos (montgomery_zero p large a)
  cases found : (scan p a 1 0 p start).1 with
  | none => contradiction
  | some value => exact ⟨value.1, value.2, rfl⟩

end Cryptopals.IntegerCurveCoordinates
