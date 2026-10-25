import JacobianScalarSource

set_option autoImplicit false

/-! Signed public-input guard, exact rejection and complete group result
for both prefix APIs. Primality and representation are mathematical
preconditions; the executable guard checks integer bounds only. -/
namespace Cryptopals.JacobianScalarAPI

abbrev SignedPoint := SchoofProjective.Point Int
abbrev SignedBase := Option (Int × Int)

def natural (point : SignedPoint) : IntegerJacobianArithmetic.Point :=
  ⟨point.x.toNat, point.y.toNat, point.z.toNat⟩

def naturalBase (base : SignedBase) : Option (Nat × Nat) :=
  base.map (fun pair => (pair.1.toNat, pair.2.toNat))

def PointValid (p : Int) (point : SignedPoint) : Prop :=
  0 ≤ point.x ∧ point.x < p ∧ 0 ≤ point.y ∧ point.y < p ∧ 0 ≤ point.z ∧ point.z < p

def BaseValid (p : Int) : SignedBase → Prop
  | none => True
  | some (x, y) => 0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p

def Valid (p : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) : Prop :=
  2 < p ∧ 0 ≤ width ∧ 0 ≤ scalar ∧ scalar < (2 : Int) ^ width.toNat ∧ PointValid p point ∧ BaseValid p base

instance (p : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) :
    Decidable (Valid p base scalar width point) := by
  cases base with
  | none => unfold Valid PointValid BaseValid; infer_instance
  | some pair => rcases pair with ⟨x, y⟩; unfold Valid PointValid BaseValid; infer_instance

def check (p : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) : Bool :=
  decide (Valid p base scalar width point)

def body (cpp : Bool) (p a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) : IntegerJacobianArithmetic.Point :=
  match cpp with
  | false => JacobianScalarSource.run p.toNat a false (naturalBase base) scalar.toNat width.toNat (natural point)
  | true => JacobianScalarSource.cppRun p.toNat a (naturalBase base) scalar.toNat width.toNat (natural point)

def run (cpp : Bool) (p a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) : Option IntegerJacobianArithmetic.Point :=
  if Valid p base scalar width point then some (body cpp p a base scalar width point) else none

theorem check_exact (p : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) :
    check p base scalar width point = true ↔ Valid p base scalar width point := by
  simp only [check, decide_eq_true_eq]

theorem accepted (cpp : Bool) (p a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (valid : Valid p base scalar width point) : run cpp p a base scalar width point = some (body cpp p a base scalar width point) := by
  simp only [run, valid, ↓reduceIte]

theorem rejected (cpp : Bool) (p a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (invalid : ¬ Valid p base scalar width point) : run cpp p a base scalar width point = none := by
  simp only [run, invalid, ↓reduceIte]

theorem rejection_exact (cpp : Bool) (p a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) :
    run cpp p a base scalar width point = none ↔ ¬ Valid p base scalar width point := by
  constructor
  · intro noneResult valid
    rw [accepted cpp p a base scalar width point valid] at noneResult
    cases noneResult
  · exact rejected cpp p a base scalar width point

theorem point_canonical (p : Nat) (point : SignedPoint) (valid : PointValid p point) :
    IntegerJacobianArithmetic.Canonical p (natural point) := by
  obtain ⟨hx, hxp, hy, hyp, hz, hzp⟩ := valid
  constructor
  · change point.x.toNat < p; omega
  · constructor
    · change point.y.toNat < p; omega
    · change point.z.toNat < p; omega

theorem base_canonical (p : Nat) (base : SignedBase) (valid : BaseValid p base) :
    AffineCanonicalCoordinates.Canonical p (naturalBase base) := by
  cases base with
  | none => exact trivial
  | some pair =>
      rcases pair with ⟨x, y⟩
      obtain ⟨hx, hxp, hy, hyp⟩ := valid
      constructor
      · change x.toNat < p; omega
      · change y.toNat < p; omega

theorem scalar_bounded (p : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (valid : Valid p base scalar width point) : scalar.toNat < 2 ^ width.toNat := by
  have powers : ((2 ^ width.toNat : Nat) : Int) = (2 : Int) ^ width.toNat := by norm_cast
  have nonnegative := valid.2.2.1
  have bound := valid.2.2.2.1
  omega

theorem accepted_zero_width (cpp : Bool) (p a : Int) (base : SignedBase) (scalar : Int) (point : SignedPoint)
    (valid : Valid p base scalar 0 point) : run cpp p a base scalar 0 point = some (natural point) := by
  rw [accepted cpp p a base scalar 0 point valid]
  cases cpp <;> rfl

variable (p : Nat) [Fact (Nat.Prime p)]

theorem two_nonzero (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (valid : Valid p base scalar width point) : (2 : ZMod p) ≠ 0 := by
  have small : 2 < p := by exact_mod_cast valid.1
  exact (IntegerBatchInverse.canonical_zero p 2 small).not.2 (by decide)

theorem body_canonical (cpp : Bool) (a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (valid : Valid p base scalar width point) : IntegerJacobianArithmetic.Canonical p (body cpp p a base scalar width point) := by
  have pointValid := point_canonical p point valid.2.2.2.2.1
  have baseValid := base_canonical p base valid.2.2.2.2.2
  cases cpp
  · simp only [body, Int.toNat_natCast]
    exact JacobianScalarSource.source_canonical p a _ false _ _ _ baseValid pointValid
  · simp only [body, Int.toNat_natCast]
    rw [JacobianScalarSource.cpp_source_exact p a (naturalBase base) _ _ _ (two_nonzero p base scalar width point valid) baseValid pointValid]
    exact JacobianScalarSource.source_canonical p a _ true _ _ _ baseValid pointValid

theorem language_equality (a : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint) :
    run false p a base scalar width point = run true p a base scalar width point := by
  by_cases valid : Valid p base scalar width point
  · rw [accepted false p a base scalar width point valid, accepted true p a base scalar width point valid]
    apply congrArg some
    simp only [body, Int.toNat_natCast]
    rw [JacobianScalarSource.cpp_source_exact p a (naturalBase base) _ _ _ (two_nonzero p base scalar width point valid)
      (base_canonical p base valid.2.2.2.2.2) (point_canonical p point valid.2.2.2.2.1)]
    rw [JacobianScalarSource.source_compute, JacobianScalarSource.source_compute]
  · rw [rejected false p a base scalar width point valid, rejected true p a base scalar width point valid]

theorem base_coordinates (a b : Int) (base : SignedBase)
    (P : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point) (valid : BaseValid p base)
    (represents : AffineCanonicalCoordinates.importCoordinates p (naturalBase base) = AffinePointArithmetic.encode P) :
    naturalBase base = AffineCanonicalCoordinates.pointCoordinates p P := by
  have same := congrArg (AffineCanonicalCoordinates.exportCoordinates p) represents
  rw [AffineCanonicalCoordinates.export_import p _ (base_canonical p base valid)] at same
  exact same

theorem complete_group (cpp : Bool) (a b : Int) (base : SignedBase) (scalar width : Int) (point : SignedPoint)
    (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (valid : Valid p base scalar width point)
    (baseRep : AffineCanonicalCoordinates.importCoordinates p (naturalBase base) = AffinePointArithmetic.encode P)
    (pointRep : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p (natural point)) Q) :
    ∃ output, run cpp p a base scalar width point = some output ∧ IntegerJacobianArithmetic.Canonical p output ∧
      JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p output)
        (2 ^ width.toNat • Q + scalar.toNat • P) := by
  refine ⟨body cpp p a base scalar width point, accepted cpp p a base scalar width point valid,
    body_canonical p cpp a base scalar width point valid, ?_⟩
  have two := two_nonzero p base scalar width point valid
  have pointValid := point_canonical p point valid.2.2.2.2.1
  have within := scalar_bounded p base scalar width point valid
  have baseExact := base_coordinates p a b base P valid.2.2.2.2.2 baseRep
  cases cpp
  · simp only [body, Int.toNat_natCast]
    rw [baseExact]
    exact JacobianScalarSource.source_group p a b P Q false _ _ _ two within pointValid pointRep
  · simp only [body, Int.toNat_natCast]
    rw [baseExact]
    exact JacobianScalarSource.cpp_group p a b P Q _ _ _ two within pointValid pointRep

end Cryptopals.JacobianScalarAPI
