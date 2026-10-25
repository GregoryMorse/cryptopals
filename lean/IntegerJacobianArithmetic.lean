import JacobianGroupArithmetic
import JacobianBatchDecode

set_option autoImplicit false

/-! Literal reduced mixed-Jacobian updates. The infinity ordinate parameter
covers Python's (0,1,0) and C#'s (0,0,0); optional fourth-power reduction
covers their differing intermediate normalization. Both denote the same
decoded field/group update. -/
namespace Cryptopals.IntegerJacobianArithmetic

open Cryptopals.AffineCanonicalCoordinates

abbrev Point := JacobianBatchDecode.Point

def infinity (ordinate : Nat) : Point := ⟨0, ordinate, 0⟩

def Canonical (p : Nat) (point : Point) : Prop := point.x < p ∧ point.y < p ∧ point.z < p

def fourth (p square : Nat) (reduce : Bool) : Int :=
  if reduce then (normalize p ((square : Int) * square) : Int) else (square : Int) * square

def doubleCoordinates (p : Nat) (a : Int) (infinityY : Nat) (reduceFourth : Bool) (point : Point) : Point :=
  if point.z = 0 ∨ point.y = 0 then infinity infinityY else
    let xx := normalize p ((point.x : Int) * point.x)
    let yy := normalize p ((point.y : Int) * point.y)
    let yyyy := normalize p ((yy : Int) * yy)
    let s := normalize p (4 * (point.x : Int) * yy)
    let zz := normalize p ((point.z : Int) * point.z)
    let m := normalize p (3 * (xx : Int) + a * fourth p zz reduceFourth)
    let x := normalize p ((m : Int) * m - 2 * s)
    ⟨x, normalize p ((m : Int) * ((s : Int) - x) - 8 * yyyy),
      normalize p (2 * (point.y : Int) * point.z)⟩

def mixedValues (p : Nat) (left : Point) (x y : Nat) : Nat × Nat :=
  let zz := normalize p ((left.z : Int) * left.z)
  let u := normalize p ((x : Int) * zz)
  let s := normalize p ((y : Int) * left.z * zz)
  (normalize p ((u : Int) - left.x), normalize p ((s : Int) - left.y))

def addFixed (p : Nat) (a : Int) (infinityY : Nat) (reduceFourth : Bool) (left : Point) : Option (Nat × Nat) → Point
  | none => left
  | some (x₂, y₂) =>
      if left.z = 0 then ⟨x₂, y₂, 1⟩ else
        let values := mixedValues p left x₂ y₂
        let h := values.1
        let r := values.2
        if h = 0 then
          if r = 0 then doubleCoordinates p a infinityY reduceFourth left else infinity infinityY
        else
          let hh := normalize p ((h : Int) * h)
          let hhh := normalize p ((h : Int) * hh)
          let v := normalize p ((left.x : Int) * hh)
          let x := normalize p ((r : Int) * r - hhh - 2 * v)
          ⟨x, normalize p ((r : Int) * ((v : Int) - x) - (left.y : Int) * hhh),
            normalize p ((left.z : Int) * h)⟩

variable (p : Nat) [Fact (Nat.Prime p)]

theorem mixed_values_canonical (left : Point) (x y : Nat) :
    (mixedValues p left x y).1 < p ∧ (mixedValues p left x y).2 < p := by
  exact ⟨normalize_bounded p _, normalize_bounded p _⟩

theorem fourth_field (square : Nat) (reduce : Bool) :
    (fourth p square reduce : ZMod p) = (square : ZMod p) * square := by
  cases reduce <;> simp [fourth, IntegerBatchInverse.normalize_field]

theorem mixed_values_field (left : Point) (x y : Nat) :
    (((mixedValues p left x y).1 : ZMod p), ((mixedValues p left x y).2 : ZMod p)) =
      (SchoofProjective.crossX (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩,
        SchoofProjective.crossY (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩) := by
  apply Prod.ext
  all_goals dsimp only [mixedValues, JacobianBatchDecode.importPoint, SchoofProjective.crossX, SchoofProjective.crossY]
  all_goals simp only [IntegerBatchInverse.normalize_field, Int.cast_mul, Int.cast_sub,
    Int.cast_natCast, one_pow, mul_one]
  all_goals ring

theorem double_finite_field (a : Int) (infinityY : Nat) (reduceFourth : Bool) (point : Point)
    (finite : point.z ≠ 0) (nonvertical : point.y ≠ 0) :
    JacobianBatchDecode.importPoint p (doubleCoordinates p a infinityY reduceFourth point) =
      SchoofProjective.double (a : ZMod p) (JacobianBatchDecode.importPoint p point) := by
  apply SchoofProjective.Point.ext
  all_goals simp [doubleCoordinates, finite, nonvertical, IntegerBatchInverse.normalize_field,
    fourth_field, JacobianBatchDecode.importPoint, SchoofProjective.double]

theorem double_affine_field (a : Int) (infinityY : Nat) (reduceFourth : Bool) (point : Point)
    (valid : Canonical p point) :
    SchoofProjective.affine (JacobianBatchDecode.importPoint p (doubleCoordinates p a infinityY reduceFourth point)) =
      SchoofProjective.affine (SchoofProjective.doubleHost (a : ZMod p) (JacobianBatchDecode.importPoint p point)) := by
  by_cases zero : point.z = 0 ∨ point.y = 0
  · rcases zero with zero | zero <;>
      simp [doubleCoordinates, zero, infinity, JacobianBatchDecode.importPoint,
        SchoofProjective.doubleHost, SchoofProjective.affine, SchoofProjective.infinity]
  · have zNatural : point.z ≠ 0 := fun claim => zero (Or.inl claim)
    have yNatural : point.y ≠ 0 := fun claim => zero (Or.inr claim)
    have zField := (IntegerBatchInverse.canonical_zero p point.z valid.2.2).not.2 zNatural
    have yField := (IntegerBatchInverse.canonical_zero p point.y valid.2.1).not.2 yNatural
    rw [double_finite_field p a infinityY reduceFourth point zNatural yNatural]
    simp only [SchoofProjective.doubleHost, JacobianBatchDecode.importPoint, zField, yField, or_self, ↓reduceIte]

theorem double_canonical (a : Int) (infinityY : Nat) (reduceFourth : Bool) (point : Point)
    (infinityBound : infinityY < p) : Canonical p (doubleCoordinates p a infinityY reduceFourth point) := by
  unfold doubleCoordinates
  split
  · exact ⟨(Fact.out : Nat.Prime p).pos, infinityBound, (Fact.out : Nat.Prime p).pos⟩
  · dsimp only [Canonical]
    constructor
    · apply normalize_bounded
    · constructor <;> apply normalize_bounded

theorem add_distinct_field (a : Int) (infinityY : Nat) (reduceFourth : Bool) (left : Point) (x y : Nat)
    (finite : left.z ≠ 0) (distinct : (mixedValues p left x y).1 ≠ 0) :
    JacobianBatchDecode.importPoint p (addFixed p a infinityY reduceFourth left (some (x, y))) =
      SchoofProjective.addDistinct (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩ := by
  rw [addFixed, ite_eq_right finite]
  dsimp only
  rw [ite_eq_right distinct]
  apply SchoofProjective.Point.ext
  all_goals dsimp only [mixedValues, JacobianBatchDecode.importPoint,
    SchoofProjective.addDistinct, SchoofProjective.crossX, SchoofProjective.crossY]
  all_goals simp only [IntegerBatchInverse.normalize_field, Int.cast_mul, Int.cast_sub,
    Int.cast_natCast, Int.cast_ofNat, one_pow, mul_one]
  all_goals ring

theorem add_affine_field (a : Int) (infinityY : Nat) (reduceFourth : Bool) (left : Point) (right : Option (Nat × Nat))
    (valid : Canonical p left) :
    SchoofProjective.affine (JacobianBatchDecode.importPoint p (addFixed p a infinityY reduceFourth left right)) =
      SchoofProjective.affine (SchoofProjective.addHost (a : ZMod p) (JacobianBatchDecode.importPoint p left)
        (JacobianGroupArithmetic.lift (importCoordinates p right))) := by
  cases right with
  | none =>
      by_cases zero : (left.z : ZMod p) = 0 <;>
        simp [addFixed, importCoordinates, JacobianGroupArithmetic.lift, SchoofProjective.addHost,
          SchoofProjective.affine, SchoofProjective.infinity, JacobianBatchDecode.importPoint, zero]
  | some pair =>
      rcases pair with ⟨x, y⟩
      by_cases zero : left.z = 0
      · simp [addFixed, zero, importCoordinates, JacobianGroupArithmetic.lift,
          SchoofProjective.addHost, JacobianBatchDecode.importPoint]
      · have zField := (IntegerBatchInverse.canonical_zero p left.z valid.2.2).not.2 zero
        have fields := mixed_values_field p left x y
        have hField := congrArg Prod.fst fields
        have rField := congrArg Prod.snd fields
        dsimp only at hField rField
        have hBound := (mixed_values_canonical p left x y).1
        have rBound := (mixed_values_canonical p left x y).2
        simp only [importCoordinates, Option.map_some, JacobianGroupArithmetic.lift]
        by_cases same : (mixedValues p left x y).1 = 0
        · have hZero : SchoofProjective.crossX (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩ = 0 := by
            rw [← hField, same, Nat.cast_zero]
          by_cases equal : (mixedValues p left x y).2 = 0
          · have rZero : SchoofProjective.crossY (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩ = 0 := by
              rw [← rField, equal, Nat.cast_zero]
            simp only [addFixed, zero, same, equal, ↓reduceIte]
            rw [SchoofProjective.addHost_equal _ _ _ zField one_ne_zero hZero rZero]
            exact double_affine_field p a infinityY reduceFourth left valid
          · have rNonzero : SchoofProjective.crossY (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩ ≠ 0 := by
              rw [← rField]
              exact (IntegerBatchInverse.canonical_zero p _ rBound).not.2 equal
            simp only [addFixed, zero, same, equal, ↓reduceIte]
            rw [SchoofProjective.addHost_opposite _ _ _ zField one_ne_zero hZero rNonzero]
            simp [infinity, JacobianBatchDecode.importPoint, SchoofProjective.affine]
        · have hNonzero : SchoofProjective.crossX (JacobianBatchDecode.importPoint p left) ⟨(x : ZMod p), y, 1⟩ ≠ 0 := by
            rw [← hField]
            exact (IntegerBatchInverse.canonical_zero p _ hBound).not.2 same
          rw [add_distinct_field p a infinityY reduceFourth left x y zero same]
          rw [SchoofProjective.addHost]
          split
          next impossible => exact False.elim (zField impossible)
          next =>
            split
            next impossible => exact False.elim (one_ne_zero impossible)
            next => rfl

theorem add_canonical (a : Int) (infinityY : Nat) (reduceFourth : Bool) (left : Point) (right : Option (Nat × Nat))
    (infinityBound : infinityY < p) (leftValid : Canonical p left) (rightValid : AffineCanonicalCoordinates.Canonical p right) :
    Canonical p (addFixed p a infinityY reduceFourth left right) := by
  cases right with
  | none => exact leftValid
  | some pair =>
      rcases pair with ⟨x, y⟩
      rw [addFixed]
      split
      · exact ⟨rightValid.1, rightValid.2, (Fact.out : Nat.Prime p).one_lt⟩
      · dsimp only
        split
        · split
          · exact double_canonical p a infinityY reduceFourth left infinityBound
          · exact ⟨(Fact.out : Nat.Prime p).pos, infinityBound, (Fact.out : Nat.Prime p).pos⟩
        · dsimp only [Canonical]
          constructor
          · apply normalize_bounded
          · constructor <;> apply normalize_bounded

theorem double_group (a b : Int) (infinityY : Nat) (reduceFourth : Bool) (point : Point)
    (P : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p point) P) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (doubleCoordinates p a infinityY reduceFourth point)) (P + P) := by
  rw [JacobianGroupArithmetic.Represents, double_affine_field p a infinityY reduceFourth point valid]
  exact JacobianGroupArithmetic.double_group _ _ _ P twoNonzero represents

theorem add_group (a b : Int) (infinityY : Nat) (reduceFourth : Bool) (left : Point)
    (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p left)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p left) P) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (addFixed p a infinityY reduceFourth left (pointCoordinates p Q))) (P + Q) := by
  rw [JacobianGroupArithmetic.Represents, add_affine_field p a infinityY reduceFourth left _ valid]
  apply JacobianGroupArithmetic.add_group _ _ _ _ P Q twoNonzero represents
  rw [JacobianGroupArithmetic.Represents, JacobianGroupArithmetic.affine_lift]
  exact AffineCanonicalCoordinates.import_export p _

end Cryptopals.IntegerJacobianArithmetic
