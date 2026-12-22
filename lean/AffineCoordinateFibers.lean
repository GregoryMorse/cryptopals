import CanonicalScalarArithmetic
import SignedCyclicPointFibers

set_option autoImplicit false
set_option Elab.async false

/-! Signed affine equations in the canonical coordinates of finite
short-Weierstrass point groups. Infinity is represented by `none`. -/
namespace Cryptopals.AffineCoordinateFibers

open AffinePointArithmetic (Raw curve)
open AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)]

def compute (a : ZMod p) (offset point : Raw Nat) (coefficient : Int) : Except Unit (Raw Nat) :=
  (CanonicalScalarArithmetic.signed p a point coefficient).bind (addCoordinates p a offset)

theorem compute_exact (a b : ZMod p) (offset point : (curve a b).Point) (coefficient : Int) :
    compute p a (pointCoordinates p offset) (pointCoordinates p point) coefficient =
      .ok (pointCoordinates p (offset + coefficient • point)) := by
  rw [compute, CanonicalScalarArithmetic.signed_exact]
  exact add_coordinates_group p a b offset (coefficient • point)

theorem equation_iff (a b : ZMod p) (offset point target : (curve a b).Point) (coefficient : Int) :
    compute p a (pointCoordinates p offset) (pointCoordinates p point) coefficient =
      .ok (pointCoordinates p target) ↔ offset + coefficient • point = target := by
  rw [compute_exact, Except.ok.injEq]
  exact (point_coordinates_injective p a b).eq_iff

private theorem pointFinite (a b : ZMod p) : Finite (curve a b).Point := by
  letI : NeZero p := ⟨(Fact.out : Nat.Prime p).ne_zero⟩
  exact Finite.of_injective (AffinePointArithmetic.encode (a := a) (b := b))
    (AffinePointArithmetic.encode_injective a b)

def orbitCoordinates {a b : ZMod p} (generator : (curve a b).Point) : Set (Raw Nat) :=
  Set.range fun point : AddSubgroup.zmultiples generator => pointCoordinates p (point : (curve a b).Point)

noncomputable def orbitEncoding {a b : ZMod p} (generator : (curve a b).Point) :
    AddSubgroup.zmultiples generator ≃ ↥(orbitCoordinates p generator) :=
  Equiv.ofInjective _ fun _ _ equal => Subtype.ext ((point_coordinates_injective p a b) equal)

theorem orbit_coordinates_card {a b : ZMod p} (generator : (curve a b).Point) :
    Nat.card (↥(orbitCoordinates p generator)) = addOrderOf generator := by
  letI := pointFinite p a b
  exact (Nat.card_congr ((SignedCyclicPointFibers.pointEquiv generator).trans
    (orbitEncoding p generator))).symm.trans (Nat.card_fin _)

private noncomputable def fiberEquiv {a b : ZMod p}
    (generator offset target : (curve a b).Point) (coefficient : Int) :
    {point : AddSubgroup.zmultiples generator // offset + coefficient • (point : (curve a b).Point) = target} ≃
      {coords : ↥(orbitCoordinates p generator) //
        compute p a (pointCoordinates p offset) coords.val coefficient = .ok (pointCoordinates p target)} :=
  (orbitEncoding p generator).subtypeEquiv fun point =>
    (equation_iff p a b offset point.val target coefficient).symm

theorem computed_fiber_card {a b : ZMod p}
    (generator offset target : (curve a b).Point) (coefficient : Int) :
    Nat.card {coords : ↥(orbitCoordinates p generator) //
      compute p a (pointCoordinates p offset) coords.val coefficient = .ok (pointCoordinates p target)} =
      if target - offset ∈ AddSubgroup.zmultiples (coefficient • generator) then
        Int.gcd (addOrderOf generator : Int) coefficient else 0 := by
  letI := pointFinite p a b
  exact (Nat.card_congr (fiberEquiv p generator offset target coefficient).symm).trans
    (SignedCyclicPointFibers.point_fiber_card generator offset target coefficient)

theorem signed_coordinate_fiber_card {a b : ZMod p}
    (generator : (curve a b).Point) (offset coefficient target : Int) :
    Nat.card {coords : ↥(orbitCoordinates p generator) //
      compute p a (pointCoordinates p (offset • generator)) coords.val coefficient =
        .ok (pointCoordinates p (target • generator))} =
      if (Int.gcd (addOrderOf generator : Int) coefficient : Int) ∣ target - offset then
        Int.gcd (addOrderOf generator : Int) coefficient else 0 := by
  letI := pointFinite p a b
  exact (Nat.card_congr (fiberEquiv p generator (offset • generator) (target • generator) coefficient).symm).trans
    (SignedCyclicPointFibers.signed_coordinate_fiber_card generator offset coefficient target)

theorem zero_coefficient_card {a b : ZMod p} (generator offset target : (curve a b).Point) :
    Nat.card {coords : ↥(orbitCoordinates p generator) //
      compute p a (pointCoordinates p offset) coords.val 0 = .ok (pointCoordinates p target)} =
      (by classical exact if offset = target then addOrderOf generator else 0) := by
  letI := pointFinite p a b
  exact (Nat.card_congr (fiberEquiv p generator offset target 0).symm).trans
    (SignedCyclicPointFibers.zero_coefficient_card generator offset target)

theorem unique_fiber_iff {a b : ZMod p} (generator offset target : (curve a b).Point) (coefficient : Int) :
    (∃! coords : ↥(orbitCoordinates p generator),
        compute p a (pointCoordinates p offset) coords.val coefficient = .ok (pointCoordinates p target)) ↔
      target - offset ∈ AddSubgroup.zmultiples (coefficient • generator) ∧
        Int.gcd (addOrderOf generator : Int) coefficient = 1 := by
  classical
  letI := pointFinite p a b
  constructor
  · rintro ⟨coords, equal, unique⟩
    have count : Nat.card {coords : ↥(orbitCoordinates p generator) //
        compute p a (pointCoordinates p offset) coords.val coefficient = .ok (pointCoordinates p target)} = 1 :=
      Nat.card_eq_one_iff_exists.mpr ⟨⟨coords, equal⟩, fun other =>
        Subtype.ext (unique other.val other.property)⟩
    rw [computed_fiber_card] at count
    by_cases member : target - offset ∈ AddSubgroup.zmultiples (coefficient • generator)
    · exact ⟨member, by simpa only [ite_eq_left member] using count⟩
    · simp only [ite_eq_right member, Nat.zero_ne_one] at count
  · rintro ⟨member, unit⟩
    have count : Nat.card {coords : ↥(orbitCoordinates p generator) //
        compute p a (pointCoordinates p offset) coords.val coefficient = .ok (pointCoordinates p target)} = 1 := by
      rw [computed_fiber_card, ite_eq_left member, unit]
    obtain ⟨coords, unique⟩ := Nat.card_eq_one_iff_exists.mp count
    exact ⟨coords.val, coords.property, fun other equal => congrArg Subtype.val (unique ⟨other, equal⟩)⟩

theorem unit_scale_excludes_infinity {a b : ZMod p} (generator : (curve a b).Point)
    (coefficient : Int) (nonidentity : generator ≠ 0)
    (unit : Int.gcd (addOrderOf generator : Int) coefficient = 1) :
    CanonicalScalarArithmetic.signed p a (pointCoordinates p generator) coefficient ≠ .ok none := by
  letI := pointFinite p a b
  intro equal
  rw [CanonicalScalarArithmetic.signed_exact, Except.ok.injEq] at equal
  have scaledZero : coefficient • generator = 0 :=
    (point_coordinates_injective p a b) equal
  exact SignedCyclicPointFibers.unit_scale_nonidentity generator coefficient nonidentity unit scaledZero

def counted (a : ZMod p) (offset point : Raw Nat) (coefficient : Int) :
    Except Unit (Raw Nat × (Nat × Nat)) :=
  let base := match coefficient with
    | .ofNat _ => point
    | .negSucc _ => negateCoordinates p point
  (CanonicalScalarArithmetic.countedNatural p a base coefficient.natAbs).bind fun scaled =>
    (addCoordinates p a offset scaled.1).map fun result => (result, scaled.2.1, scaled.2.2 + 1)

theorem counted_budget (a b : ZMod p) (offset point : (curve a b).Point) (coefficient : Int) :
    ∃ additions ≤ 2 * coefficient.natAbs.size + 1,
      counted p a (pointCoordinates p offset) (pointCoordinates p point) coefficient =
        .ok (pointCoordinates p (offset + coefficient • point), coefficient.natAbs.size, additions) := by
  cases coefficient with
  | ofNat n =>
      obtain ⟨calls, bound, exactValue⟩ := CanonicalScalarArithmetic.counted_budget p a b point n
      refine ⟨calls + 1, Nat.add_le_add_right bound 1, ?_⟩
      simp only [counted, Int.natAbs_ofNat, exactValue, Except.bind, add_coordinates_group,
        Except.map, Int.ofNat_eq_natCast, natCast_zsmul]
  | negSucc n =>
      obtain ⟨calls, bound, exactValue⟩ := CanonicalScalarArithmetic.counted_budget p a b (-point) (n + 1)
      refine ⟨calls + 1, Nat.add_le_add_right bound 1, ?_⟩
      simp only [counted, Int.natAbs_negSucc, point_coordinates_negate, exactValue, Except.bind,
        add_coordinates_group, Except.map, negSucc_zsmul, neg_nsmul]

end Cryptopals.AffineCoordinateFibers
