import Mathlib.Data.Nat.Sqrt
import Std

/-! X-only negation symmetry holds within each group order. Twist queries use
    a different order and can distinguish the two base-subgroup signs. -/
namespace Cryptopals.MontgomeryTwist

def sameSignClass (order left right : Nat) : Prop :=
  right = left ∨ right = order - left

def sameSignClassMod (order left right : Nat) : Prop :=
  left % order = right % order ∨
    left % order = (order - right % order) % order

theorem xonly_query_preserves_sign_within_group
    (Point : Type) (neg : Point → Point) (xcoord : Point → Nat)
    (xNeg : ∀ point, xcoord (neg point) = xcoord point)
    (scale : Nat → Point → Point) (order secret : Nat) (point : Point)
    (scaleNeg : scale (order - secret) point = neg (scale secret point)) :
    xcoord (scale (order - secret) point) = xcoord (scale secret point) := by
  rw [scaleNeg, xNeg]

theorem sign_class_symmetric (order left right : Nat)
    (bounded : left ≤ order) (related : sameSignClass order left right) :
    sameSignClass order right left := by
  rcases related with rfl | rfl
  · exact Or.inl rfl
  · right
    omega

theorem published_twist_order_relation :
    233970423115425145498902418297807005944 +
      233970423115425145549737651362517029924 =
      2 * 233970423115425145524320034830162017933 + 2 := by decide

theorem published_field_has_128_bits :
    2 ^ 127 ≤ 233970423115425145524320034830162017933 ∧
      233970423115425145524320034830162017933 < 2 ^ 128 := by
  decide

theorem published_scalar_bounds_fit_ladder :
    29246302889428143187362802287225875743 < 2 ^ 128 ∧
      233970423115425145549737651362517029924 < 2 ^ 128 ∧
      21483256643308447154063720556140949517 <
        29246302889428143187362802287225875743 := by
  decide

theorem published_attack_modulus_factors :
    11 * 107 * 197 * 1621 * 105143 * 405373 * 2323367 =
      37220200115549684379403037 := by
  decide

theorem published_bsgs_maximum_interval :
    (29246302889428143187362802287225875743 - 1) /
      37220200115549684379403037 = 785764257006 := by
  decide

theorem published_bsgs_maximum_width :
    Nat.sqrt 785764257006 + 1 = 886434 := by
  have exactRoot : 886433 = Nat.sqrt 785764257006 := by
    apply Nat.eq_sqrt.mpr
    constructor <;> decide
  omega

/-- The optimized kangaroo is an optional first pass. Both hosts now stop its
    wild walk after four tame walks and then use complete bounded BSGS. -/
theorem published_kangaroo_step_budget :
    let tameSteps := ((1 <<< 23) - 1) / 23
    tameSteps = 364722 ∧ 4 * tameSteps = 1458888 := by
  decide

theorem published_bsgs_width_bound (residue : Nat) :
    Nat.sqrt ((29246302889428143187362802287225875743 - 1 - residue) /
      37220200115549684379403037) + 1 ≤ 886434 := by
  have upperBound :
      (29246302889428143187362802287225875743 - 1 - residue) /
        37220200115549684379403037 ≤
      (29246302889428143187362802287225875743 - 1) /
        37220200115549684379403037 :=
    Nat.div_le_div_right (Nat.sub_le _ _)
  have rootBound := Nat.sqrt_le_sqrt upperBound
  rw [published_bsgs_maximum_interval] at rootBound
  have maxWidth := published_bsgs_maximum_width
  omega

theorem published_bsgs_width_fits_int32 (residue : Nat) :
    Nat.sqrt ((29246302889428143187362802287225875743 - 1 - residue) /
      37220200115549684379403037) + 1 < 2 ^ 31 := by
  have bound := published_bsgs_width_bound residue
  omega

theorem published_base_signs_distinguished_by_twist :
    let baseOrder := 29246302889428143187362802287225875743
    let secret := 21483256643308447154063720556140949517
    let twistFactor := 37220200115549684379403037
    secret % twistFactor ≠ (baseOrder - secret) % twistFactor ∧
      secret % twistFactor ≠
        (twistFactor - (baseOrder - secret) % twistFactor) % twistFactor := by
  decide

theorem twist_residue_selects_base_sign (baseOrder twistOrder secret candidate : Nat)
    (baseClass : sameSignClass baseOrder secret candidate)
    (twistClass : sameSignClassMod twistOrder secret candidate)
    (differentDirect : secret % twistOrder ≠ (baseOrder - secret) % twistOrder)
    (differentNegated : secret % twistOrder ≠
      (twistOrder - (baseOrder - secret) % twistOrder) % twistOrder) :
    candidate = secret := by
  rcases baseClass with same | opposite
  · exact same
  · rw [opposite] at twistClass
    rcases twistClass with direct | negated
    · exact (differentDirect direct).elim
    · exact (differentNegated negated).elim

theorem published_twist_resolves_base_sign (candidate : Nat) :
    let baseOrder := 29246302889428143187362802287225875743
    let secret := 21483256643308447154063720556140949517
    let twistFactor := 37220200115549684379403037
    sameSignClass baseOrder secret candidate →
      sameSignClassMod twistFactor secret candidate → candidate = secret := by
  dsimp
  intro baseClass twistClass
  exact twist_residue_selects_base_sign _ _ _ candidate baseClass twistClass
    published_base_signs_distinguished_by_twist.1
    published_base_signs_distinguished_by_twist.2

def run : IO Unit := IO.println "60: per-group sign symmetry and cross-group distinction proved"
end Cryptopals.MontgomeryTwist
