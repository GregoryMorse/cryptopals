import Std

/-! The short-Weierstrass addition law omits b, enabling invalid curves. -/
namespace Cryptopals.InvalidCurve

def rhs (p a b x : Int) : Int := (x*x*x + a*x + b) % p
def doublingNumerator (p a _b x : Int) : Int := (3*x*x + a) % p

theorem doubling_independent_of_b (p a b₁ b₂ x : Int) :
    doublingNumerator p a b₁ x = doublingNumerator p a b₂ x := rfl

theorem rhs_difference_is_b_difference (p a b₁ b₂ x : Int) :
    (rhs p a b₁ x - rhs p a b₂ x) % p = (b₁ - b₂) % p := by
  simp only [rhs, Int.emod_sub_emod, Int.sub_emod_emod]
  congr 1
  let common : Int := x*x*x + a*x
  change common + b₁ - (common + b₂) = b₁ - b₂
  omega

theorem ecdh_scalar_agreement (alice bob : Nat) : alice * bob = bob * alice :=
  Nat.mul_comm _ _

theorem published_curve_order_factorization :
    8 * 29246302889428143187362802287225875743 =
      233970423115425145498902418297807005944 := by decide

def pointCount (p a b : Nat) : Nat :=
  1 + ((List.range p).map fun x =>
    ((List.range p).filter fun y =>
      y * y % p == (x * x * x + a * x + b) % p).length).sum

theorem small_curve_point_count : pointCount 11 2 1 = 16 := by decide

def onCurve (p a b x y : Int) : Prop :=
    0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p ∧
      (y*y - (x*x*x + a*x + b)) % p = 0

/-! A small, transparent Jacobian checker for the concrete order witnesses.
    Its arithmetic is evaluated by the Lean kernel; the group-law refinement
    of these formulas remains a separate theorem obligation. -/
structure Jacobian where
  x : Int
  y : Int
  z : Int

def fieldMod (p value : Int) : Int := value % p

def jacobianDouble (p a : Int) (point : Jacobian) : Jacobian := Id.run do
  if point.z = 0 || point.y = 0 then return ⟨0, 1, 0⟩
  let xx := fieldMod p (point.x * point.x)
  let yy := fieldMod p (point.y * point.y)
  let yyyy := fieldMod p (yy * yy)
  let s := fieldMod p (4 * point.x * yy)
  let zz := fieldMod p (point.z * point.z)
  let m := fieldMod p (3 * xx + a * fieldMod p (zz * zz))
  let x := fieldMod p (m * m - 2 * s)
  return ⟨x, fieldMod p (m * (s - x) - 8 * yyyy),
    fieldMod p (2 * point.y * point.z)⟩

def jacobianAddFixed (p a fixedX fixedY : Int) (point : Jacobian) : Jacobian := Id.run do
  if point.z = 0 then return ⟨fixedX, fixedY, 1⟩
  let zz := fieldMod p (point.z * point.z)
  let u := fieldMod p (fixedX * zz)
  let s := fieldMod p (fixedY * point.z * zz)
  let h := fieldMod p (u - point.x)
  let r := fieldMod p (s - point.y)
  if h = 0 then
    return if r = 0 then jacobianDouble p a point else ⟨0, 1, 0⟩
  let hh := fieldMod p (h * h)
  let hhh := fieldMod p (h * hh)
  let v := fieldMod p (point.x * hh)
  let x := fieldMod p (r * r - hhh - 2 * v)
  return ⟨x, fieldMod p (r * (v - x) - point.y * hhh),
    fieldMod p (point.z * h)⟩

def jacobianScale (p a fixedX fixedY : Int) (n : Nat) : Jacobian :=
  if n = 0 then ⟨0, 1, 0⟩
  else
    let doubled := jacobianDouble p a (jacobianScale p a fixedX fixedY (n / 2))
    if n % 2 = 1 then jacobianAddFixed p a fixedX fixedY doubled else doubled
termination_by n
decreasing_by omega

theorem published_witnesses_on_their_curves :
    onCurve 233970423115425145524320034830162017933 (-95051) 11279326
      2 2290407670937104548847698972459723812 ∧
    onCurve 233970423115425145524320034830162017933 (-95051) 210
      2 78978088910034080760879634580986190534 ∧
    onCurve 233970423115425145524320034830162017933 (-95051) 504
      3 52160521802178376386336841615431862281 ∧
    onCurve 233970423115425145524320034830162017933 (-95051) 727
      2 25662824284872946646110201815755780535 := by
  unfold onCurve
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_base_witness_annihilated :
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 2290407670937104548847698972459723812
      233970423115425145498902418297807005944).z = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_b210_witness_annihilated :
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 78978088910034080760879634580986190534
      233970423115425145550826547352470124412).z = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_b504_witness_annihilated :
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      3 52160521802178376386336841615431862281
      233970423115425145544350131142039591210).z = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_b727_witness_annihilated :
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 25662824284872946646110201815755780535
      233970423115425145545378039958152057148).z = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_witnesses_retain_large_prime_components :
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 2290407670937104548847698972459723812 8).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 78978088910034080760879634580986190534
      5889549575839585087376790252).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 78978088910034080760879634580986190534
      2143801761115944294963009085476).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 78978088910034080760879634580986190534
      5157964399273057153740582159839292).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      3 52160521802178376386336841615431862281
      19810198762970).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 25662824284872946646110201815755780535
      352676800156367320844).z ≠ 0 ∧
    (jacobianScale 233970423115425145524320034830162017933 (-95051)
      2 25662824284872946646110201815755780535
      16955607153810069247436628738180452).z ≠ 0 := by
  decide +kernel

theorem published_witness_bounds_exceed_hasse_width :
    233970423115425145498902418297807005944 > 61184367038049861064 ∧
    58492605778856286387706636838117531103 > 61184367038049861064 ∧
    116985211557712572772175065571019795605 > 61184367038049861064 ∧
    6323524949065544474199406485355461004 > 61184367038049861064 := by
  decide

theorem selected_prime_components_span_hasse_interval :
    29246302889428143187362802287225875743 > 61184367038049861064 ∧
    39726369581 * 109138087 * 45361 > 61184367038049861064 ∧
    11810604523200031240395593 > 61184367038049861064 ∧
    663413139201923717 * 13799 > 61184367038049861064 := by
  decide

theorem hasse_interval_crt_unique
    (modulus bound : Nat) (hwide : 2 * bound < modulus)
    (left right : Int)
    (hleftLo : -(bound : Int) ≤ left) (hleftHi : left ≤ bound)
    (hrightLo : -(bound : Int) ≤ right) (hrightHi : right ≤ bound)
    (hresidue : left % modulus = right % modulus) : left = right := by
  have hzero : (left - right) % (modulus : Int) = 0 :=
    Int.emod_eq_emod_iff_emod_sub_eq_zero.mp hresidue
  have hhi : left - right < (modulus : Int) := by omega
  have hlo : -(modulus : Int) < left - right := by omega
  by_cases hnonneg : 0 ≤ left - right
  · have hself : (left - right) % (modulus : Int) = left - right :=
      Int.emod_eq_of_lt hnonneg hhi
    rw [hself] at hzero
    omega
  · have hpos : 0 ≤ left - right + (modulus : Int) := by omega
    have hsmall : left - right + (modulus : Int) < modulus := by omega
    have hself : (left - right + modulus) % (modulus : Int) =
        left - right + modulus := Int.emod_eq_of_lt hpos hsmall
    rw [Int.add_emod_right, hzero] at hself
    omega

/-- A point order wider than the Hasse interval admits at most one curve order. -/
theorem order_unique_from_large_point
    (lower upper pointOrder proposed actual : Nat)
    (hwidth : upper - lower < pointOrder)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ actual) (hactualHi : actual ≤ upper)
    (hproposedDiv : pointOrder ∣ proposed) (hactualDiv : pointOrder ∣ actual) :
    proposed = actual := by
  by_cases heq : proposed = actual
  · exact heq
  by_cases hlt : proposed < actual
  · have hpos : 0 < actual - proposed := by omega
    have hdiv : pointOrder ∣ actual - proposed := Nat.dvd_sub hactualDiv hproposedDiv
    have hle : pointOrder ≤ actual - proposed := Nat.le_of_dvd hpos hdiv
    omega
  · have hpos : 0 < proposed - actual := by omega
    have hdiv : pointOrder ∣ proposed - actual := Nat.dvd_sub hproposedDiv hactualDiv
    have hle : pointOrder ≤ proposed - actual := Nat.le_of_dvd hpos hdiv
    omega

private def hasseLower : Nat := 233970423115425145493727851311137087403
private def hasseUpper : Nat := 233970423115425145554912218349186948465

/-- Concrete 128-bit order certificates. The kernel checks the corresponding
    Jacobian scalar arithmetic above; interpreting it as group multiplication,
    factor primality, and Hasse's bound remain explicit proof obligations. -/
theorem published_base_order_forced (actual : Nat)
    (hlo : hasseLower ≤ actual) (hhi : actual ≤ hasseUpper)
    (hpoint : 233970423115425145498902418297807005944 ∣ actual) :
    actual = 233970423115425145498902418297807005944 := by
  exact (order_unique_from_large_point hasseLower hasseUpper
    233970423115425145498902418297807005944
    233970423115425145498902418297807005944 actual
    (by decide) (by decide) (by decide) hlo hhi (by decide) hpoint).symm

theorem published_b210_order_forced (actual : Nat)
    (hlo : hasseLower ≤ actual) (hhi : actual ≤ hasseUpper)
    (hpoint : 58492605778856286387706636838117531103 ∣ actual) :
    actual = 233970423115425145550826547352470124412 := by
  exact (order_unique_from_large_point hasseLower hasseUpper
    58492605778856286387706636838117531103
    233970423115425145550826547352470124412 actual
    (by decide) (by decide) (by decide) hlo hhi (by decide) hpoint).symm

theorem published_b504_order_forced (actual : Nat)
    (hlo : hasseLower ≤ actual) (hhi : actual ≤ hasseUpper)
    (hpoint : 116985211557712572772175065571019795605 ∣ actual) :
    actual = 233970423115425145544350131142039591210 := by
  exact (order_unique_from_large_point hasseLower hasseUpper
    116985211557712572772175065571019795605
    233970423115425145544350131142039591210 actual
    (by decide) (by decide) (by decide) hlo hhi (by decide) hpoint).symm

theorem published_b727_order_forced (actual : Nat)
    (hlo : hasseLower ≤ actual) (hhi : actual ≤ hasseUpper)
    (hpoint : 6323524949065544474199406485355461004 ∣ actual) :
    actual = 233970423115425145545378039958152057148 := by
  exact (order_unique_from_large_point hasseLower hasseUpper
    6323524949065544474199406485355461004
    233970423115425145545378039958152057148 actual
    (by decide) (by decide) (by decide) hlo hhi (by decide) hpoint).symm

def run : IO Unit := IO.println "59: small point count and Hasse/CRT uniqueness proved"
end Cryptopals.InvalidCurve
