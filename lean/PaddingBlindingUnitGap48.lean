import ThreeUnitGap
import Mathlib.Data.Finset.Card
import Mathlib.Data.Finset.Range

set_option autoImplicit false

namespace Cryptopals.PaddingBlindingUnitGap48

/-- In a two-prime RSA modulus with both primes at least three, the initial
    blinding scan cannot skip three consecutive nonunits without a query. -/
theorem three_consecutive_have_unit
    (p q start : Nat) (primeP : p.Prime) (primeQ : q.Prime)
    (largeP : 3 ≤ p) (largeQ : 3 ≤ q) :
    Nat.Coprime start (p * q) ∨
      Nat.Coprime (start + 1) (p * q) ∨
      Nat.Coprime (start + 2) (p * q) :=
  ThreeUnitGap.three_spaced_have_unit p q start 1 (by decide)
    primeP primeQ largeP largeQ

/-- The first unit in the block under the two odd primes hypothesis. -/
def nextUnit (n start : Nat) : Nat :=
  if Nat.Coprime start n then start
  else if Nat.Coprime (start + 1) n then start + 1 else start + 2

theorem nextUnit_spec (p q start : Nat) (hp : p.Prime) (hq : q.Prime)
    (lp : 3 ≤ p) (lq : 3 ≤ q) :
    let u := nextUnit (p * q) start
    start ≤ u ∧ u ≤ start + 2 ∧ Nat.Coprime u (p * q) ∧
      ∀ k, start ≤ k → k < u → ¬Nat.Coprime k (p * q) := by
  have hit := three_consecutive_have_unit p q start hp hq lp lq
  dsimp only [nextUnit]
  split
  · exact ⟨le_rfl, by omega, by assumption, by omega⟩
  · split
    · refine ⟨by omega, by omega, by assumption, ?_⟩
      intro k left right
      rwa [show k = start by omega]
    · refine ⟨by omega, by omega, by tauto, ?_⟩
      intro k left right
      rcases (show k = start ∨ k = start + 1 by omega) with rfl | eq
      · assumption
      · rwa [eq]

structure Report where
  answer : Option Nat
  calls : Nat
  checks : Nat

/-- Semantics of the consecutive loop. The check for a unit is performed
    before the budget test, even when the next call will be refused. -/
inductive Consecutive (n : Nat) (accept : Nat → Bool) : Nat → Nat → Report → Prop
  | refused {s} (unit : Nat.Coprime s n) :
      Consecutive n accept s 0 ⟨none, 0, 1⟩
  | hit {s fuel} (unit : Nat.Coprime s n) (yes : accept s = true) :
      Consecutive n accept s (fuel + 1) ⟨some s, 1, 1⟩
  | miss {s fuel r} (unit : Nat.Coprime s n) (no : accept s = false)
      (tail : Consecutive n accept (s + 1) fuel r) :
      Consecutive n accept s (fuel + 1) ⟨r.answer, r.calls + 1, r.checks + 1⟩
  | skip {s fuel r} (bad : ¬Nat.Coprime s n)
      (tail : Consecutive n accept (s + 1) fuel r) :
      Consecutive n accept s fuel ⟨r.answer, r.calls, r.checks + 1⟩

/-- Group the consecutive checks by the next unit. Each recursive call
    consumes exactly one query slot. -/
def scan (n : Nat) (accept : Nat → Bool) : Nat → Nat → Report
  | s, 0 => ⟨none, 0, nextUnit n s - s + 1⟩
  | s, fuel + 1 =>
    let u := nextUnit n s
    if accept u then ⟨some u, 1, u - s + 1⟩
    else
      let r := scan n accept (u + 1) fuel
      ⟨r.answer, r.calls + 1, r.checks + (u - s + 1)⟩

private theorem prepend_skips (n : Nat) (accept : Nat → Bool)
    (fuel s u : Nat) (r : Report) (le : s ≤ u)
    (empty : ∀ k, s ≤ k → k < u → ¬Nat.Coprime k n)
    (rest : Consecutive n accept u fuel r) :
    Consecutive n accept s fuel ⟨r.answer, r.calls, r.checks + (u - s)⟩ := by
  by_cases eq : s = u
  · subst s
    simpa using rest
  · have lt : s < u := by omega
    have later := prepend_skips n accept fuel (s + 1) u r (by omega)
      (fun k a b => empty k (by omega) b) rest
    have step := Consecutive.skip (empty s le_rfl lt) later
    simpa only [show r.checks + (u - s) = r.checks + (u - (s + 1)) + 1 by omega]
      using step
termination_by u - s

theorem scan_consecutive (p q : Nat) (hp : p.Prime) (hq : q.Prime)
    (lp : 3 ≤ p) (lq : 3 ≤ q) (accept : Nat → Bool) (s fuel : Nat) :
    Consecutive (p * q) accept s fuel (scan (p * q) accept s fuel) := by
  induction fuel generalizing s with
  | zero =>
    obtain ⟨le, _, unit, empty⟩ := nextUnit_spec p q s hp hq lp lq
    have result := prepend_skips (p * q) accept 0 s _ _ le empty (.refused unit)
    simpa only [scan, Nat.add_comm 1] using result
  | succ fuel ih =>
    obtain ⟨le, _, unit, empty⟩ := nextUnit_spec p q s hp hq lp lq
    cases eq : accept (nextUnit (p * q) s) with
    | true =>
      have result := prepend_skips (p * q) accept (fuel + 1) s _ _ le empty
        (.hit unit eq)
      simpa only [scan, eq, ↓reduceIte, Nat.add_comm 1] using result
    | false =>
      have result := prepend_skips (p * q) accept (fuel + 1) s _ _ le empty
        (.miss unit eq (ih _))
      simpa only [scan, eq, Bool.false_eq_true, ↓reduceIte, Nat.add_assoc,
        Nat.add_comm 1] using result

theorem scan_resources (p q : Nat) (hp : p.Prime) (hq : q.Prime)
    (lp : 3 ≤ p) (lq : 3 ≤ q) (accept : Nat → Bool) (s fuel : Nat) :
    let r := scan (p * q) accept s fuel
    r.calls ≤ fuel ∧
      (r.answer = none → r.calls = fuel ∧ r.checks ≤ 3 * (fuel + 1)) ∧
      (∀ u, r.answer = some u → u + 1 = s + r.checks ∧ r.checks ≤ 3 * r.calls) := by
  induction fuel generalizing s with
  | zero =>
    have bounds := nextUnit_spec p q s hp hq lp lq
    dsimp only [scan]
    exact ⟨le_rfl, fun _ => ⟨rfl, by omega⟩, fun _ h => by cases h⟩
  | succ fuel ih =>
    obtain ⟨le, hi, _, _⟩ := nextUnit_spec p q s hp hq lp lq
    dsimp only [scan]
    split
    · dsimp only
      refine ⟨by omega, fun h => (by cases h), fun u h => ?_⟩
      have eq := Option.some.inj h
      omega
    · dsimp only
      obtain ⟨cap, absent, present⟩ := ih (nextUnit (p * q) s + 1)
      refine ⟨by omega, fun h => ?_, fun u h => ?_⟩
      · have result := absent h
        omega
      · have result := present u h
        omega

theorem Consecutive.unique {n s fuel : Nat} {accept : Nat → Bool} {r r' : Report}
    (run : Consecutive n accept s fuel r)
    (other : Consecutive n accept s fuel r') : r = r' := by
  induction run generalizing r' with
  | refused => cases other <;> first | rfl | contradiction
  | hit => cases other <;> first | rfl | contradiction | grind
  | miss _ _ _ ih =>
    cases other with
    | miss _ _ tail => rw [ih tail]
    | hit => grind
    | skip => contradiction
  | skip _ _ ih =>
    cases other with
    | skip _ tail => rw [ih tail]
    | _ => contradiction

theorem Consecutive.sound {n s fuel : Nat} {accept : Nat → Bool} {r : Report}
    (run : Consecutive n accept s fuel r) (u : Nat) (ans : r.answer = some u) :
    Nat.Coprime u n ∧ accept u = true := by
  induction run with
  | refused => cases ans
  | hit unit yes =>
    cases ans
    exact ⟨unit, yes⟩
  | miss _ _ _ ih => exact ih ans
  | skip _ _ ih => exact ih ans

/-- Membership in the half-open interval of residues [2b, 3b). -/
def inWindow (n b m s : Nat) : Bool :=
  decide (2 * b ≤ m * s % n ∧ m * s % n < 3 * b)

/-- The starting value is two. With Q calls allowed the last queried
    position is at most 3Q + 1, even after skipping nonunits. -/
theorem small_input_exhausts (p q b m fuel : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (small : m * (3 * fuel + 1) < 2 * b) :
    let r := scan (p * q) (inWindow (p * q) b m) 2 fuel
    r.answer = none ∧ r.calls = fuel ∧ r.checks ≤ 3 * (fuel + 1) := by
  let accept := inWindow (p * q) b m
  let r := scan (p * q) accept 2 fuel
  obtain ⟨cap, absent, present⟩ := scan_resources p q hp hq lp lq accept 2 fuel
  suffices h : r.answer = none from ⟨h, absent h⟩
  cases h : r.answer with
  | none => rfl
  | some u =>
    have bounds := present u h
    have hit := ((scan_consecutive p q hp hq lp lq accept 2 fuel).sound u h).2
    have low := (of_decide_eq_true hit).1
    have scaled := Nat.mul_le_mul_left m (show u ≤ 3 * fuel + 1 by omega)
    have reduced := Nat.mod_le (m * u) (p * q)
    omega

/-- Canonical units. The source of randomness here is the input only. -/
def units (n : Nat) : Finset Nat :=
  (Finset.range n).filter (fun m => Nat.Coprime m n)

/-- Count only inputs already outside the window. No call at one is
    charged. All of the budget is available for the scan starting at two. -/
def exhausted (n b fuel : Nat) : Finset Nat :=
  (units n).filter (fun m => inWindow n b m 1 = false ∧
    (scan n (inWindow n b m) 2 fuel).answer = none)

/-- Take one unit in each disjoint triple in the small-input range. -/
theorem exhausted_card_lower (p q b fuel blocks : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q)
    (small : 3 * blocks * (3 * fuel + 1) < 2 * b) :
    blocks ≤ (exhausted (p * q) b fuel).card := by
  let f := fun i => nextUnit (p * q) (3 * i + 1)
  have bounds (i : Nat) : 3 * i + 1 ≤ f i ∧ f i ≤ 3 * i + 3 ∧
      Nat.Coprime (f i) (p * q) := by
    obtain ⟨lo, hi, unit, _⟩ := nextUnit_spec p q (3 * i + 1) hp hq lp lq
    exact ⟨lo, hi, unit⟩
  have injective : Function.Injective f := by
    intro i j eq
    have a := bounds i
    have c := bounds j
    omega
  have included : (Finset.range blocks).image f ⊆ exhausted (p * q) b fuel := by
    intro m hm
    obtain ⟨i, hi, rfl⟩ := Finset.mem_image.mp hm
    have lt := Finset.mem_range.mp hi
    obtain ⟨_, upper, unit⟩ := bounds i
    have short := lt_of_le_of_lt (Nat.mul_le_mul_right (3 * fuel + 1)
      (show f i ≤ 3 * blocks by omega)) small
    have below : f i < 2 * b := by
      have one := Nat.mul_le_mul_left (f i) (show 1 ≤ 3 * fuel + 1 by omega)
      rw [Nat.mul_one] at one
      omega
    have canonical : f i < p * q := by omega
    have entry : inWindow (p * q) b (f i) 1 = false := by
      simp [inWindow, Nat.mod_eq_of_lt canonical, Nat.not_le.mpr below]
    exact Finset.mem_filter.mpr
      ⟨Finset.mem_filter.mpr ⟨Finset.mem_range.mpr canonical, unit⟩, entry,
       (small_input_exhausts p q b (f i) fuel hp hq lp lq short).1⟩
  simpa only [Finset.card_image_of_injective _ injective, Finset.card_range]
    using Finset.card_le_card included

/-- For Q < 2^e queries, more than 2^-(e+20) of the canonical units
    exhaust the consecutive scan. The stronger comparison uses the whole
    modulus as the denominator, so it also applies to uniform residues. -/
theorem exhausted_fraction_lower (p q b fuel e : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ (e + 3) ≤ b) (budget : fuel < 2 ^ e) :
    p * q < (exhausted (p * q) b fuel).card * 2 ^ (e + 20) := by
  let d := 2 ^ (e + 3)
  let t := b / d
  have pos : 0 < d := Nat.pow_pos (by decide)
  have upper : t * d ≤ b := Nat.div_mul_le_self b d
  have lower : b < (t + 1) * d :=
    (Nat.div_lt_iff_lt_mul pos).mp (Nat.lt_succ_self t)
  have largeD : d ≤ b := large
  have nonzero : 1 ≤ t := (Nat.le_div_iff_mul_le pos).mpr (by simpa using largeD)
  have double : b < 2 * (t * d) := by
    rw [Nat.add_mul, Nat.one_mul] at lower
    have le := Nat.mul_le_mul_right d nonzero
    rw [Nat.one_mul] at le
    omega
  have short : 3 * t * (3 * fuel + 1) < 2 * b := by
    have tight : 3 * (3 * fuel + 1) < d + d := by
      unfold d
      rw [pow_add]
      omega
    have strict := Nat.mul_lt_mul_of_pos_left tight nonzero
    rw [Nat.mul_add t d d, ← Nat.mul_assoc t 3, Nat.mul_comm t 3] at strict
    omega
  have count := exhausted_card_lower p q b fuel t hp hq lp lq wide short
  calc
    p * q < 65536 * b := bytes
    _ < 65536 * (2 * (t * d)) := by omega
    _ = t * 2 ^ (e + 20) := by
      rw [show e + 20 = (e + 3) + 17 by omega, pow_add, ← Nat.mul_assoc t]
      change 65536 * (2 * (t * d)) = t * d * 131072
      omega
    _ ≤ _ := Nat.mul_le_mul_right _ count

/-- The first-stage failure event is included in whole-result failure
    whenever an exhausted scan produces no output. -/
theorem failure_fraction_lower (p q b fuel e : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ (e + 3) ≤ b) (budget : fuel < 2 ^ e)
    (output : Nat → Option Nat)
    (onExhaustion : ∀ m ∈ units (p * q), inWindow (p * q) b m 1 = false →
      (scan (p * q) (inWindow (p * q) b m) 2 fuel).answer = none → output m = none) :
    (units (p * q)).card <
      ((units (p * q)).filter (fun m => output m ≠ some m)).card * 2 ^ (e + 20) := by
  have inc : exhausted (p * q) b fuel ⊆
      (units (p * q)).filter (fun m => output m ≠ some m) := by
    intro m h
    obtain ⟨unit, entry, absent⟩ := Finset.mem_filter.mp h
    exact Finset.mem_filter.mpr ⟨unit, by rw [onExhaustion m unit entry absent]; simp⟩
  have cap : (units (p * q)).card ≤ p * q := by
    simpa only [units, Finset.card_range] using
      (Finset.card_filter_le (Finset.range (p * q)) (fun m => Nat.Coprime m (p * q)))
  exact lt_of_le_of_lt cap (lt_of_lt_of_le
    (exhausted_fraction_lower p q b fuel e hp hq lp lq wide bytes large budget)
    (Nat.mul_le_mul_right _ (Finset.card_le_card inc)))

theorem default_budget_obstruction (p q b : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b) (large : 2 ^ 72 ≤ b) :
    p * q < (exhausted (p * q) b 2000000).card * 2 ^ 41 :=
  exhausted_fraction_lower p q b 2000000 21 hp hq lp lq wide bytes
    (by omega) (by decide)

theorem int32_budget_obstruction (p q b fuel : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b) (large : 2 ^ 72 ≤ b)
    (budget : fuel < 2 ^ 31) :
    p * q < (exhausted (p * q) b fuel).card * 2 ^ 51 ∧
      ¬ (exhausted (p * q) b fuel).card * 2 ^ 128 ≤ p * q := by
  have lower := exhausted_fraction_lower p q b fuel 31 hp hq lp lq wide bytes
    (by omega) budget
  exact ⟨lower, by omega⟩

/-- Invert the family of lower bounds at the engineering target. Even with
    an unrestricted counter, the required budget grows beyond 2^108 - 1
    for window scales of at least 2^111. This is only a necessary condition. -/
theorem necessary_budget (p q b fuel : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b) (large : 2 ^ 111 ≤ b)
    (output : Nat → Option Nat)
    (onExhaustion : ∀ m ∈ units (p * q), inWindow (p * q) b m 1 = false →
      (scan (p * q) (inWindow (p * q) b m) 2 fuel).answer = none → output m = none)
    (target : ((units (p * q)).filter (fun m => output m ≠ some m)).card * 2 ^ 128 ≤
      (units (p * q)).card) : 2 ^ 108 ≤ fuel := by
  by_contra insufficient
  exact (Nat.not_lt.mpr target) (failure_fraction_lower p q b fuel 108
    hp hq lp lq wide bytes large (Nat.lt_of_not_ge insufficient) output onExhaustion)

end Cryptopals.PaddingBlindingUnitGap48
