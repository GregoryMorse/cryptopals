import CommonFailure47
import CommonFailure48
import PaddingFactorRecovery48
import Mathlib.Data.Nat.Totient
import Mathlib.Basic.Real.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity

/-!
Compare failure probabilities on fixed uniform populations, perturbed
input laws and unrestricted distributions. The numerical estimates use
the existing finite counts. No independence of repeated attempts is assumed.
-/

set_option autoImplicit false

namespace Cryptopals.CommonFailureLaws

open FiniteCommonFailure

variable {α β : Type*}

noncomputable def target : ℝ := 1 / 2 ^ 128

/-- Used only for subsets of a nonempty population. -/
noncomputable def reference (population event : Finset α) : ℝ :=
  (event.card : ℝ) / population.card

/-- The first alternative follows from the indicated total variation bound.
The second holds for any mixture retaining at least 1 / 2^r of the old law.
No independence between the input and auxiliary randomness is required. -/
def Nearby (population : Finset α) (mass : Finset α → ℝ) (k r : ℕ) : Prop :=
  (∀ a ⊆ population, reference population a - mass a ≤ 1 / 2 ^ k - target) ∨
  (∀ a ⊆ population, reference population a ≤ 2 ^ r * mass a)

/-- The only assumption about the final output is containment of the common
event in whole failure. A different experiment needs its own containment proof. -/
def Obstruction (population : Finset α) (fails : α → β → Prop) (k r : ℕ) : Prop :=
  ∀ (mass : Finset α → ℝ) (wholeFailure : ℝ),
    mass (common population fails) ≤ wholeFailure →
    Nearby population mass k r → target < wholeFailure

theorem transfer {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (split : k + r = 128)
    (lower : population.card < (common population fails).card * 2 ^ k) :
    Obstruction population fails k r := by
  let event := common population fails
  have inside : event ⊆ population := fun _ hx => (mem_common.mp hx).1
  have size : 0 < population.card := by
    by_contra! h
    have zero := Nat.eq_zero_of_le_zero ((Finset.card_le_card inside).trans h)
    change population.card < event.card * 2 ^ k at lower
    rw [zero, zero_mul] at lower
    exact Nat.not_lt_zero _ lower
  have rate : (1 : ℝ) / 2 ^ k < reference population event := by
    have pos : (0 : ℝ) < population.card := by exact_mod_cast size
    rw [reference, div_lt_div_iff₀ (by positivity) pos, one_mul]
    exact_mod_cast lower
  intro mass whole contains nearby
  change mass event ≤ whole at contains
  rcases nearby with close | retained
  · have bound := close event inside
    linarith only [rate, bound, contains]
  · have bound := retained event inside
    have scale : (2 : ℝ) ^ r * target = 1 / 2 ^ k := by
      rw [target, ← split, pow_add, mul_one_div, div_eq_div_iff (by positivity) (by positivity),
        one_mul, mul_comm]
    have strict := lt_of_lt_of_le rate bound
    rw [← scale] at strict
    exact lt_of_lt_of_le (lt_of_mul_lt_mul_left strict (by positivity)) contains

/-- A target-meeting law must have a witness event with a strictly larger
probability change than the available margin. -/
theorem variation_gap {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (barrier : Obstruction population fails k r)
    {mass : Finset α → ℝ} {wholeFailure : ℝ}
    (contains : mass (common population fails) ≤ wholeFailure)
    (goal : wholeFailure ≤ target) :
    ∃ a ⊆ population, 1 / 2 ^ k - target < reference population a - mass a := by
  by_contra! h
  exact (not_lt_of_ge goal) (barrier mass wholeFailure contains (Or.inl h))

/-- In a mixture, the contribution of the reference component alone is a
lower bound on every event's new probability. This limits its weight. -/
theorem mixture_weight_lt {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (barrier : Obstruction population fails k r)
    {mass : Finset α → ℝ} {wholeFailure weight : ℝ}
    (component : ∀ a ⊆ population, weight * reference population a ≤ mass a)
    (contains : mass (common population fails) ≤ wholeFailure)
    (goal : wholeFailure ≤ target) :
    weight < 1 / 2 ^ r := by
  by_contra! h
  apply (not_lt_of_ge goal) (barrier mass wholeFailure contains (Or.inr ?_))
  intro a ha
  have pos : 0 ≤ reference population a := by unfold reference; positivity
  have scaled := (mul_le_mul_of_nonneg_right h pos).trans (component a ha)
  rw [one_div, inv_mul_le_iff₀ (by positivity : 0 < (2 : ℝ) ^ r)] at scaled
  exact scaled

theorem challenge47 :
    Obstruction Finset.univ CommonFailure47.fails 88 40 :=
  transfer rfl CommonFailure47.simultaneous

open PaddingBlindingUnitGap48 in
theorem challenge48 (p q b cap : ℕ)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ 34 ≤ b) (budget : cap < 2 ^ 31)
    (population : Finset ℕ) (includes : units (p * q) ⊆ population)
    (bounded : population ⊆ Finset.range (p * q)) :
    Obstruction population (CommonFailure48.fails (p * q) b cap) 51 77 :=
  transfer rfl (CommonFailure48.simultaneous p q b cap 31 hp hq lp lq
    wide bytes large budget population includes bounded)

section PartialOutcomes

variable [DecidableEq α] {population knownBad knownGood : Finset α}

/-- In a single fixed population, the only supplied evidence here is a set
of certified failures and a disjoint set of certified successes. -/
def Compatible (population knownBad knownGood outcome : Finset α) : Prop :=
  knownBad ⊆ outcome ∧ outcome ⊆ population \ knownGood

/-- Both endpoints are attainable by some completion of the partial data.
This is a statement about what the supplied evidence implies, not about
which completion an actual deterministic program realizes. -/
theorem sharp_count_interval (inside : knownGood ⊆ population)
    (consistent : knownBad ⊆ population \ knownGood) (lo hi : ℕ) :
    (∀ outcome, Compatible population knownBad knownGood outcome →
      lo ≤ outcome.card ∧ outcome.card ≤ hi) ↔
    lo ≤ knownBad.card ∧ population.card - knownGood.card ≤ hi := by
  rw [← Finset.card_sdiff_of_subset inside]
  constructor
  · intro h
    exact ⟨(h knownBad ⟨Finset.Subset.refl _, consistent⟩).1,
      (h _ ⟨consistent, Finset.Subset.refl _⟩).2⟩
  · rintro ⟨hlo, hhi⟩ outcome ⟨lower, upper⟩
    exact ⟨hlo.trans (Finset.card_le_card lower), (Finset.card_le_card upper).trans hhi⟩

/-- Exact criterion for an upper bound of 1 / scale under the uniform law,
with rounding handled by natural-number division. -/
theorem exact_coverage_threshold (inside : knownGood ⊆ population)
    (consistent : knownBad ⊆ population \ knownGood) (scale : ℕ) (pos : 0 < scale) :
    (∀ outcome, Compatible population knownBad knownGood outcome →
      outcome.card * scale ≤ population.card) ↔
    population.card - population.card / scale ≤ knownGood.card := by
  have interval := sharp_count_interval inside consistent 0 (population.card / scale)
  simp only [Nat.zero_le, true_and] at interval
  calc
    _ ↔ (∀ outcome, Compatible population knownBad knownGood outcome →
        outcome.card ≤ population.card / scale) := by
          simp only [Nat.le_div_iff_mul_le pos]
    _ ↔ population.card - knownGood.card ≤ population.card / scale := interval
    _ ↔ _ := by simp only [Nat.sub_le_iff_le_add, Nat.add_comm]

/-- One certified success cannot force a small failure fraction from these
data alone, even if it belongs to exactly the required population. -/
theorem one_success_insufficient (inside : knownGood ⊆ population)
    (consistent : knownBad ⊆ population \ knownGood)
    (many : 2 ≤ population.card) (few : knownGood.card ≤ 1)
    (scale : ℕ) (strict : 3 ≤ scale) :
    ∃ outcome, Compatible population knownBad knownGood outcome ∧
      population.card < outcome.card * scale := by
  refine ⟨population \ knownGood, ⟨consistent, Finset.Subset.refl _⟩, ?_⟩
  rw [Finset.card_sdiff_of_subset inside]
  exact lt_of_lt_of_le (by omega : population.card < (population.card - knownGood.card) * 3)
    (Nat.mul_le_mul_left _ strict)

end PartialOutcomes

/- The existing default-cap lower bound already excludes a proposed 64-bit
upper bound on the same population whenever whole failure contains the event. -/
open PaddingBlindingUnitGap48 in
theorem default48_excludes_64 (p q b : ℕ)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b) (large : 2 ^ 24 ≤ b)
    (population : Finset ℕ) (includes : units (p * q) ⊆ population)
    (bounded : population ⊆ Finset.range (p * q))
    (whole : Finset ℕ)
    (contains : common population (CommonFailure48.fails (p * q) b 2000000) ⊆ whole) :
    population.card < whole.card * 2 ^ 41 ∧ ¬ whole.card * 2 ^ 64 ≤ population.card := by
  have lower := CommonFailure48.simultaneous p q b 2000000 21 hp hq lp lq
    wide bytes large (by decide) population includes bounded
  have floor : population.card < whole.card * 2 ^ 41 :=
    lt_of_lt_of_le lower (Nat.mul_le_mul_right _ (Finset.card_le_card contains))
  exact ⟨floor, not_le_of_gt (lt_of_lt_of_le floor (Nat.mul_le_mul_left _ (by decide)))⟩

/-! Distinguish a fixed uniform law from the worst case over all laws.
The same event is evaluated throughout. No additional policy is introduced. -/

/-- Every value in this set is a failure probability for the same finite
population and event. Only the nonnegative weights are allowed to vary. -/
def possibleMasses (population event : Finset α) : Set ℝ :=
  {p | ∃ w : α → ℝ, (∀ x, 0 ≤ w x) ∧
    (∑ x ∈ population, w x) = 1 ∧ p = ∑ x ∈ event, w x}

/-- The bound 1 is attained, even when there are also successful inputs.
This statement concerns all laws, not the fixed uniform distribution. -/
theorem worst_case_one {population event : Finset α}
    (inside : event ⊆ population) (occurs : event.Nonempty) :
    IsGreatest (possibleMasses population event) 1 := by
  classical
  constructor
  · obtain ⟨x, hx⟩ := occurs
    refine ⟨fun y => if y = x then 1 else 0, ?_, ?_, ?_⟩
    · intro y
      by_cases h : y = x <;> simp [h]
    · simp [inside hx]
    · simp [hx]
  · rintro p ⟨w, hw, total, rfl⟩
    exact (Finset.sum_le_sum_of_subset_of_nonneg inside
      (fun x _ _ => hw x)).trans_eq total

/-- One success in precisely this population rules out universal failure.
The earlier sharp-count theorem shows why this need not imply rarity. -/
theorem matched_success_ceiling {population event : Finset α} {x : α}
    (inside : event ⊆ population) (member : x ∈ population) (success : x ∉ event) :
    event.card ≤ population.card - 1 := by
  have lt := Finset.card_lt_card (show event ⊂ population from
    ⟨inside, fun reverse => success (reverse member)⟩)
  omega

open PaddingInitialRotation47

/-! Bounds from an existing success class. All counting below is on
    canonical integers. We keep the original population denominator. -/

namespace ByteCount

/-- A zero byte at place w means the residue belongs to [0,w).
    A displacement between w and 255w separates two such intervals. -/
private theorem separated (x y w d : ℕ)
    (hx : x % (w * 256) < w) (hy : y % (w * 256) < w)
    (lo : w ≤ d) (hi : d ≤ 255 * w)
    (eq : x ≡ y + d [MOD w * 256]) : False := by
  change x % _ = (y + d) % _ at eq
  rw [← Nat.mod_add_mod, Nat.mod_eq_of_lt (show y % (w * 256) + d < w * 256 by omega)] at eq
  omega

/-- A positive or negative step can certify the same separation. -/
private theorem distinct_shift (r c w s d k : ℕ)
    (step : r * s % (w * 256) = d ∨ (r * s + d) % (w * 256) = 0)
    (lo : w ≤ d) (hi : (k-1) * d ≤ 255 * w)
    (x y i j : ℕ) (hx : (c + r * x) % (w * 256) < w)
    (hy : (c + r * y) % (w * 256) < w) (lt : i < j) (hj : j < k)
    (eq : x + i * s = y + j * s) : False := by
  have move : c + r * x = c + r * y + r * s * (j-i) := by
    have e : x = y + s * (j-i) := by
      rw [Nat.mul_sub, Nat.mul_comm s j, Nat.mul_comm s i]
      have := Nat.mul_le_mul_right s lt.le
      omega
    rw [e, Nat.mul_add, Nat.mul_assoc r, Nat.add_assoc]
  have low := lo.trans (Nat.le_mul_of_pos_left d (show 0 < j-i by omega))
  have high := (Nat.mul_le_mul_right d (show j-i ≤ k-1 by omega)).trans hi
  rw [Nat.mul_comm (j-i) d] at low high
  rcases step with forward | backward
  · have shift : r * s ≡ d [MOD w * 256] := by
      unfold Nat.ModEq
      rw [← forward, Nat.mod_mod]
    exact separated _ _ _ _ hx hy low high (by
      rw [move]
      exact (shift.mul_right _).add_left _)
  · have shift : r * s + d ≡ 0 [MOD w * 256] := backward.trans (Nat.zero_mod _).symm
    apply separated _ _ _ _ hy hx low high
    rw [move, Nat.add_assoc, ← Nat.add_mul]
    simpa using ((shift.mul_right (j-i)).add_left (c + r * y)).symm

/-- Pack k disjoint translates of the bad indices into a slightly
    longer interval. The added length accounts for both boundary effects. -/
private theorem pack (r c w s d k m : ℕ) (hk : 0 < k)
    (step : r * s % (w * 256) = d ∨ (r * s + d) % (w * 256) = 0)
    (lo : w ≤ d) (hi : (k-1) * d ≤ 255 * w) :
    ((Finset.range m).filter fun a => (c + r * a) % (w * 256) < w).card ≤
      (m + (k-1) * s) / k := by
  let bad := (Finset.range m).filter fun a => (c + r * a) % (w * 256) < w
  have cnt : (bad ×ˢ Finset.range k).card ≤ (Finset.range (m + (k-1)*s)).card := by
    apply Finset.card_le_card_of_injOn (fun a : ℕ × ℕ => a.1 + a.2 * s)
    · rintro ⟨x,i⟩ h
      obtain ⟨hx,hi'⟩ := Finset.mem_product.mp h
      have xm := Finset.mem_range.mp (Finset.mem_filter.mp hx).1
      have ik := Finset.mem_range.mp hi'
      exact Finset.mem_range.mpr (Nat.add_lt_add_of_lt_of_le xm
        (Nat.mul_le_mul_right s (show i ≤ k-1 by omega)))
    · rintro ⟨x,i⟩ hx ⟨y,j⟩ hy e
      simp only [Finset.mem_coe, Finset.mem_product, bad, Finset.mem_filter, Finset.mem_range] at hx hy
      change x + i * s = y + j * s at e
      rcases lt_trichotomy i j with ij | rfl | ji
      · exact (distinct_shift r c w s d k step lo hi x y i j hx.1.2 hy.1.2 ij hy.2 e).elim
      · rw [Nat.add_right_cancel e]
      · exact (distinct_shift r c w s d k step lo hi y x j i hy.1.2 hx.1.2 ji hx.2 e.symm).elim
  rw [Finset.card_product, Finset.card_range, Finset.card_range] at cnt
  exact (Nat.le_div_iff_mul_le hk).mpr cnt

/-- For low places invert the final byte, for intermediate places use the
    size of the remainder of -r modulo 2^126, and for high places use r.
    The finite checks below certify the separation at every place. -/
private def stride (r i : ℕ) : ℕ :=
  let w := 256 ^ i
  if i < 6 then w * (if r % 256 = 199 then 247 else 177)
  else if i < 16 then 4 * ((w - 1) / (4 * (2^126 - r % 2^126)) + 1)
  else (w - 1) / r + 1

private def gap (r i : ℕ) : ℕ :=
  let t := 256 ^ i * 256
  let z := r * stride r i % t
  min z (t - z)

private def copies (r i : ℕ) := 255 * 256 ^ i / gap r i + 1

private def cost (r i : ℕ) : ℕ :=
  (256 ^ 28 / r + (copies r i - 1) * stride r i) / copies r i

private def total (r : ℕ) : ℕ → ℕ
  | 0 => 0
  | i+1 => total r i + cost r i

private def certified (r i : ℕ) : Prop :=
  (r * stride r i % (256 ^ i * 256) = gap r i ∨
    (r * stride r i + gap r i) % (256 ^ i * 256) = 0) ∧
  256 ^ i ≤ gap r i ∧ (copies r i - 1) * gap r i ≤ 255 * 256 ^ i

private instance (r i : ℕ) : Decidable (certified r i) := by
  unfold certified
  infer_instance

set_option maxHeartbeats 1000000 in
private theorem certify : ∀ i : Fin 28, certified p i.val ∧ certified q i.val := by
  decide +kernel

/-- Count indices with no zero byte using the union bound. -/
private theorem count (r c : ℕ) (verified : ∀ i : Fin 28, certified r i.val) :
    256 ^ 28 / r - total r 28 ≤
    ((Finset.range (256 ^ 28 / r)).filter fun a => ∀ i : Fin 28,
      256 ^ i.val ≤ (c + r * a) % (256 ^ i.val * 256)).card := by
  let bad (i : ℕ) := (Finset.range (256 ^ 28 / r)).filter fun a =>
    (c + r * a) % (256 ^ i * 256) < 256 ^ i
  have add (l : ℕ) : ∑ i ∈ Finset.range l, cost r i = total r l := by
    induction l with
    | zero => simp [total]
    | succ i ih => rw [Finset.sum_range_succ, ih, total]
  have bound : ((Finset.range 28).biUnion bad).card ≤ total r 28 := by
    refine Finset.card_biUnion_le.trans ?_
    rw [← add]
    apply Finset.sum_le_sum
    intro i hi
    obtain ⟨step, lo, high⟩ := verified ⟨i, Finset.mem_range.mp hi⟩
    exact pack r c _ _ _ (copies r i) _ (Nat.succ_pos _) step lo high
  refine le_trans (Nat.sub_le_sub_left bound _) ?_
  have subset : (Finset.range 28).biUnion bad ⊆ Finset.range (256 ^ 28 / r) := by
    intro a ha
    obtain ⟨_,_,hm⟩ := Finset.mem_biUnion.mp ha
    exact (Finset.mem_filter.mp hm).1
  have card := Finset.card_sdiff_add_card_eq_card subset
  rw [Finset.card_range] at card
  refine le_trans (Nat.sub_le_iff_le_add.mpr card.ge) (Finset.card_le_card ?_)
  intro a ha
  obtain ⟨inRange,good⟩ := Finset.mem_sdiff.mp ha
  refine Finset.mem_filter.mpr ⟨inRange,fun i => le_of_not_gt fun h => ?_⟩
  exact good (Finset.mem_biUnion.mpr
    ⟨i.val,Finset.mem_range.mpr i.isLt,Finset.mem_filter.mpr ⟨inRange,h⟩⟩)

private theorem combined :
    163349757635100134273912116164 ≤
      (256^28 / p - total p 28) + (256^28 / q - total q 28) := by
  decide +kernel

private theorem digits_exist (k z : ℕ) (good : ∀ i < k, 0 < z / 256^i % 256) :
    ∃ w : Bytes k, digits k w = z % 256^k := by
  induction k generalizing z with
  | zero => exact ⟨fun i => Fin.elim0 i, by rw [digits, pow_zero, Nat.mod_one]⟩
  | succ k ih =>
    have low := good 0 (Nat.succ_pos k)
    simp only [pow_zero, Nat.div_one] at low
    obtain ⟨w, hw⟩ := ih (z / 256) (by
      intro i hi
      rw [Nat.div_div_eq_div_mul, ← pow_succ']
      exact good (i+1) (Nat.succ_lt_succ hi))
    refine ⟨Fin.cases ⟨z % 256 - 1, by omega⟩ w, ?_⟩
    simp only [digits, Fin.cases_zero, Fin.cases_succ, hw, pow_succ' 256 k]
    have div := Nat.mod_mul_right_div_self z 256 (256^k)
    have rem := Nat.mod_mul_right_mod z 256 (256^k)
    omega

/-- Split the same 28 bytes at the two boundaries used in Sample. -/
private theorem sample_exists (a : Fin 256) (z : ℕ) (size : z < 256^28)
    (ok : ∀ i : Fin 28, 256^i.val ≤ z % (256^i.val * 256)) :
    ∃ w : Sample, block a w = (2 * 256^28 + z) * 65536 + a.val := by
  have good (i : ℕ) (hi : i < 28) : 0 < z / 256^i % 256 := by
    rw [← Nat.mod_mul_right_div_self]
    exact Nat.div_pos (ok ⟨i,hi⟩) (by positivity)
  have last := good 0 (by decide)
  simp only [pow_zero, Nat.div_one] at last
  obtain ⟨mid,hm⟩ := digits_exist 16 (z / 256) (by
    intro i hi
    rw [Nat.div_div_eq_div_mul, ← pow_succ']
    exact good (i+1) (by omega))
  obtain ⟨top,ht⟩ := digits_exist 11 (z / 256^17) (by
    intro i hi
    rw [Nat.div_div_eq_div_mul, ← pow_add]
    exact good (17+i) (by omega))
  refine ⟨(top, mid, ⟨z % 256 - 1, by omega⟩), ?_⟩
  dsimp only [block]
  rw [ht,hm]
  omega

private theorem residue_exists (r x : ℕ) (large : 1 < r) (coprime : Nat.Coprime 65536 r) :
    ∃ c < r, r ∣ x + 65536 * c := by
  obtain ⟨u,_,inv⟩ := Nat.exists_mul_mod_eq_one_of_coprime coprime large
  let t := r - x % r
  have one : 65536 * u ≡ 1 [MOD r] := inv.trans (Nat.mod_eq_of_lt large).symm
  have e : x + 65536 * (u * t % r) ≡ x + t [MOD r] := by
    apply Nat.ModEq.add_left
    apply ((Nat.mod_modEq _ _).mul_left 65536).trans
    rw [← Nat.mul_assoc]
    simpa using one.mul_right t
  refine ⟨_,Nat.mod_lt _ (by omega), (e.dvd_iff (dvd_refl _)).mpr ?_⟩
  have hm := Nat.mod_lt x (show 0 < r by omega)
  have hd := Nat.mod_add_div x r
  exact ⟨x/r + 1, by rw [Nat.mul_add, Nat.mul_one]; unfold t; omega⟩

/-- Keep membership abstract while reasoning about the large function space. -/
@[irreducible] def selected {α : Type} [Fintype α] (f : α → Prop) [DecidablePred f] :=
  Finset.univ.filter f

private theorem selected_iff {α : Type} [Fintype α] {f : α → Prop} [DecidablePred f] {a : α} :
    a ∈ selected f ↔ f a := by
  simp only [selected, Finset.mem_filter, Finset.mem_univ, true_and]

private def divisible (a : Fin 256) (r : ℕ) : Finset Sample :=
  selected fun w => r ∣ block a w

private theorem counted (a : Fin 256) (r : ℕ) (large : 1 < r)
    (coprime : Nat.Coprime 65536 r) (cert : ∀ i : Fin 28, certified r i.val) :
    256^28 / r - total r 28 ≤ (divisible a r).card := by
  let x := 2 * 256^28 * 65536 + a.val
  obtain ⟨c, hc, div⟩ := residue_exists r x large coprime
  let kept := (Finset.range (256^28 / r)).filter fun j =>
    ∀ i : Fin 28, 256 ^ i.val ≤ (c + r * j) % (256 ^ i.val * 256)
  have exists_sample (j : ℕ) (hj : j ∈ kept) :
      ∃ w : Sample, block a w = (2 * 256^28 + (c + r * j)) * 65536 + a.val := by
    obtain ⟨hr, hg⟩ := Finset.mem_filter.mp hj
    have le := Nat.mul_le_mul_left r (Nat.succ_le_of_lt (Finset.mem_range.mp hr))
    rw [Nat.mul_succ] at le
    have := Nat.mul_div_le (256^28) r
    exact sample_exists a _ (by omega) hg
  choose f hf using exists_sample
  let g : ↥kept → ↥(divisible a r) := fun j => ⟨f j.val j.property, by
    unfold divisible
    rw [selected_iff]
    rw [hf]
    rw [show (2 * 256^28 + (c + r * j.val)) * 65536 + a.val =
        (x + 65536 * c) + r * j.val * 65536 by unfold x; omega]
    exact Nat.dvd_add div (dvd_mul_of_dvd_left (dvd_mul_right r j.val) 65536)⟩
  refine (count r c cert).trans (Finset.card_le_card_of_injective (f:=g) ?_)
  intro i j eq
  have same := congrArg (fun w : ↥(divisible a r) => block a w.val) eq
  change block a (f i.val i.property) = block a (f j.val j.property) at same
  rw [hf,hf] at same
  exact Subtype.ext (Nat.eq_of_mul_eq_mul_left (show 0 < r by omega) (by omega))

private theorem inside (a : Fin 256) (w : Sample) :
    0 < block a w ∧ block a w < p * q := by
  have := digits_lt 11 w.1
  have := digits_lt 16 w.2.1
  unfold block p q
  omega

/-- Count a guaranteed class for *every* fixed payload on the same modulus
    used in the lower bound. No change of key or input law is involved. -/
theorem nonunit_count47 (a : Fin 256) :
    163349757635100134273912116164 ≤
      (ByteCount.selected fun w : Sample => ¬ Nat.Coprime (block a w) n).card := by
  have disjoint : Disjoint (divisible a p) (divisible a q) := by
    refine Finset.disjoint_left.mpr fun w hp hq => ?_
    have cop : Nat.Coprime p q := by decide
    unfold divisible at hp hq
    rw [selected_iff] at hp hq
    have div := cop.mul_dvd_of_dvd_of_dvd hp hq
    exact (Nat.not_le.mpr (inside a w).2) (Nat.le_of_dvd (inside a w).1 div)
  have both := Nat.add_le_add (counted a p (by decide) (by decide) fun i => (certify i).1)
    (counted a q (by decide) (by decide) fun i => (certify i).2)
  rw [← Finset.card_union_of_disjoint disjoint] at both
  refine combined.trans (both.trans (Finset.card_le_card ?_))
  intro w hw
  rw [selected_iff]
  rw [n, Nat.coprime_mul_iff_right]
  rintro ⟨hp,hq⟩
  rw [Finset.mem_union] at hw
  rcases hw with h | h
  · unfold divisible at h
    rw [selected_iff] at h
    exact (PaddingRotationPrimes47.primeP.dvd_iff_not_coprime.mp h) hp.symm
  · unfold divisible at h
    rw [selected_iff] at h
    exact (PaddingRotationPrimes47.primeQ.dvd_iff_not_coprime.mp h) hq.symm

end ByteCount

open PaddingFactorRecovery48 ModularArithmetic

/-- The probability statements count only the positive nonunits already
    covered by the existing correctness theorem. A whole failure event
    must respect correct returns on that class. -/
def RespectsClass (n e x : ℕ) (failed : Prop) : Prop :=
  0 < x → ¬Nat.Coprime x n →
  recoverFromFactor (powMod x e n) e n = x → ¬failed

theorem uniform47_ceiling (a : Fin 256) (whole : Finset Sample)
    (respects : ∀ w, RespectsClass n 3 (block a w) (w ∈ whole)) :
    whole.card + 163349757635100134273912116164 ≤ 255^28 := by
  let good := ByteCount.selected fun w : Sample => ¬ Nat.Coprime (block a w) n
  have disjoint : Disjoint whole good := by
    refine Finset.disjoint_left.mpr fun w h hw => ?_
    obtain ⟨pos, small⟩ := ByteCount.inside a w
    unfold good at hw
    rw [ByteCount.selected_iff] at hw
    have hu := hw
    exact respects w pos hu (nonunit_factor_recovers _ _ p q
      PaddingRotationPrimes47.primeP PaddingRotationPrimes47.primeQ
      (by decide) (by decide) pos small hu (by decide) (by decide)) h
  have card := Finset.card_le_card (Finset.subset_univ (whole ∪ good))
  rw [Finset.card_union_of_disjoint disjoint] at card
  have size : (Finset.univ : Finset Sample).card = 255^28 := by
    simp only [Finset.card_univ, Sample, Bytes, Fintype.card_prod,
      Fintype.card_fun, Fintype.card_fin]
    decide
  exact (Nat.add_le_add_left (ByteCount.nonunit_count47 a) whole.card).trans (card.trans_eq size)

/-- Zero is charged as a possible failure on the all-residue law.
    The second inequality removes it from the population. -/
theorem uniform48_ceiling (p q e : ℕ) (hp : p.Prime) (hq : q.Prime)
    (distinct : p ≠ q) (he : 0 < e) (period : 1 < (p-1) * (q-1))
    (cop : Nat.gcd e ((p-1) * (q-1)) = 1)
    (whole : Finset ℕ) (bounded : whole ⊆ Finset.range (p*q))
    (respects : ∀ x, RespectsClass (p*q) e x (x ∈ whole)) :
    whole.card ≤ (p-1) * (q-1) + 1 ∧
    (whole.erase 0).card ≤ (p-1) * (q-1) := by
  have subset : whole.erase 0 ⊆
      (Finset.range (p*q)).filter (fun x => Nat.Coprime (p*q) x) := by
    intro x hx
    obtain ⟨nz,h⟩ := Finset.mem_erase.mp hx
    have pos := Nat.pos_of_ne_zero nz
    refine Finset.mem_filter.mpr ⟨bounded h, Nat.Coprime.symm (of_not_not fun hu => ?_)⟩
    exact respects x pos hu (nonunit_factor_recovers x e p q hp hq distinct he pos
      (Finset.mem_range.mp (bounded h)) hu period cop) h
  have bound := Finset.card_le_card subset
  rw [← Nat.totient_eq_card_coprime,
    Nat.totient_mul ((Nat.coprime_primes hp hq).mpr distinct),
    Nat.totient_prime hp, Nat.totient_prime hq] at bound
  refine ⟨?_,bound⟩
  by_cases zero : 0 ∈ whole
  · have := Finset.card_erase_add_one zero
    omega
  · rw [Finset.erase_eq_of_notMem zero] at bound
    omega

namespace OctetCount

private abbrev Index := Fin 8 × Bytes 16 × Fin 255

/-- At the high end of the range the lowest of the eleven leading
    bytes has eight admissible values. Leave all seventeen others free. -/
private def place (i : Index) : Sample :=
  (Fin.cases ⟨247 + i.1.val, by omega⟩ (fun _ => 254), i.2)

private theorem injective : Function.Injective place := by
  intro i j h
  have high := congrArg (fun w : Sample => (w.1 0).val) h
  simp only [place, Fin.cases_zero] at high
  exact Prod.ext (Fin.ext (Nat.add_left_cancel high)) (congrArg (fun w : Sample => w.2) h)

private theorem in_band (i : Index) (a : Fin 256) :
    3 * 2^240 - 2^155 ≤ block a (place i) ∧ block a (place i) < 3 * 2^240 := by
  have top : digits 10 (fun _ => 254) = 256^10 - 1 := by decide +kernel
  have headBytes : digits 11 (place i).1 = 256^11 - 8 + i.1.val := by
    rw [digits]
    simp only [place, Fin.cases_zero, Fin.cases_succ, top]
    omega
  have m := digits_lt 16 i.2.1
  unfold block
  rw [headBytes]
  dsimp only [place]
  omega

private theorem digits_unique (k : ℕ) : Function.Injective (digits k) := by
  induction k with
  | zero => intro v w _; funext i; exact Fin.elim0 i
  | succ k ih =>
    intro v w h
    rw [digits, digits] at h
    have head : v 0 = w 0 := Fin.ext (by omega)
    have tail : (fun i : Fin k => v i.succ) = (fun i => w i.succ) := ih (by omega)
    funext i
    exact Fin.cases head (fun j => congrFun tail j) i

private theorem block_unique (a a' : Fin 256) (v w : Sample) (h : block a v = block a' w) :
    v = w := by
  have hv := digits_lt 16 v.2.1
  have hw := digits_lt 16 w.2.1
  unfold block at h
  exact Prod.ext (digits_unique 11 (by omega))
    (Prod.ext (digits_unique 16 (by omega)) (Fin.ext (by omega)))

private noncomputable def multiples (r : ℕ) : Finset Index := by
  classical
  exact ByteCount.selected (fun i : Index => ∃ a : Fin 256, r ∣ block a (place i))

private theorem mem_multiples (r : ℕ) (i : Index) :
    i ∈ multiples r ↔ ∃ a : Fin 256, r ∣ block a (place i) := by
  unfold multiples
  rw [ByteCount.selected_iff]

/-- Count a padding string at most once even when the payload can vary.
    Counting all multiples in the interval deliberately overcounts them. -/
private theorem multiples_upper (r : ℕ) (pos : 0 < r) :
    (multiples r).card ≤ (3 * 2^240 - 1) / r - (3 * 2^240 - 2^155 - 1) / r := by
  have witness (i : ↥(multiples r)) : ∃ t, ∃ a : Fin 256, block a (place i.val) = t * r := by
    obtain ⟨a,t,h⟩ := (mem_multiples _ _).mp i.property
    exact ⟨t,a,h.trans (Nat.mul_comm _ _)⟩
  choose t a ha using witness
  let L := (3 * 2^240 - 2^155 - 1) / r
  let H := (3 * 2^240 - 1) / r
  let f : ↥(multiples r) → ↥(Finset.Ico (L+1) (H+1)) := fun i => ⟨t i, by
    have h := in_band i.val (a i)
    rw [ha] at h
    exact Finset.mem_Ico.mpr ⟨(Nat.div_lt_iff_lt_mul pos).mpr (by omega),
      Nat.lt_succ_iff.mpr ((Nat.le_div_iff_mul_le pos).mpr (by omega))⟩⟩
  have count : (multiples r).card ≤ (Finset.Ico (L+1) (H+1)).card := by
    apply Finset.card_le_card_of_injective (f:=f)
    intro i j h
    have eq : t i = t j := congrArg Subtype.val h
    exact Subtype.ext (injective (block_unique (a i) (a j) _ _ (by rw [ha,ha,eq])))
  rw [Nat.card_Ico, Nat.add_sub_add_right] at count
  exact count

private theorem map_complement {α β : Type} [Fintype α] [DecidableEq α]
    (f : α → β) (inj : Function.Injective f) (s : Finset α) (t : Finset β)
    (included : ∀ i, i ∉ s → f i ∈ t) : (Finset.univ \ s).card ≤ t.card :=
  Finset.card_le_card_of_injOn f (fun i hi => included i (Finset.mem_sdiff.mp hi).2) inj.injOn

private theorem mem_full {α γ : Type} [Fintype α] {fails : α → γ → Prop} (x : α) :
    x ∈ common Finset.univ fails ↔ ∀ a, fails x a := by
  rw [mem_common]
  exact and_iff_right (Finset.mem_univ _)

theorem band_count47 :
    652038221802760114738222295233153983700301 ≤ (FiniteCommonFailure.common Finset.univ CommonFailure47.fails).card := by
  have pe : (multiples p).card ≤ 134217728 :=
    (multiples_upper p (by decide)).trans (by decide)
  have qe : (multiples q).card ≤ 178956971 :=
    (multiples_upper q (by decide)).trans (by decide)
  let excluded := multiples p ∪ multiples q
  have exc : excluded.card ≤ 134217728 + 178956971 :=
    (Finset.card_union_le _ _).trans (Nat.add_le_add pe qe)
  have total : (Finset.univ : Finset Index).card = 8 * 255 ^ 17 := by
    simp only [Finset.card_univ, Index, Bytes, Fintype.card_prod,
      Fintype.card_fun, Fintype.card_fin]
    decide
  have lower := Finset.le_card_sdiff excluded (Finset.univ : Finset Index)
  rw [total] at lower
  refine le_trans (show 652038221802760114738222295233153983700301 ≤
    ((Finset.univ : Finset Index) \ excluded).card by omega) ?_
  apply map_complement place injective
  intro i kept
  rw [mem_full]
  intro setting
  unfold CommonFailure47.fails
  apply entry_then_missing _ _ (Nat.le_of_lt_succ setting.2.isLt)
  · rw [n, Nat.coprime_mul_iff_right]
    unfold excluded at kept
    rw [Finset.mem_union] at kept
    constructor
    · exact (of_not_not fun h => kept (Or.inl ((mem_multiples _ _).mpr
        ⟨setting.1, PaddingRotationPrimes47.primeP.dvd_iff_not_coprime.mpr
          (fun cop => h cop.symm)⟩)))
    · exact (of_not_not fun h => kept (Or.inr ((mem_multiples _ _).mpr
        ⟨setting.1, PaddingRotationPrimes47.primeQ.dvd_iff_not_coprime.mpr
          (fun cop => h cop.symm)⟩)))
  · have := in_band i setting.1
    unfold b
    omega

end OctetCount

/-- Worst case over all laws, and integer bounds for the uniform law.
    The upper bound uses the separate positive-nonunit correctness premise. -/
theorem uniform47_and_worst_case (whole : Finset Sample)
    (contains : common Finset.univ CommonFailure47.fails ⊆ whole) :
    (Finset.univ : Finset Sample).card = 255^28 ∧
    652038221802760114738222295233153983700301 ≤ whole.card ∧
    IsGreatest (possibleMasses Finset.univ whole) 1 ∧
    (∀ a : Fin 256, (∀ w, RespectsClass n 3 (block a w) (w ∈ whole)) →
      whole.card + 163349757635100134273912116164 ≤ 255^28) := by
  have size : (Finset.univ : Finset Sample).card = 255^28 := by
    simp only [Finset.card_univ, Sample, Bytes, Fintype.card_prod,
      Fintype.card_fun, Fintype.card_fin]
    decide
  have floor := OctetCount.band_count47.trans (Finset.card_le_card contains)
  have nonempty := Finset.card_pos.mp (lt_of_lt_of_le (by decide) floor)
  exact ⟨size, floor, worst_case_one (Finset.subset_univ whole) nonempty,
    fun a => uniform47_ceiling a whole⟩

namespace SmallCount
open PaddingBlindingUnitGap48

private def multiples (u d : ℕ) := (Finset.Icc 1 u).filter fun m => d ∣ m

private theorem multiples_upper (u d : ℕ) (pos : 0 < d) :
    (multiples u d).card ≤ u/d := by
  have bound : (multiples u d).card ≤ (Finset.Icc 1 (u/d)).card := by
    apply Finset.card_le_card_of_injOn (fun m => m / d)
    · intro m hm
      obtain ⟨h, div⟩ := Finset.mem_filter.mp hm
      obtain ⟨lo,hi⟩ := Finset.mem_Icc.mp h
      exact Finset.mem_Icc.mpr
        ⟨Nat.div_pos (Nat.le_of_dvd lo div) pos, Nat.div_le_div_right hi⟩
    · intro m hm n hn h
      have prod := congrArg (· * d) (show m / d = n / d from h)
      rwa [Nat.div_mul_cancel (Finset.mem_filter.mp hm).2,
        Nat.div_mul_cancel (Finset.mem_filter.mp hn).2] at prod
  simpa only [Nat.card_Icc, Nat.add_sub_cancel] using bound

/-- Count all coprime integers in the already proved interval, charging
    at most the two counts of multiples. The bound also holds when p=q. -/
private theorem lower (p q b u : ℕ) (hp : p.Prime) (hq : q.Prime)
    (lp : 3 ≤ p) (lq : 3 ≤ q) (wide : 3 * b ≤ p*q) (small : 6000001 * u < 2*b) :
    u - u/p - u/q ≤ (exhausted (p*q) b 2000000).card := by
  let skipped := multiples u p ∪ multiples u q
  have upper : skipped.card ≤ u/p + u/q := (Finset.card_union_le _ _).trans
    (Nat.add_le_add (multiples_upper u p hp.pos) (multiples_upper u q hq.pos))
  have count := Finset.le_card_sdiff skipped (Finset.Icc 1 u)
  rw [Nat.card_Icc] at count
  refine le_trans (show u - u/p - u/q ≤ (Finset.Icc 1 u \ skipped).card by omega)
    (Finset.card_le_card ?_)
  intro x hx
  obtain ⟨within,outside⟩ := Finset.mem_sdiff.mp hx
  have xmax := (Finset.mem_Icc.mp within).2
  have unit : Nat.Coprime x (p*q) := by
    rw [Nat.coprime_mul_iff_right, Nat.coprime_comm (n:=x) (m:=p), Nat.coprime_comm (n:=x) (m:=q)]
    exact ⟨of_not_not fun h => outside (Finset.mem_union.mpr (Or.inl
      (Finset.mem_filter.mpr ⟨within,hp.dvd_iff_not_coprime.mpr h⟩))),
      of_not_not fun h => outside (Finset.mem_union.mpr (Or.inr
      (Finset.mem_filter.mpr ⟨within,hq.dvd_iff_not_coprime.mpr h⟩)))⟩
  have canonical : x < p*q := by omega
  have entry : inWindow (p*q) b x 1 = false := by
    simp [inWindow, Nat.mod_eq_of_lt canonical, Nat.not_le.mpr (show x < 2*b by omega)]
  exact Finset.mem_filter.mpr
    ⟨Finset.mem_filter.mpr ⟨Finset.mem_range.mpr canonical, unit⟩, entry,
      (small_input_exhausts p q b x 2000000 hp hq lp lq (by omega)).1⟩

private theorem lost (p q u : ℕ) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (big : 3 * 2^72 ≤ p*q) : u/p + u/q ≤ u/3 + u/2^60 := by
  by_cases a : 6 ≤ p
  · by_cases c : 6 ≤ q
    · have h := Nat.div_le_div_left (a:=u) a (by decide)
      have k := Nat.div_le_div_left (a:=u) c (by decide)
      omega
    · have z : 2^60 ≤ p := by
        by_contra ht
        have := Nat.mul_le_mul (show p ≤ 2^60 by omega) (show q ≤ 6 by omega)
        omega
      exact (Nat.add_le_add (Nat.div_le_div_left z (by decide))
        (Nat.div_le_div_left lq (by decide))).trans_eq (Nat.add_comm _ _)
  · have z : 2^60 ≤ q := by
      by_contra ht
      have := Nat.mul_le_mul (show p ≤ 6 by omega) (show q ≤ 2^60 by omega)
      omega
    exact Nat.add_le_add (Nat.div_le_div_left lp (by decide)) (Nat.div_le_div_left z (by decide))

/-- Includes units, all positive representatives and all representatives.
    The two strict bounds use the population size before any rounding. -/
theorem uniform48_and_worst_case (p q b : ℕ) (hp : p.Prime) (hq : q.Prime)
    (lp : 3 ≤ p) (lq : 3 ≤ q) (wide : 3 * b ≤ p*q) (bytes : p*q < 65536*b)
    (large : 2^72 ≤ b) (population : Finset ℕ) (includes : units (p*q) ⊆ population)
    (bounded : population ⊆ Finset.range (p*q)) (whole : Finset ℕ) (inside : whole ⊆ population)
    (contains : FiniteCommonFailure.common population
      (CommonFailure48.fails (p*q) b 2000000) ⊆ whole) :
    let u := (2*b-1) / 6000001
    u - u/p - u/q ≤ whole.card ∧
    IsGreatest (possibleMasses population whole) 1 ∧
    population.card < whole.card * 294912049153 ∧
    (2^40 ≤ p → 2^40 ≤ q → population.card < whole.card * 196608032769) := by
  let u := (2*b-1) / 6000001
  rw [CommonFailure48.exact_common _ _ _ _ includes] at contains
  have cnt := (lower p q b u hp hq lp lq wide (by unfold u; omega)).trans
    (Finset.card_le_card contains)
  have size := Finset.card_le_card bounded
  rw [Finset.card_range] at size
  have loss := lost p q u lp lq (by omega)
  have strict : population.card < whole.card * 294912049153 := by
    unfold u at *
    omega
  have nonempty : whole.Nonempty := Finset.card_pos.mp (by omega)
  refine ⟨cnt, worst_case_one inside nonempty, strict, fun a c => ?_⟩
  clear strict loss nonempty
  have h := Nat.div_le_div_left (a:=u) a (by decide)
  have k := Nat.div_le_div_left (a:=u) c (by decide)
  unfold u at *
  omega

end SmallCount

#print axioms transfer
#print axioms variation_gap
#print axioms mixture_weight_lt
#print axioms challenge47
#print axioms challenge48
#print axioms sharp_count_interval
#print axioms exact_coverage_threshold
#print axioms one_success_insufficient
#print axioms default48_excludes_64
#print axioms worst_case_one
#print axioms matched_success_ceiling
#print axioms ByteCount.nonunit_count47
#print axioms uniform47_ceiling
#print axioms uniform48_ceiling
#print axioms OctetCount.band_count47
#print axioms uniform47_and_worst_case
#print axioms SmallCount.uniform48_and_worst_case

end Cryptopals.CommonFailureLaws
