import Mathlib.Data.Int.ModEq
import Mathlib.Tactic

/-! CRT accumulation and signed trace selection for the host Schoof counters. -/
namespace Cryptopals.SchoofTraceCRT

def centeredTrace (residue modulus bound : Nat) : Int :=
  if bound < residue then (residue : Int) - modulus else residue

/-- The exact arithmetic update in the Python and C# Schoof loops. -/
def crtStep (trace modulus ell residue inverse : Int) : Int :=
  (trace + modulus * (((residue - trace) * inverse) % ell)) % (modulus * ell)

theorem crtStep_canonical (trace modulus ell residue inverse : Int)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (ellPositive : 0 < ell) :
    0 ≤ crtStep trace modulus ell residue inverse ∧
      crtStep trace modulus ell residue inverse < modulus * ell := by
  have productPositive : 0 < modulus * ell := mul_pos (by omega) ellPositive
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ productPositive⟩

theorem crtStep_preserves_old (trace modulus ell residue inverse : Int)
    : crtStep trace modulus ell residue inverse % modulus = trace % modulus := by
  unfold crtStep
  simp [Int.add_emod, Int.mul_emod]

theorem crtStep_matches_new (trace modulus ell residue inverse : Int)
    (inverseCorrect : modulus * inverse ≡ 1 [ZMOD ell]) :
    crtStep trace modulus ell residue inverse % ell = residue % ell := by
  let q := ((residue - trace) * inverse) % ell
  have qCorrect : q ≡ (residue - trace) * inverse [ZMOD ell] :=
    Int.mod_modEq _ _
  have productCorrect : modulus * q ≡ residue - trace [ZMOD ell] := by
    calc
      modulus * q ≡ modulus * ((residue - trace) * inverse) [ZMOD ell] :=
        qCorrect.mul_left modulus
      _ = (residue - trace) * (modulus * inverse) := by ring
      _ ≡ (residue - trace) * 1 [ZMOD ell] := inverseCorrect.mul_left _
      _ = residue - trace := by ring
  have sumCorrect : trace + modulus * q ≡ residue [ZMOD ell] := by
    convert productCorrect.add_left trace using 1; ring
  have reductionCorrect :
      (trace + modulus * q) % (modulus * ell) ≡ trace + modulus * q [ZMOD ell] :=
    (Int.mod_modEq _ _).of_mul_left modulus
  exact (reductionCorrect.trans sumCorrect).eq

/-- A new correct prime residue extends a correct accumulated trace residue. -/
theorem crtStep_preserves_actual_trace (actual trace modulus ell residue inverse : Int)
    (coprime : modulus.natAbs.Coprime ell.natAbs)
    (oldCorrect : actual % modulus = trace % modulus)
    (newCorrect : actual % ell = residue % ell)
    (inverseCorrect : modulus * inverse ≡ 1 [ZMOD ell]) :
    actual % (modulus * ell) = crtStep trace modulus ell residue inverse := by
  have oldStep : crtStep trace modulus ell residue inverse % modulus =
      trace % modulus := crtStep_preserves_old _ _ _ _ _
  have newStep : crtStep trace modulus ell residue inverse % ell =
      residue % ell := crtStep_matches_new _ _ _ _ _ inverseCorrect
  have combined : actual ≡ crtStep trace modulus ell residue inverse
      [ZMOD modulus * ell] :=
    (Int.modEq_and_modEq_iff_modEq_mul coprime).mp
      ⟨by
        change actual % modulus =
          crtStep trace modulus ell residue inverse % modulus
        omega,
       by
        change actual % ell =
          crtStep trace modulus ell residue inverse % ell
        omega⟩
  change actual % (modulus * ell) =
    crtStep trace modulus ell residue inverse % (modulus * ell) at combined
  rw [crtStep] at combined ⊢
  simpa only [Int.emod_emod] using combined

structure TraceInstruction where
  ell : Int
  residue : Int
  inverse : Int

/-- The residue scan performed by the torsion-ring Frobenius branch. -/
def matchingTraces (ell : Nat) (equationHolds : Nat → Bool) : List Nat :=
  (List.range ell).filter equationHolds

/-- Source-shaped incremental residue scan: start at the identity and add
    one Frobenius image between candidate comparisons. The last, unused
    addition is omitted by the hosts; this mathematical model includes it
    only as an unobserved recursive argument. -/
def incrementalMatchesFrom {G : Type*} [AddMonoid G] [DecidableEq G]
    (target image : G) : Nat → Nat → G → List Nat
  | 0, _, _ => []
  | remaining + 1, index, candidate =>
      (if target = candidate then [index] else []) ++
        incrementalMatchesFrom target image remaining
          (index + 1) (candidate + image)

/-- The running point is exactly the candidate number of multiples; the
    incremental scan and a fresh scalar multiplication at each residue
    therefore return identical ordered lists. -/
theorem incrementalMatchesFrom_correct {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (target image : G) (remaining index : Nat) :
    incrementalMatchesFrom target image remaining index (index • image) =
      (List.range' index remaining).filter
        (fun candidate => decide (target = candidate • image)) := by
  induction remaining generalizing index with
  | zero => simp [incrementalMatchesFrom]
  | succ remaining ih =>
      have next : index • image + image = (index + 1) • image := by
        simp [add_nsmul]
      simp only [incrementalMatchesFrom, List.range'_succ,
        List.filter_cons, next, ih]
      by_cases h : target = index • image <;> simp [h]

theorem incrementalMatches_eq_matchingTraces {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (ell : Nat) (target image : G) :
    incrementalMatchesFrom target image ell 0 0 =
      matchingTraces ell
        (fun candidate => decide (target = candidate • image)) := by
  simpa [matchingTraces, List.range_eq_range'] using
    (incrementalMatchesFrom_correct target image ell 0)

theorem unique_frobenius_match (ell actualTrace : Nat)
    (ellPositive : 0 < ell) (equationHolds : Nat → Bool)
    (actualSatisfies : equationHolds (actualTrace % ell) = true)
    (unique : (matchingTraces ell equationHolds).length = 1) :
    (matchingTraces ell equationHolds).head? = some (actualTrace % ell) := by
  have actualMember : actualTrace % ell ∈ matchingTraces ell equationHolds := by
    simp [matchingTraces, actualSatisfies, Nat.mod_lt _ ellPositive]
  obtain ⟨only, singleton⟩ := List.length_eq_one_iff.mp unique
  rw [singleton] at actualMember ⊢
  simp at actualMember ⊢
  exact actualMember.symm

/-- Once the Frobenius image of a torsion point has exact order `ell`, two
    residues in the scan cannot satisfy the same group trace equation. This
    is the injectivity step behind the host's single-residue check; proving
    that its quotient-ring equality represents this group equality remains
    a separate refinement obligation. -/
theorem torsion_trace_residue_unique {G : Type*} [AddCommGroup G]
    (ell characteristic candidate actual : Nat) (point image second : G)
    (order : addOrderOf image = ell)
    (candidateBound : candidate < ell) (actualBound : actual < ell)
    (candidateEquation : second + characteristic • point = candidate • image)
    (actualEquation : second + characteristic • point = actual • image) :
    candidate = actual := by
  have same : candidate • image = actual • image :=
    candidateEquation.symm.trans actualEquation
  exact nsmul_injOn_Iio_addOrderOf
    (by simpa [order] using candidateBound)
    (by simpa [order] using actualBound) same

/-- An injective group endomorphism preserves the exact order of an odd
    torsion point. This applies to the geometric Frobenius map once its
    point-map refinement and injectivity are established. -/
theorem add_order_preserved_by_injective_map
    {G H : Type*} [AddCommGroup G] [AddCommGroup H]
    (map : G →+ H) (injective : Function.Injective map) (point : G) :
    addOrderOf (map point) = addOrderOf point := by
  apply Nat.dvd_antisymm
  · exact addOrderOf_map_dvd map point
  · apply addOrderOf_dvd_of_nsmul_eq_zero
    apply injective
    simpa only [map_nsmul, map_zero] using
      (addOrderOf_nsmul_eq_zero (map point))

/-- A nonzero point killed by the auxiliary prime has exactly that order;
    this is the torsion-root obligation needed by the trace scan. -/
theorem prime_torsion_exact_order {G : Type*} [AddCommGroup G]
    (ell : Nat) (prime : Nat.Prime ell) (point : G)
    (nonzero : point ≠ 0) (annihilates : ell • point = 0) :
    addOrderOf point = ell := by
  exact @addOrderOf_eq_prime G _ point ell ⟨prime⟩
    annihilates nonzero

/-- The exhaustive residue scan has exactly one result when its Boolean test
    is the group trace equation and the Frobenius image has exact order. -/
theorem matching_group_traces_singleton {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (ell characteristic actual : Nat) (point image second : G)
    (order : addOrderOf image = ell)
    (actualBound : actual < ell)
    (actualEquation : second + characteristic • point = actual • image) :
    matchingTraces ell
      (fun candidate => decide
        (second + characteristic • point = candidate • image)) = [actual] := by
  let test : Nat → Bool := fun candidate => decide
    (second + characteristic • point = candidate • image)
  have actualMember : actual ∈ matchingTraces ell test := by
    simp [matchingTraces, test, actualBound, actualEquation]
  have uniqueMember (candidate : Nat)
      (member : candidate ∈ matchingTraces ell test) : candidate = actual := by
    have filtered := List.mem_filter.mp (show candidate ∈
      (List.range ell).filter test from member)
    have bound : candidate < ell := List.mem_range.mp filtered.1
    have equation : second + characteristic • point = candidate • image := by
      simpa [test] using filtered.2
    exact torsion_trace_residue_unique ell characteristic candidate actual
      point image second order bound actualBound equation actualEquation
  have nodup : (matchingTraces ell test).Nodup := by
    exact List.nodup_range.filter _
  cases hlist : matchingTraces ell test with
  | nil => simp [hlist] at actualMember
  | cons head tail =>
      have headMember : head ∈ matchingTraces ell test := by
        rw [hlist]
        simp
      have headEqual := uniqueMember head headMember
      cases tail with
      | nil => simp [headEqual]
      | cons next more =>
          have nextMember : next ∈ matchingTraces ell test := by
            rw [hlist]
            simp
          have nextEqual := uniqueMember next nextMember
          rw [hlist] at nodup
          simp [headEqual, nextEqual] at nodup

/-- An implementation of the trace predicate inherits the unique result
    once its Boolean equality test is shown equivalent on the scan range. -/
theorem matching_refined_traces_singleton {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (ell characteristic actual : Nat) (point image second : G)
    (test : Nat → Bool)
    (order : addOrderOf image = ell)
    (actualBound : actual < ell)
    (actualEquation : second + characteristic • point = actual • image)
    (refines : ∀ candidate < ell,
      test candidate = decide
        (second + characteristic • point = candidate • image)) :
    matchingTraces ell test = [actual] := by
  have sameFilter : matchingTraces ell test =
      matchingTraces ell (fun candidate => decide
        (second + characteristic • point = candidate • image)) := by
    unfold matchingTraces
    apply List.filter_congr
    intro candidate member
    exact refines candidate (List.mem_range.mp member)
  rw [sameFilter]
  exact matching_group_traces_singleton ell characteristic actual
    point image second order actualBound actualEquation

/-- The arithmetic loop, with the same state update as the host counters. -/
def accumulate : List TraceInstruction → Int × Int → Int × Int
  | [], state => state
  | step :: rest, (trace, modulus) =>
      accumulate rest
        (crtStep trace modulus step.ell step.residue step.inverse,
          modulus * step.ell)

/-- Explicit obligations for each auxiliary-prime iteration. -/
def ValidInstructions (actual : Int) :
    List TraceInstruction → Int × Int → Prop
  | [], _ => True
  | step :: rest, (trace, modulus) =>
      0 < step.ell ∧
      modulus.natAbs.Coprime step.ell.natAbs ∧
      actual % step.ell = step.residue % step.ell ∧
      modulus * step.inverse ≡ 1 [ZMOD step.ell] ∧
      ValidInstructions actual rest
        (crtStep trace modulus step.ell step.residue step.inverse,
          modulus * step.ell)

theorem accumulate_matches_actual (actual : Int)
    (steps : List TraceInstruction) (state : Int × Int)
    (valid : ValidInstructions actual steps state)
    (initial : actual % state.2 = state.1) :
    actual % (accumulate steps state).2 = (accumulate steps state).1 := by
  induction steps generalizing state with
  | nil => simpa [accumulate] using initial
  | cons step rest ih =>
      rcases state with ⟨trace, modulus⟩
      rcases valid with ⟨_, coprime, newCorrect, inverseCorrect, restValid⟩
      simp only [accumulate]
      apply ih _ restValid
      have initial' : actual % modulus = trace := initial
      have traceCanonical : trace % modulus = trace := by
        rw [← initial', Int.emod_emod]
      exact crtStep_preserves_actual_trace actual trace modulus step.ell
        step.residue step.inverse coprime (by rw [traceCanonical]; exact initial')
        newCorrect inverseCorrect

theorem accumulate_canonical (actual : Int)
    (steps : List TraceInstruction) (state : Int × Int)
    (valid : ValidInstructions actual steps state)
    (initialPositive : 0 < state.2)
    (initialCanonical : 0 ≤ state.1 ∧ state.1 < state.2) :
    0 < (accumulate steps state).2 ∧
      0 ≤ (accumulate steps state).1 ∧
      (accumulate steps state).1 < (accumulate steps state).2 := by
  induction steps generalizing state with
  | nil => simpa [accumulate] using And.intro initialPositive initialCanonical
  | cons step rest ih =>
      rcases state with ⟨trace, modulus⟩
      rcases valid with ⟨ellPositive, _, _, _, restValid⟩
      simp only [accumulate]
      have productPositive : 0 < modulus * step.ell :=
        mul_pos initialPositive ellPositive
      have stepCanonical := crtStep_canonical trace modulus step.ell
        step.residue step.inverse initialCanonical.1 initialCanonical.2
        ellPositive
      exact ih _ restValid productPositive stepCanonical

theorem centeredTrace_recovers_bounded_trace (residue modulus bound : Nat)
    (wide : 2 * bound < modulus) (canonical : residue < modulus)
    (actual : Int) (lower : -(bound : Int) ≤ actual)
    (upper : actual ≤ bound)
    (sameResidue : actual % (modulus : Int) = residue) :
    centeredTrace residue modulus bound = actual := by
  have positive : 0 < (modulus : Int) := by exact_mod_cast (by omega : 0 < modulus)
  by_cases high : bound < residue
  · have negative : actual < 0 := by
      by_contra notNegative
      have nonnegative : 0 ≤ actual := by omega
      have under : actual < (modulus : Int) := by omega
      have selfMod : actual % (modulus : Int) = actual :=
        Int.emod_eq_of_lt nonnegative under
      rw [selfMod] at sameResidue
      omega
    have shiftedNonnegative : 0 ≤ actual + modulus := by omega
    have shiftedUnder : actual + modulus < (modulus : Int) := by omega
    have shiftedMod : (actual + modulus) % (modulus : Int) =
        actual + modulus := Int.emod_eq_of_lt shiftedNonnegative shiftedUnder
    rw [Int.add_emod_right, sameResidue] at shiftedMod
    simp only [centeredTrace, ite_eq_left high]
    omega
  · have nonnegative : 0 ≤ actual := by
      by_contra notNonnegative
      have negative : actual < 0 := by omega
      have shiftedNonnegative : 0 ≤ actual + modulus := by omega
      have shiftedUnder : actual + modulus < (modulus : Int) := by omega
      have shiftedMod : (actual + modulus) % (modulus : Int) =
          actual + modulus := Int.emod_eq_of_lt shiftedNonnegative shiftedUnder
      rw [Int.add_emod_right, sameResidue] at shiftedMod
      omega
    have under : actual < (modulus : Int) := by omega
    have selfMod : actual % (modulus : Int) = actual :=
      Int.emod_eq_of_lt nonnegative under
    rw [selfMod] at sameResidue
    simp only [centeredTrace, ite_eq_right high]
    omega

theorem accumulated_trace_recovers_actual (actual : Int)
    (steps : List TraceInstruction) (bound : Nat)
    (valid : ValidInstructions actual steps (0, 1))
    (wide : 2 * bound < (accumulate steps (0, 1)).2.toNat)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) :
    centeredTrace (accumulate steps (0, 1)).1.toNat
      (accumulate steps (0, 1)).2.toNat bound = actual := by
  let result := accumulate steps (0, 1)
  have canonical := accumulate_canonical actual steps (0, 1) valid
    (by norm_num) (by norm_num)
  have congruent := accumulate_matches_actual actual steps (0, 1) valid
    (by simp)
  have traceCast : (result.1.toNat : Int) = result.1 :=
    Int.toNat_of_nonneg canonical.2.1
  have modulusCast : (result.2.toNat : Int) = result.2 :=
    Int.toNat_of_nonneg (le_of_lt canonical.1)
  have resultCanonical : result.1.toNat < result.2.toNat := by
    have h : (result.1.toNat : Int) < (result.2.toNat : Int) := by
      rw [traceCast, modulusCast]
      exact canonical.2.2
    exact_mod_cast h
  apply centeredTrace_recovers_bounded_trace _ _ bound wide
    resultCanonical actual lower upper
  simpa only [result, traceCast, modulusCast] using congruent

/-- Independently computed Schoof residues for the published challenge-59
    base curve, through the penultimate auxiliary prime. Each final entry
    is the inverse of the accumulated modulus modulo its new prime. -/
def publishedBasePrefix : List TraceInstruction :=
  [⟨2, 0, 1⟩, ⟨3, 0, 2⟩, ⟨5, 0, 1⟩, ⟨7, 4, 4⟩,
   ⟨11, 3, 1⟩, ⟨13, 12, 3⟩, ⟨17, 13, 15⟩, ⟨19, 8, 18⟩,
   ⟨23, 3, 20⟩, ⟨29, 9, 12⟩, ⟨31, 20, 18⟩, ⟨37, 23, 27⟩,
   ⟨41, 20, 7⟩, ⟨43, 16, 5⟩, ⟨47, 31, 43⟩, ⟨53, 3, 2⟩]

/-- The actual host-style CRT updates reconstruct the same two-candidate
    congruence class observed after prime 53. -/
theorem publishedBasePrefix_accumulate :
    accumulate publishedBasePrefix (0, 1) =
      (25417616532355011990, 32589158477190044730) := by
  decide

/-- Both signed representatives of that class still fit Hasse's interval;
    prime 59 is mathematically necessary for this particular residue run. -/
theorem publishedBasePrefix_two_hasse_candidates :
    -(30592183519024930532 : Int) ≤ 25417616532355011990 ∧
    (25417616532355011990 : Int) ≤ 30592183519024930532 ∧
    -(30592183519024930532 : Int) ≤ -7171541944835032740 ∧
    (-7171541944835032740 : Int) ≤ 30592183519024930532 ∧
    (25417616532355011990 : Int) - 32589158477190044730 =
      -7171541944835032740 := by
  norm_num

/-- The last independently computed auxiliary residue is `2 (mod 59)`. -/
def publishedBaseFull : List TraceInstruction :=
  publishedBasePrefix ++ [⟨59, 2, 4⟩]

/-- The complete source-shaped CRT loop for the published 128-bit base
    curve now has a modulus wide enough to identify the trace uniquely. -/
theorem publishedBaseFull_accumulate :
    accumulate publishedBaseFull (0, 1) =
      (25417616532355011990, 1922760350154212639070) := by
  decide

theorem publishedBaseFull_wide :
    2 * 30592183519024930532 <
      (accumulate publishedBaseFull (0, 1)).2.toNat := by
  rw [publishedBaseFull_accumulate]
  norm_num

/-- Every concrete CRT instruction has a coprime new modulus, the stated
    inverse, and the recorded trace residue. This is arithmetic over the
    observed residue table, separate from the torsion-ring scan's proof. -/
theorem publishedBaseFull_valid :
    ValidInstructions 25417616532355011990
      publishedBaseFull (0, 1) := by
  norm_num [ValidInstructions, publishedBaseFull, publishedBasePrefix,
    accumulate, crtStep, Int.ModEq]

theorem publishedBaseFull_trace :
    centeredTrace (accumulate publishedBaseFull (0, 1)).1.toNat
      (accumulate publishedBaseFull (0, 1)).2.toNat
      30592183519024930532 = 25417616532355011990 := by
  rw [publishedBaseFull_accumulate]
  norm_num [centeredTrace]

theorem publishedBaseFull_trace_from_generic_crt :
    centeredTrace (accumulate publishedBaseFull (0, 1)).1.toNat
      (accumulate publishedBaseFull (0, 1)).2.toNat
      30592183519024930532 = 25417616532355011990 := by
  exact accumulated_trace_recovers_actual
    25417616532355011990 publishedBaseFull
    30592183519024930532 publishedBaseFull_valid
    publishedBaseFull_wide (by norm_num) (by norm_num)

/-- Combining the coefficient-derived residues gives the same order as
    the separately checked large-point certificate, which was never an
    input to the Schoof residue or CRT computation. -/
theorem publishedBaseFull_order :
    (233970423115425145524320034830162017933 : Int) + 1 -
      centeredTrace (accumulate publishedBaseFull (0, 1)).1.toNat
        (accumulate publishedBaseFull (0, 1)).2.toNat
        30592183519024930532 =
      233970423115425145498902418297807005944 := by
  rw [publishedBaseFull_trace]
  norm_num

end Cryptopals.SchoofTraceCRT
