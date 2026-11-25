import Mathlib.NumberTheory.LegendreSymbol.Basic

set_option autoImplicit false

namespace Cryptopals.TonelliStepInvariant66

variable {K : Type*} [Field K]

/-- The initial root and residue in Tonelli-Shanks satisfy the relation
    preserved by the loop. -/
theorem initial_square_relation (value : K) (odd : Nat)
    (oddOdd : odd % 2 = 1) :
    (value ^ ((odd + 1) / 2)) ^ 2 = value * value ^ odd := by
  have exponent : ((odd + 1) / 2) * 2 = odd + 1 := by omega
  rw [← pow_mul, exponent, pow_succ]
  ac_rfl

/-- The exact adjustment exponent in the host loop. -/
def adjustment (factor : K) (exponent index : Nat) : K :=
  factor ^ (2 ^ (exponent - index - 1))

/-- The update of `root` and `residue` preserves `root² = value*residue`. -/
theorem square_relation_preserved (value root residue factor : K)
    (exponent index : Nat) (relation : root ^ 2 = value * residue) :
    (root * adjustment factor exponent index) ^ 2 =
      value * (residue * adjustment factor exponent index ^ 2) := by
  rw [mul_pow, relation]
  ac_rfl

/-- Once the residue is one, the preserved relation certifies the root. -/
theorem terminal_root_square (value root residue : K)
    (relation : root ^ 2 = value * residue) (done : residue = 1) :
    root ^ 2 = value := by
  simpa [done] using relation

/-- The chosen adjustment reaches the negative-one power of the old factor. -/
theorem adjustment_power (factor : K) (exponent index : Nat)
    (indexBelow : index < exponent) :
    (adjustment factor exponent index) ^ (2 ^ index) =
      factor ^ (2 ^ (exponent - 1)) := by
  unfold adjustment
  have exponentEq : exponent - index - 1 + index = exponent - 1 := by omega
  rw [← pow_mul, ← pow_add, exponentEq]

/-- A least positive index whose residue power is one has negative one at
    the preceding power. -/
theorem least_index_penultimate (residue : K) (index : Nat)
    (positive : 0 < index)
    (atIndex : residue ^ (2 ^ index) = 1)
    (least : ∀ j < index, residue ^ (2 ^ j) ≠ 1) :
    residue ^ (2 ^ (index - 1)) = -1 := by
  let prior := residue ^ (2 ^ (index - 1))
  have indexEq : index - 1 + 1 = index := by omega
  have squared : prior * prior = 1 := by
    change (residue ^ (2 ^ (index - 1))) *
      (residue ^ (2 ^ (index - 1))) = 1
    rw [← pow_two, ← pow_mul]
    have powers : (2 ^ (index - 1)) * 2 = 2 ^ index := by
      calc
        (2 ^ (index - 1)) * 2 = 2 ^ ((index - 1) + 1) :=
          (pow_succ 2 (index - 1)).symm
        _ = 2 ^ index := by rw [indexEq]
    simpa only [powers] using atIndex
  have notOne : prior ≠ 1 := least (index - 1) (by omega)
  exact (mul_self_eq_one_iff.mp squared).resolve_left notOne

/-- The updated factor retains the negative-one power at the new exponent. -/
theorem next_factor_penultimate (factor : K) (exponent index : Nat)
    (positive : 0 < index) (indexBelow : index < exponent)
    (oldFactor : factor ^ (2 ^ (exponent - 1)) = -1) :
    (adjustment factor exponent index ^ 2) ^ (2 ^ (index - 1)) = -1 := by
  rw [← pow_mul]
  have powers : 2 * 2 ^ (index - 1) = 2 ^ index := by
    have indexEq : index - 1 + 1 = index := by omega
    calc
      2 * 2 ^ (index - 1) = (2 ^ (index - 1)) * 2 := by ring
      _ = 2 ^ ((index - 1) + 1) := (pow_succ 2 (index - 1)).symm
      _ = 2 ^ index := by rw [indexEq]
  rw [powers, adjustment_power factor exponent index indexBelow]
  exact oldFactor

/-- The updated residue has strictly smaller power order. -/
theorem next_residue_power (residue factor : K) (exponent index : Nat)
    (positive : 0 < index) (indexBelow : index < exponent)
    (oldResidue : residue ^ (2 ^ (index - 1)) = -1)
    (oldFactor : factor ^ (2 ^ (exponent - 1)) = -1) :
    (residue * adjustment factor exponent index ^ 2) ^
      (2 ^ (index - 1)) = 1 := by
  rw [mul_pow, oldResidue]
  rw [next_factor_penultimate factor exponent index positive indexBelow oldFactor]
  simp

/-- The first power index exists below the current exponent whenever the
    residue is nontrivial and the current residue invariant holds. -/
theorem least_index_exists (residue : K) (exponent : Nat)
    (notDone : residue ≠ 1)
    (bound : residue ^ (2 ^ (exponent - 1)) = 1) :
    ∃ index : Nat, 0 < index ∧ index < exponent ∧
      residue ^ (2 ^ index) = 1 ∧
      ∀ j < index, residue ^ (2 ^ j) ≠ 1 := by
  classical
  let property : Nat → Prop := fun index => residue ^ (2 ^ index) = 1
  have existsIndex : ∃ index, property index := ⟨exponent - 1, bound⟩
  let index := Nat.find existsIndex
  have atIndex : property index := Nat.find_spec existsIndex
  have upper : index ≤ exponent - 1 := Nat.find_le bound
  have exponentPositive : 0 < exponent := by
    by_contra notPositive
    have zero : exponent = 0 := by omega
    have done : residue = 1 := by simpa [zero] using bound
    exact notDone done
  have indexPositive : 0 < index := by
    by_contra notPositive
    have zero : index = 0 := by omega
    have done : residue = 1 := by simpa [property, zero] using atIndex
    exact notDone done
  refine ⟨index, indexPositive, by omega, atIndex, ?_⟩
  intro j below
  exact Nat.find_min existsIndex below

/-- A finite Tonelli-Shanks trace follows exactly the host loop's update.
    The least-index premise records the loop's repeated-squaring search. -/
inductive Run : K → K → K → Nat → K → Prop where
  | done (root factor : K) (exponent : Nat) : Run root 1 factor exponent root
  | step (root residue factor : K) (exponent index : Nat) (result : K)
      (positive : 0 < index) (below : index < exponent)
      (atIndex : residue ^ (2 ^ index) = 1)
      (least : ∀ j < index, residue ^ (2 ^ j) ≠ 1)
      (tail : Run (root * adjustment factor exponent index)
        (residue * adjustment factor exponent index ^ 2)
        (adjustment factor exponent index ^ 2) index result) :
      Run root residue factor exponent result

/-- The order invariants force the host-shaped loop to terminate after
    strictly decreasing exponents. -/
theorem run_exists (root residue factor : K) (exponent : Nat)
    (residueBound : residue ^ (2 ^ (exponent - 1)) = 1)
    (factorBound : factor ^ (2 ^ (exponent - 1)) = -1) :
    ∃ result : K, Run root residue factor exponent result := by
  induction exponent using Nat.strong_induction_on generalizing root residue factor with
  | h exponent ih =>
      by_cases done : residue = 1
      · subst residue
        exact ⟨root, Run.done root factor exponent⟩
      · obtain ⟨index, positive, below, atIndex, least⟩ :=
          least_index_exists residue exponent done residueBound
        have penultimate := least_index_penultimate residue index positive atIndex least
        have nextResidue := next_residue_power residue factor exponent index
          positive below penultimate factorBound
        have nextFactor := next_factor_penultimate factor exponent index
          positive below factorBound
        obtain ⟨result, tail⟩ := ih index below
          (root * adjustment factor exponent index)
          (residue * adjustment factor exponent index ^ 2)
          (adjustment factor exponent index ^ 2) nextResidue nextFactor
        exact ⟨result, Run.step root residue factor exponent index result
          positive below atIndex least tail⟩

/-- Every completed trace returns a square root when the initial relation
    holds; no probabilistic assumption enters this loop theorem. -/
theorem run_sound (root residue factor : K) (exponent : Nat) (result : K)
    (path : Run root residue factor exponent result) :
    ∀ value : K, root ^ 2 = value * residue → result ^ 2 = value := by
  induction path with
  | done root factor exponent =>
      intro value relation
      exact terminal_root_square value root 1 relation rfl
  | step root residue factor exponent index result positive below atIndex least tail ih =>
      intro value relation
      exact ih value (square_relation_preserved value root residue factor
        exponent index relation)

/-- With a supplied nonresidue, the full Tonelli-Shanks loop terminates and
    returns a square root for every nonzero square in an odd prime field.
    Search for the nonresidue and host-code refinement are separate joins. -/
theorem prime_field_loop_terminates (p : Nat) [Fact p.Prime]
    (value nonresidue : ZMod p) (odd exponent : Nat)
    (positive : 0 < exponent) (oddOdd : odd % 2 = 1)
    (decomposition : p - 1 = odd * 2 ^ exponent)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value)
    (notSquare : ¬∃ root : ZMod p, root * root = nonresidue) :
    ∃ result : ZMod p,
      Run (value ^ ((odd + 1) / 2)) (value ^ odd)
        (nonresidue ^ odd) exponent result ∧
      result ^ 2 = value := by
  have powerDecomposition :
      2 ^ exponent = 2 ^ (exponent - 1) * 2 := by
    have exponentEq : exponent - 1 + 1 = exponent := by omega
    calc
      2 ^ exponent = 2 ^ ((exponent - 1) + 1) := by rw [exponentEq]
      _ = 2 ^ (exponent - 1) * 2 := pow_succ 2 (exponent - 1)
  have pPositive : 0 < p := (Fact.out : p.Prime).pos
  have pEq : p = 2 * (odd * 2 ^ (exponent - 1)) + 1 := by
    calc
      p = (p - 1) + 1 := by omega
      _ = odd * 2 ^ exponent + 1 := by rw [decomposition]
      _ = 2 * (odd * 2 ^ (exponent - 1)) + 1 := by
        rw [powerDecomposition]
        ring
  have pHalf : p / 2 = odd * 2 ^ (exponent - 1) := by omega
  obtain ⟨source, sourceSquare⟩ := square
  have valueHalf : value ^ (p / 2) = 1 :=
    (ZMod.euler_criterion p nonzero).mp ⟨source, sourceSquare.symm⟩
  have residueBound : (value ^ odd) ^ (2 ^ (exponent - 1)) = 1 := by
    rw [← pow_mul, ← pHalf]
    exact valueHalf
  have nonresidueNonzero : nonresidue ≠ 0 := by
    intro zero
    exact notSquare ⟨0, by simp [zero]⟩
  have nonresidueNotOne : nonresidue ^ (p / 2) ≠ 1 := by
    intro one
    obtain ⟨source, sourceSquare⟩ :=
      (ZMod.euler_criterion p nonresidueNonzero).mpr one
    exact notSquare ⟨source, sourceSquare.symm⟩
  have nonresidueHalf : nonresidue ^ (p / 2) = -1 :=
    (ZMod.pow_div_two_eq_neg_one_or_one p nonresidueNonzero).resolve_left
      nonresidueNotOne
  have factorBound : (nonresidue ^ odd) ^ (2 ^ (exponent - 1)) = -1 := by
    rw [← pow_mul, ← pHalf]
    exact nonresidueHalf
  obtain ⟨result, path⟩ := run_exists
    (value ^ ((odd + 1) / 2)) (value ^ odd) (nonresidue ^ odd)
    exponent residueBound factorBound
  exact ⟨result, path, run_sound _ _ _ _ _ path value
    (initial_square_relation value odd oddOdd)⟩

end Cryptopals.TonelliStepInvariant66
