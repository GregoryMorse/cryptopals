import SchoofDivisionCanonical
import SchoofMemoizedRecurrence

set_option autoImplicit false

namespace Cryptopals.SchoofDivisionMemo

open SchoofTorsionRing SchoofIntBridge SchoofDivisionSteps SchoofDivisionSource
open SchoofMemoizedRecurrence

abbrev Value := Tagged (List Int)

def dependencies (n : Nat) : List Nat :=
  if n ≤ 4 then [] else
    let m := n / 2
    if n % 2 = 1 then [m + 2, m, m - 1, m + 1]
    else [m + 2, m - 1, m - 1, m - 2, m + 1, m + 1, m]

theorem dependencies_descend (n child : Nat) (member : child ∈ dependencies n) :
    child < n := by
  unfold dependencies at member
  split at member
  · simp at member
  · split at member
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl | rfl | rfl <;> omega
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega

noncomputable def assemble (p : Nat) [Fact (Nat.Prime p)]
    (a b half : Int) (n : Nat) (values : List Value) : Option Value :=
  if n ≤ 4 then some (base p a b n) else
    if n % 2 = 1 then
      match values with
      | [upper, middle, lower, high] => oddStep p [b, a, 0, 1] upper middle lower high
      | _ => none
    else
      match values with
      | [upper, left, _, lower, right, _, middle] =>
          evenStep p a b half middle upper left lower right
      | _ => none

theorem psiFuel_stable (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (n left right : Nat) (enoughLeft : n < left) (enoughRight : n < right) :
    psiFuel p a b half left n = psiFuel p a b half right n := by
  induction n using Nat.strong_induction_on generalizing left right with
  | h n ih =>
      cases left with
      | zero => omega
      | succ left =>
        cases right with
        | zero => omega
        | succ right =>
          rw [psiFuel, psiFuel]
          by_cases small : n ≤ 4
          · simp only [ite_eq_left small]
          · simp only [ite_eq_right small]
            have childLaw : ∀ child ∈ dependencies n,
                psiFuel p a b half left child = psiFuel p a b half right child := by
              intro child member
              have smaller := dependencies_descend n child member
              exact ih child smaller left right (by omega) (by omega)
            by_cases odd : n % 2 = 1
            · simp only [ite_eq_left odd]
              rw [childLaw (n / 2 + 2) (by simp [dependencies, small, odd]),
                childLaw (n / 2) (by simp [dependencies, small, odd]),
                childLaw (n / 2 - 1) (by simp [dependencies, small, odd]),
                childLaw (n / 2 + 1) (by simp [dependencies, small, odd])]
            · simp only [ite_eq_right odd]
              rw [childLaw (n / 2 + 2) (by simp [dependencies, small, odd]),
                childLaw (n / 2) (by simp [dependencies, small, odd]),
                childLaw (n / 2 - 1) (by simp [dependencies, small, odd]),
                childLaw (n / 2 - 2) (by simp [dependencies, small, odd]),
                childLaw (n / 2 + 1) (by simp [dependencies, small, odd])]

theorem psi_exists (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (n : Nat) :
    ∃ value, psiFuel p a b half (n + 1) n = some value := by
  by_cases zero : n = 0
  · subst n
    exact ⟨base p a b 0, rfl⟩
  · obtain ⟨value, returned, _⟩ :=
      psiFuel_correct p a b half halfLaw n (n + 1) (by omega) (by omega)
    exact ⟨value, returned⟩

noncomputable def spec (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (n : Nat) : Value :=
  Classical.choose (psi_exists p a b half halfLaw n)

theorem spec_returned (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (n fuel : Nat)
    (enough : n < fuel) :
    psiFuel p a b half fuel n = some (spec p a b half halfLaw n) := by
  rw [psiFuel_stable p a b half n fuel (n + 1) enough (by omega)]
  exact Classical.choose_spec (psi_exists p a b half halfLaw n)

theorem assemble_spec (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (n : Nat) :
    assemble p a b half n ((dependencies n).map (spec p a b half halfLaw)) =
      some (spec p a b half halfLaw n) := by
  have returned := spec_returned p a b half halfLaw n (n + 1) (by omega)
  rw [psiFuel] at returned
  by_cases small : n ≤ 4
  · simpa [assemble, small] using returned
  · have childLaw : ∀ child ∈ dependencies n,
        psiFuel p a b half n child = some (spec p a b half halfLaw child) := by
      intro child member
      exact spec_returned p a b half halfLaw child n
        (dependencies_descend n child member)
    by_cases odd : n % 2 = 1
    · simp only [ite_eq_right small, ite_eq_left odd] at returned
      rw [childLaw (n / 2 + 2) (by simp [dependencies, small, odd]),
        childLaw (n / 2) (by simp [dependencies, small, odd]),
        childLaw (n / 2 - 1) (by simp [dependencies, small, odd]),
        childLaw (n / 2 + 1) (by simp [dependencies, small, odd])] at returned
      simpa [assemble, dependencies, small, odd] using returned
    · simp only [ite_eq_right small, ite_eq_right odd] at returned
      rw [childLaw (n / 2 + 2) (by simp [dependencies, small, odd]),
        childLaw (n / 2) (by simp [dependencies, small, odd]),
        childLaw (n / 2 - 1) (by simp [dependencies, small, odd]),
        childLaw (n / 2 - 2) (by simp [dependencies, small, odd]),
        childLaw (n / 2 + 1) (by simp [dependencies, small, odd])] at returned
      simpa [assemble, dependencies, small, odd] using returned

noncomputable def memoPsi (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (fuel n : Nat) (cache : Cache Value) : Option (Value × Cache Value) :=
  evaluate dependencies (assemble p a b half) fuel n cache

theorem memoPsi_correct (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1)
    (fuel n : Nat) (enough : n < fuel) (cache : Cache Value)
    (valid : Valid (spec p a b half halfLaw) cache) :
    ∃ final, memoPsi p a b half fuel n cache =
        some (spec p a b half halfLaw n, final) ∧
      Valid (spec p a b half halfLaw) final :=
  evaluate_correct dependencies (assemble p a b half)
    (spec p a b half halfLaw) dependencies_descend
    (assemble_spec p a b half halfLaw) fuel n enough cache valid

theorem memoPsi_erases (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1)
    (fuel n : Nat) (enough : n < fuel) (cache : Cache Value)
    (valid : Valid (spec p a b half halfLaw) cache) :
    (memoPsi p a b half fuel n cache).map Prod.fst = psiFuel p a b half fuel n := by
  obtain ⟨final, returned, _⟩ := memoPsi_correct p a b half halfLaw fuel n enough cache valid
  rw [returned, spec_returned p a b half halfLaw n fuel enough]
  rfl

noncomputable def divisionPolynomialMemo (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (n : Nat) : Option (List Int) :=
  if p ≤ 3 ∨ n = 0 ∨ n % 2 ≠ 1 then none else do
    let half ← manualInverseInt p 2
    let (answer, _) ← memoPsi p (a % (p : Int)) (b % (p : Int)) half (n + 1) n []
    if answer.usesY then none else some answer.coefficient

theorem divisionPolynomialMemo_eq (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (n : Nat) (largeField : 3 < p) :
    divisionPolynomialMemo p a b n = divisionPolynomial p a b n := by
  by_cases invalid : p ≤ 3 ∨ n = 0 ∨ n % 2 ≠ 1
  · simp only [divisionPolynomialMemo, divisionPolynomial, ite_eq_left invalid]
  · have twoNonzero : (2 : ZMod p) ≠ 0 := by
      intro zero
      have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
      have bound := Nat.le_of_dvd (by decide : 0 < 2) divides
      omega
    obtain ⟨half, inverseReturned, halfLaw⟩ := manualInverseInt_correct p 2
      (by simpa only [Int.cast_ofNat] using twoNonzero)
    have halfLaw' : (2 : ZMod p) * (half : ZMod p) = 1 := by
      simpa only [Int.cast_ofNat] using halfLaw
    obtain ⟨final, returned, _⟩ := memoPsi_correct p
      (a % (p : Int)) (b % (p : Int)) half halfLaw' (n + 1) n (by omega) []
      (empty_valid _)
    have uncached := spec_returned p
      (a % (p : Int)) (b % (p : Int)) half halfLaw' n (n + 1) (by omega)
    simp [divisionPolynomialMemo, divisionPolynomial,
      inverseReturned, returned, uncached]

/-- Full coefficient equality, including parity and exact cubic division,
holds for the recursively populated memo table, not just for cache-free calls. -/
theorem divisionPolynomialMemo_correct (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (n : Nat) (largeField : 3 < p) (positive : 0 < n)
    (odd : n % 2 = 1) :
    ∃ coefficients, divisionPolynomialMemo p a b n = some coefficients ∧
      normalizeFieldArray p coefficients = coefficients ∧
      fromCoefficients (castCoefficients p coefficients) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  obtain ⟨coefficients, returned, meaning⟩ :=
    divisionPolynomial_correct p a b n largeField positive odd
  exact ⟨coefficients, by rwa [divisionPolynomialMemo_eq p a b n largeField],
    SchoofDivisionCanonical.divisionPolynomial_canonical
      p largeField a b n positive odd coefficients returned, meaning⟩

end Cryptopals.SchoofDivisionMemo
