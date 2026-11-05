import SEAPointRhsWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual bounded x-coordinate traversal. Successful roots append in
input order; nonsquares advance; root-search exhaustion retains all earlier
points and stops. No point-existence or nonresidue-availability premise. -/
namespace Cryptopals.SEAPointScanProgram

open SchoofCrtStepWork

abbrev Coordinates := Nat × Nat

structure Report where
  points : List Coordinates
  attempts : Nat
  exhausted : Bool
  work : Nat

def guardCost (p limit index : Nat) : Nat :=
  charge index limit + charge index p + 2 * charge index 1 + 6

def run (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat) :
    Nat → Nat → List Coordinates → Report
  | 0, index, points => ⟨points, 0, false, guardCost p limit index⟩
  | remaining + 1, index, points =>
      let root := SEAPointRhsWork.compute csharp p a b index
      let paid := guardCost p limit index + root.work
      match root.value with
      | .error _ => ⟨points, 1, true, paid + 2⟩
      | .ok none =>
          let later := run csharp p a b limit remaining (index + 1) points
          ⟨later.points, later.attempts + 1, later.exhausted, paid + later.work + 3⟩
      | .ok (some y) =>
          let later := run csharp p a b limit remaining (index + 1) (points ++ [(index, y)])
          ⟨later.points, later.attempts + 1, later.exhausted, paid + points.length + 1 + later.work + 4⟩

def headerCost (p budget : Nat) : Nat := charge budget 0 + charge p p.size + 4

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (budget : Nat) (verified : Bool) : Report :=
  let header := headerCost p budget
  if budget = 0 ∨ verified = true then ⟨[], 0, false, header⟩ else
    let limit := min p p.size
    let scanned := run csharp p a b limit limit 0 []
    {scanned with work := header + scanned.work + 3}

def reference (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : List Nat → List Coordinates
  | [] => []
  | x :: rest =>
      match SEAManualSquareRoot59.manualRoot p p.size ((x : ZMod p)^3 + (a : ZMod p) * x + b) with
      | .error _ => []
      | .ok none => reference p a b rest
      | .ok (some y) => (x, y) :: reference p a b rest

theorem run_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates) :
    (run csharp p a b limit remaining index points).points =
      points ++ reference p a b (List.range' index remaining) := by
  induction remaining generalizing index points with
  | zero => simp [run, reference]
  | succ remaining ih =>
      rw [run]
      dsimp only
      cases result : (SEAPointRhsWork.compute csharp p a b index).value with
      | error error =>
          simp only [List.range'_succ, reference, ← SEAPointRhsWork.source_value csharp p a b index, result, List.append_nil]
      | ok value =>
          cases value with
          | none =>
              simpa only [List.range'_succ, reference, ← SEAPointRhsWork.source_value csharp p a b index, result]
                using ih (index + 1) points
          | some y =>
              simpa only [List.range'_succ, reference, ← SEAPointRhsWork.source_value csharp p a b index,
                result, List.append_assoc, List.singleton_append] using ih (index + 1) (points ++ [(index, y)])

theorem attempts_bounded (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates) :
    (run csharp p a b limit remaining index points).attempts ≤ remaining := by
  induction remaining generalizing index points with
  | zero => exact Nat.le_refl _
  | succ remaining ih =>
      rw [run]
      dsimp only
      split
      · change 1 ≤ remaining + 1; omega
      · have later := ih (index + 1) points; dsimp only; omega
      · rename_i y returned
        have later := ih (index + 1) (points ++ [(index, y)]); dsimp only; omega

theorem retained_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates) :
    ∃ later, (run csharp p a b limit remaining index points).points = points ++ later :=
  ⟨_, run_erasure csharp p a b limit remaining index points⟩

theorem points_bounded (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates) :
    (run csharp p a b limit remaining index points).points.length ≤
      points.length + (run csharp p a b limit remaining index points).attempts := by
  induction remaining generalizing index points with
  | zero => simp [run]
  | succ remaining ih =>
      rw [run]
      dsimp only
      split
      · simp
      · have later := ih (index + 1) points; dsimp only; omega
      · rename_i y returned
        have later := ih (index + 1) (points ++ [(index, y)])
        simp only [List.length_append, List.length_cons, List.length_nil] at later
        dsimp only
        omega

theorem no_exhaustion_full_attempts (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates)
    (completed : (run csharp p a b limit remaining index points).exhausted = false) :
    (run csharp p a b limit remaining index points).attempts = remaining := by
  induction remaining generalizing index points with
  | zero => rfl
  | succ remaining ih =>
      rw [run] at completed ⊢
      dsimp only at completed ⊢
      split at completed
      · cases completed
      · rename_i returned
        rw [ih (index + 1) points completed]
      · rename_i y returned
        rw [ih (index + 1) (points ++ [(index, y)]) completed]

theorem source_points (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (budget : Nat) (verified : Bool) :
    (compute csharp p a b budget verified).points =
      if budget = 0 ∨ verified = true then [] else reference p a b (List.range (min p p.size)) := by
  unfold compute
  dsimp only
  split
  · rfl
  · simpa only [List.nil_append, List.range_eq_range'] using
      run_erasure csharp p a b (min p p.size) (min p p.size) 0 []

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (budget : Nat) (verified : Bool) :
    (compute false p a b budget verified).points = (compute true p a b budget verified).points := by
  rw [source_points, source_points]

end Cryptopals.SEAPointScanProgram
