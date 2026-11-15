import MD4Path55

set_option autoImplicit false

namespace Cryptopals.MD4PaperTable55

open MD4Path55

/-- Independently transcribed from the visually inspected primary Table 6,
printed page 16. Bit indices below are converted to the source zero base. -/
def printed : List BitCondition := [
  ⟨0, 6, true, 48, 6⟩,
  ⟨1, 6, true, 49, 0⟩,
  ⟨1, 7, true, 0, 7⟩,
  ⟨1, 10, true, 0, 10⟩,
  ⟨2, 6, false, 49, 0⟩,
  ⟨2, 7, false, 49, 0⟩,
  ⟨2, 10, true, 49, 0⟩,
  ⟨2, 25, true, 1, 25⟩,
  ⟨3, 6, false, 49, 0⟩,
  ⟨3, 7, true, 49, 0⟩,
  ⟨3, 10, true, 49, 0⟩,
  ⟨3, 25, true, 49, 0⟩,
  ⟨4, 7, false, 49, 0⟩,
  ⟨4, 10, false, 49, 0⟩,
  ⟨4, 25, true, 49, 0⟩,
  ⟨4, 13, true, 3, 13⟩,
  ⟨5, 13, true, 49, 0⟩,
  ⟨5, 18, true, 4, 18⟩,
  ⟨5, 19, true, 4, 19⟩,
  ⟨5, 20, true, 4, 20⟩,
  ⟨5, 21, true, 4, 21⟩,
  ⟨5, 25, false, 49, 0⟩,
  ⟨6, 12, true, 5, 12⟩,
  ⟨6, 13, true, 49, 0⟩,
  ⟨6, 14, true, 5, 14⟩,
  ⟨6, 18, true, 49, 0⟩,
  ⟨6, 19, true, 49, 0⟩,
  ⟨6, 20, false, 49, 0⟩,
  ⟨6, 21, true, 49, 0⟩,
  ⟨7, 12, false, 49, 0⟩,
  ⟨7, 13, false, 49, 0⟩,
  ⟨7, 14, true, 49, 0⟩,
  ⟨7, 16, true, 6, 16⟩,
  ⟨7, 18, true, 49, 0⟩,
  ⟨7, 19, true, 49, 0⟩,
  ⟨7, 20, true, 49, 0⟩,
  ⟨7, 21, true, 49, 0⟩,
  ⟨8, 12, false, 49, 0⟩,
  ⟨8, 13, false, 49, 0⟩,
  ⟨8, 14, false, 49, 0⟩,
  ⟨8, 16, true, 49, 0⟩,
  ⟨8, 18, true, 49, 0⟩,
  ⟨8, 19, true, 49, 0⟩,
  ⟨8, 20, true, 49, 0⟩,
  ⟨8, 22, true, 7, 22⟩,
  ⟨8, 25, true, 7, 25⟩,
  ⟨9, 12, false, 49, 0⟩,
  ⟨9, 13, false, 49, 0⟩,
  ⟨9, 14, false, 49, 0⟩,
  ⟨9, 16, true, 49, 0⟩,
  ⟨9, 19, true, 49, 0⟩,
  ⟨9, 20, false, 49, 0⟩,
  ⟨9, 21, false, 49, 0⟩,
  ⟨9, 22, true, 49, 0⟩,
  ⟨9, 25, false, 49, 0⟩,
  ⟨9, 29, true, 8, 29⟩,
  ⟨10, 16, false, 49, 0⟩,
  ⟨10, 19, true, 49, 0⟩,
  ⟨10, 20, true, 49, 0⟩,
  ⟨10, 21, true, 49, 0⟩,
  ⟨10, 22, true, 49, 0⟩,
  ⟨10, 25, true, 49, 0⟩,
  ⟨10, 29, false, 49, 0⟩,
  ⟨10, 31, true, 9, 31⟩,
  ⟨11, 19, true, 49, 0⟩,
  ⟨11, 20, false, 49, 0⟩,
  ⟨11, 21, false, 49, 0⟩,
  ⟨11, 22, true, 10, 22⟩,
  ⟨11, 25, false, 49, 0⟩,
  ⟨11, 29, true, 49, 0⟩,
  ⟨11, 31, true, 49, 0⟩,
  ⟨12, 22, true, 49, 0⟩,
  ⟨12, 25, true, 49, 0⟩,
  ⟨12, 26, true, 11, 26⟩,
  ⟨12, 28, true, 11, 28⟩,
  ⟨12, 29, false, 49, 0⟩,
  ⟨12, 31, true, 49, 0⟩,
  ⟨13, 22, true, 49, 0⟩,
  ⟨13, 25, true, 49, 0⟩,
  ⟨13, 26, false, 49, 0⟩,
  ⟨13, 28, false, 49, 0⟩,
  ⟨13, 29, true, 49, 0⟩,
  ⟨13, 31, false, 49, 0⟩,
  ⟨14, 18, true, 13, 18⟩,
  ⟨14, 22, false, 49, 0⟩,
  ⟨14, 25, false, 49, 0⟩,
  ⟨14, 26, true, 49, 0⟩,
  ⟨14, 28, true, 49, 0⟩,
  ⟨14, 29, true, 49, 0⟩,
  ⟨15, 18, true, 49, 0⟩,
  ⟨15, 25, true, 14, 25⟩,
  ⟨15, 25, false, 49, 0⟩,
  ⟨15, 26, false, 49, 0⟩,
  ⟨15, 28, false, 49, 0⟩,
  ⟨15, 29, true, 49, 0⟩,
  ⟨16, 18, true, 14, 18⟩,
  ⟨16, 25, false, 49, 0⟩,
  ⟨16, 26, true, 49, 0⟩,
  ⟨16, 28, false, 49, 0⟩,
  ⟨16, 31, false, 49, 0⟩,
  ⟨17, 18, true, 16, 18⟩,
  ⟨17, 25, true, 15, 25⟩,
  ⟨17, 26, true, 15, 26⟩,
  ⟨17, 28, true, 15, 28⟩,
  ⟨17, 31, true, 15, 31⟩,
  ⟨18, 25, true, 17, 25⟩,
  ⟨18, 26, true, 17, 26⟩,
  ⟨18, 28, true, 17, 28⟩,
  ⟨18, 29, true, 17, 29⟩,
  ⟨18, 31, true, 17, 31⟩,
  ⟨19, 28, true, 18, 28⟩,
  ⟨19, 29, false, 49, 0⟩,
  ⟨19, 31, true, 49, 0⟩,
  ⟨20, 28, false, 49, 0⟩,
  ⟨20, 31, false, 49, 0⟩,
  ⟨21, 28, true, 19, 28⟩,
  ⟨22, 28, true, 21, 28⟩,
  ⟨22, 29, false, 21, 29⟩,
  ⟨22, 31, false, 21, 31⟩,
  ⟨35, 31, false, 49, 0⟩,
  ⟨36, 31, false, 49, 0⟩,
  ⟨8, 21, false, 49, 0⟩
]

def code (condition : BitCondition) : Nat × Nat × Bool × Nat × Nat :=
  (condition.lhsStep, condition.lhsBit, condition.equal, condition.rhsStep, condition.rhsBit)

private theorem code_eq (left right : BitCondition) : code left = code right ↔ left = right := by
  cases left
  cases right
  simp [code]

def same (left right : BitCondition) : Bool := decide (code left = code right)

private theorem same_eq (left right : BitCondition) : same left right = true ↔ left = right := by
  simpa only [same, decide_eq_true_eq] using code_eq left right

theorem printed_count : printed.length = 122 := by decide

theorem source_count : allConditions.length = printed.length + 4 := by
  rw [MD4Path55.implemented_path_has_126_conditions, printed_count]

set_option maxRecDepth 4096 in
theorem printed_covered :
    printed.all (fun condition => allConditions.any (fun actual => same condition actual)) = true := by
  decide +kernel

private theorem covered_implies (conditions : List BitCondition)
    (covered : conditions.all (fun condition => allConditions.any (fun actual => same condition actual)) = true)
    (block : Vector (BitVec 32) 16) (path : allConditions.all (holds block) = true) :
    conditions.all (holds block) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨actual, actualMember, equal⟩ := List.any_eq_true.mp ((List.all_eq_true.mp covered) condition member)
  have equalConditions := (same_eq condition actual).mp equal
  subst actual
  exact (List.all_eq_true.mp path) condition actualMember

theorem full_source_implies_printed (block : Vector (BitVec 32) 16)
    (path : allConditions.all (holds block) = true) : printed.all (holds block) = true :=
  covered_implies printed printed_covered block path

def naitoCorrections : List BitCondition :=
  [⟨15, 31, true, 14, 31⟩, ⟨20, 29, true, 49, 0⟩]

/-- The corrected paper path excludes the two a5 source-only shields. -/
def corrected : List BitCondition := printed ++ naitoCorrections

theorem corrected_count : corrected.length = 124 := by
  simp only [corrected, List.length_append, printed_count]
  rfl

set_option maxRecDepth 4096 in
theorem corrected_covered :
    corrected.all (fun condition => allConditions.any (fun actual => same condition actual)) = true := by
  decide +kernel

theorem full_source_implies_corrected (block : Vector (BitVec 32) 16)
    (path : allConditions.all (holds block) = true) : corrected.all (holds block) = true :=
  covered_implies corrected corrected_covered block path

end Cryptopals.MD4PaperTable55
