import Mathlib.Data.Int.ModEq
import Mathlib.Tactic

set_option autoImplicit false

/-! The signed two-list matching branch in the Python and C# SEA
controllers.  The first right-list representative and its translate by one
CRT period cover the unique trace in the Hasse interval. -/
namespace Cryptopals.SEAControllerTwoList

/-- With a CRT period wider than twice the trace interval, a representative
in the source two-list window needs at most one negative-period shift. -/
theorem signed_pair_covers_bounded_trace
    (actual first period bound : Int)
    (_periodPositive : 0 < period) (wide : 2 * bound < period)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (firstLower : -period ≤ 2 * first)
    (firstUpper : 2 * first < 3 * period)
    (congruent : first % period = actual % period) :
    actual = first ∨ actual = first - period := by
  have differenceMod : (first - actual) % period = 0 := by
    simp [Int.sub_emod, congruent]
  have differenceLower : -period < first - actual := by omega
  have differenceUpper : first - actual < 2 * period := by omega
  by_cases negative : first - actual < 0
  · have translated : (first - actual + period) % period = 0 := by
      rw [Int.add_emod_right]
      exact differenceMod
    have canonical : (first - actual + period) % period =
        first - actual + period :=
      Int.emod_eq_of_lt (by omega) (by omega)
    omega
  by_cases small : first - actual < period
  · have canonical : (first - actual) % period = first - actual :=
      Int.emod_eq_of_lt (by omega) small
    omega
  · have translated : (first - actual - period) % period = 0 := by
      rw [Int.sub_emod_right]
      exact differenceMod
    have canonical : (first - actual - period) % period =
        first - actual - period :=
      Int.emod_eq_of_lt (by omega) (by omega)
    omega

/-- The source's centered left representative and nonnegative first right
representative put their CRT candidate in the two-lift window.  This is
independent of the curve point used for the group collision test. -/
theorem first_signed_candidate_window
    (trace modulus leftMod rightMod left right : Int)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 < leftMod) (rightPositive : 0 < rightMod)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (leftLower : -leftMod ≤ 2 * left)
    (leftUpper : 2 * left ≤ leftMod)
    (rightNonnegative : 0 ≤ right) (rightUnder : right < rightMod) :
    -(modulus * leftMod * rightMod) ≤
      2 * (trace + modulus * (rightMod * left + leftMod * right)) ∧
      2 * (trace + modulus * (rightMod * left + leftMod * right)) <
        3 * (modulus * leftMod * rightMod) := by
  have scaleLeft : 0 ≤ modulus * rightMod := by positivity
  have scaleRight : 0 ≤ modulus * leftMod := by positivity
  have lowerProduct := mul_le_mul_of_nonneg_left leftLower scaleLeft
  have upperProduct := mul_le_mul_of_nonneg_left leftUpper scaleLeft
  have rightProduct := mul_le_mul_of_nonneg_left rightNonnegative scaleRight
  have rightLimit : right ≤ rightMod - 1 := by omega
  have rightUpperProduct :=
    mul_le_mul_of_nonneg_left rightLimit scaleRight
  have leftAtLeastOne : 1 ≤ leftMod := by omega
  have extra := mul_le_mul_of_nonneg_left leftAtLeastOne
    (by omega : 0 ≤ 2 * modulus)
  constructor <;> nlinarith

/-- If each side's modular inverse produced the actual group residue,
the full signed CRT candidate and its period translate include the true
bounded trace.  The point collision and budget logic still need a separate
source-loop refinement. -/
theorem source_signed_pair_complete
    (actual trace modulus leftMod rightMod left right bound : Int)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 < leftMod) (rightPositive : 0 < rightMod)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (leftLower : -leftMod ≤ 2 * left)
    (leftUpper : 2 * left ≤ leftMod)
    (rightNonnegative : 0 ≤ right) (rightUnder : right < rightMod)
    (coprimeLeft : modulus.natAbs.Coprime leftMod.natAbs)
    (coprimeRight : (modulus * leftMod).natAbs.Coprime rightMod.natAbs)
    (baseCorrect : actual % modulus = trace % modulus)
    (leftCorrect : actual % leftMod =
      (trace + modulus * rightMod * left) % leftMod)
    (rightCorrect : actual % rightMod =
      (trace + modulus * leftMod * right) % rightMod)
    (wide : 2 * bound < modulus * leftMod * rightMod)
    (lower : -bound ≤ actual) (upper : actual ≤ bound) :
    let first := trace + modulus * (rightMod * left + leftMod * right)
    let period := modulus * leftMod * rightMod
    actual = first ∨ actual = first - period := by
  let first := trace + modulus * (rightMod * left + leftMod * right)
  let period := modulus * leftMod * rightMod
  have periodPositive : 0 < period := by
    dsimp [period]
    positivity
  have window := first_signed_candidate_window trace modulus
    leftMod rightMod left right modulusPositive leftPositive
    rightPositive traceNonnegative traceUnder leftLower leftUpper
    rightNonnegative rightUnder
  have baseMatch : actual % modulus = first % modulus := by
    rw [baseCorrect]
    calc
      trace % modulus =
          (trace + (rightMod * left + leftMod * right) * modulus) % modulus := by
            rw [Int.add_mul_emod_self_right]
      _ = first % modulus := by congr 1; dsimp [first]; ring
  have leftMatch : actual % leftMod = first % leftMod := by
    calc
      actual % leftMod =
          (trace + modulus * rightMod * left) % leftMod := leftCorrect
      _ = ((trace + modulus * rightMod * left) +
            (modulus * right) * leftMod) % leftMod := by
          rw [Int.add_mul_emod_self_right]
      _ = first % leftMod := by congr 1; dsimp [first]; ring
  have rightMatch : actual % rightMod = first % rightMod := by
    calc
      actual % rightMod =
          (trace + modulus * leftMod * right) % rightMod := rightCorrect
      _ = ((trace + modulus * leftMod * right) +
            (modulus * left) * rightMod) % rightMod := by
          rw [Int.add_mul_emod_self_right]
      _ = first % rightMod := by congr 1; dsimp [first]; ring
  have combinedLeft : actual ≡ first [ZMOD modulus * leftMod] :=
    (Int.modEq_and_modEq_iff_modEq_mul coprimeLeft).mp
      ⟨baseMatch, leftMatch⟩
  have combined : actual ≡ first [ZMOD period] := by
    apply (Int.modEq_and_modEq_iff_modEq_mul coprimeRight).mp
    exact ⟨combinedLeft, rightMatch⟩
  have congruent : first % period = actual % period := combined.eq.symm
  exact signed_pair_covers_bounded_trace actual first period bound
    periodPositive wide lower upper window.1 window.2 congruent

/-- The exact order equation forces the full-point bucket collision for
any represented trace.  It works with the point at infinity and with
small-order points; no injectivity assumption is needed for completeness. -/
theorem represented_trace_collides {G : Type*} [AddCommGroup G]
    (point : G) (field actual trace modulus leftMod rightMod left right : Int)
    (order : (field + 1 - actual) • point = 0)
    (represented : actual =
      trace + modulus * (rightMod * left + leftMod * right)) :
    (field + 1 - trace) • point -
      left • ((modulus * rightMod) • point) =
        right • ((modulus * leftMod) • point) := by
  have scalarEq : field + 1 - trace =
      (field + 1 - actual) +
        left * (modulus * rightMod) +
        right * (modulus * leftMod) := by
    rw [represented]
    ring
  rw [scalarEq, add_zsmul, add_zsmul, mul_zsmul, mul_zsmul, order]
  simp [mul_zsmul]

/-- The two right-list entries used by the hosts, `r` and `r-m₂`,
guarantee a collision for the true trace once its modular restrictions
and the selected prime product are sound. -/
theorem signed_pair_has_true_collision {G : Type*} [AddCommGroup G]
    (point : G)
    (field actual trace modulus leftMod rightMod left right bound : Int)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 < leftMod) (rightPositive : 0 < rightMod)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (leftLower : -leftMod ≤ 2 * left)
    (leftUpper : 2 * left ≤ leftMod)
    (rightNonnegative : 0 ≤ right) (rightUnder : right < rightMod)
    (coprimeLeft : modulus.natAbs.Coprime leftMod.natAbs)
    (coprimeRight : (modulus * leftMod).natAbs.Coprime rightMod.natAbs)
    (baseCorrect : actual % modulus = trace % modulus)
    (leftCorrect : actual % leftMod =
      (trace + modulus * rightMod * left) % leftMod)
    (rightCorrect : actual % rightMod =
      (trace + modulus * leftMod * right) % rightMod)
    (wide : 2 * bound < modulus * leftMod * rightMod)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (order : (field + 1 - actual) • point = 0) :
    let q := (field + 1 - trace) • point
    let g1 := (modulus * rightMod) • point
    let g2 := (modulus * leftMod) • point
    q - left • g1 = right • g2 ∨
      q - left • g1 = (right - rightMod) • g2 := by
  obtain first | second := source_signed_pair_complete actual trace modulus
    leftMod rightMod left right bound modulusPositive leftPositive
    rightPositive traceNonnegative traceUnder leftLower leftUpper
    rightNonnegative rightUnder coprimeLeft coprimeRight baseCorrect
    leftCorrect rightCorrect wide lower upper
  · left
    exact represented_trace_collides point field actual trace modulus
      leftMod rightMod left right order first
  · right
    have represented : actual = trace + modulus *
        (rightMod * left + leftMod * (right - rightMod)) := by
      rw [second]
      ring
    exact represented_trace_collides point field actual trace modulus
      leftMod rightMod left (right - rightMod) order represented

/-- The arithmetic representative and its point collision stay paired.
This is the witness required to prove that a complete bucket scan inserts
the actual trace, rather than merely finding some colliding value. -/
theorem signed_pair_has_true_witness {G : Type*} [AddCommGroup G]
    (point : G)
    (field actual trace modulus leftMod rightMod left right bound : Int)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 < leftMod) (rightPositive : 0 < rightMod)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (leftLower : -leftMod ≤ 2 * left)
    (leftUpper : 2 * left ≤ leftMod)
    (rightNonnegative : 0 ≤ right) (rightUnder : right < rightMod)
    (coprimeLeft : modulus.natAbs.Coprime leftMod.natAbs)
    (coprimeRight : (modulus * leftMod).natAbs.Coprime rightMod.natAbs)
    (baseCorrect : actual % modulus = trace % modulus)
    (leftCorrect : actual % leftMod =
      (trace + modulus * rightMod * left) % leftMod)
    (rightCorrect : actual % rightMod =
      (trace + modulus * leftMod * right) % rightMod)
    (wide : 2 * bound < modulus * leftMod * rightMod)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (order : (field + 1 - actual) • point = 0) :
    let first := trace + modulus * (rightMod * left + leftMod * right)
    let q := (field + 1 - trace) • point
    let g1 := (modulus * rightMod) • point
    let g2 := (modulus * leftMod) • point
    (actual = first ∧ q - left • g1 = right • g2) ∨
      (actual = first - modulus * leftMod * rightMod ∧
        q - left • g1 = (right - rightMod) • g2) := by
  obtain first | second := source_signed_pair_complete actual trace modulus
    leftMod rightMod left right bound modulusPositive leftPositive
    rightPositive traceNonnegative traceUnder leftLower leftUpper
    rightNonnegative rightUnder coprimeLeft coprimeRight baseCorrect
    leftCorrect rightCorrect wide lower upper
  · exact Or.inl ⟨first,
      represented_trace_collides point field actual trace modulus
        leftMod rightMod left right order first⟩
  · have represented : actual = trace + modulus *
        (rightMod * left + leftMod * (right - rightMod)) := by
      rw [second]
      ring
    exact Or.inr ⟨second,
      represented_trace_collides point field actual trace modulus
        leftMod rightMod left (right - rightMod) order represented⟩

end Cryptopals.SEAControllerTwoList
