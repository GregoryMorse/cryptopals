import RC4ReferenceIntegerModel

/-! The exponentiation-by-squaring state transition used for reference
    weights in Python and C#. The accumulator invariant proves it equals
    ordinary integer power for every nonnegative exponent. -/
namespace Cryptopals.RC4ReferencePowerLoop

def powerLoop (acc base : Int) (exponent : Nat) : Int :=
  if zero : exponent = 0 then acc
  else
    powerLoop
      (if exponent % 2 = 0 then acc else acc * base)
      (base * base) (exponent / 2)
termination_by exponent
decreasing_by omega

def powerManual (base : Int) (exponent : Nat) : Int :=
  powerLoop 1 base exponent

theorem power_loop_correct (acc base : Int) (exponent : Nat) :
    powerLoop acc base exponent = acc * base ^ exponent := by
  induction exponent using Nat.strongRecOn generalizing acc base with
  | ind exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoop]
      · rw [powerLoop, dite_eq_right zero]
        rw [ih (exponent / 2) (by omega)]
        have square : (base * base) ^ (exponent / 2) =
            base ^ (2 * (exponent / 2)) := by
          rw [← sq, pow_mul]
        rw [square]
        by_cases even : exponent % 2 = 0
        · rw [ite_eq_left even]
          rw [show 2 * (exponent / 2) = exponent by omega]
        · rw [ite_eq_right even]
          calc
            acc * base * base ^ (2 * (exponent / 2)) =
                acc * base ^ (2 * (exponent / 2) + 1) := by
                  rw [pow_succ]
                  ring
            _ = acc * base ^ exponent := by
              rw [show 2 * (exponent / 2) + 1 = exponent by omega]

theorem power_manual_correct (base : Int) (exponent : Nat) :
    powerManual base exponent = base ^ exponent := by
  simpa [powerManual] using power_loop_correct 1 base exponent

def polynomialTerm (u d : Int) (i : Nat) : Int :=
  ((45045 / (2 * i + 1) : Nat) : Int) *
    powerManual u (2 * i + 1) * powerManual d (14 - 2 * i)

def polynomialLoop (u d : Int) (steps : Nat) : Int :=
  (List.range steps).foldl (fun acc i => acc + polynomialTerm u d i) 0

private theorem foldl_terms (u d : Int) (items : List Nat) (acc : Int) :
    items.foldl (fun total i => total + polynomialTerm u d i) acc =
      acc + (items.map (polynomialTerm u d)).sum := by
  induction items generalizing acc with
  | nil => simp
  | cons head tail ih =>
      simp only [List.foldl_cons, List.map_cons, List.sum_cons]
      rw [ih]
      ring

theorem polynomial_loop_correct (u d : Int) (steps : Nat) :
    polynomialLoop u d steps =
      ∑ i ∈ Finset.range steps,
        ((45045 / (2 * i + 1) : Nat) : Int) *
          u ^ (2 * i + 1) * d ^ (14 - 2 * i) := by
  have list_sum : ∀ n : Nat,
      ((List.range n).map (polynomialTerm u d)).sum =
        ∑ i ∈ Finset.range n, polynomialTerm u d i := by
    intro n
    induction n with
    | zero => simp
    | succ n ih =>
        rw [List.range_succ, List.map_append, List.sum_append, ih,
          Finset.sum_range_succ]
        simp
  calc
    polynomialLoop u d steps =
        ((List.range steps).map (polynomialTerm u d)).sum := by
          simp only [polynomialLoop, foldl_terms, zero_add]
    _ = ∑ i ∈ Finset.range steps, polynomialTerm u d i := list_sum steps
    _ = _ := by simp only [polynomialTerm, power_manual_correct]

theorem eight_term_numerator_eq_model (count : Nat) :
    2 * polynomialLoop ((count : Int) - 137438953472)
        ((count : Int) + 137438953472) 8 =
      Cryptopals.RC4ReferenceIntegerModel.polynomialNumerator count := by
  simp [polynomial_loop_correct,
    Cryptopals.RC4ReferenceIntegerModel.polynomialNumerator]

def loopWeight (count : Nat) : Int :=
  let u : Int := count - 137438953472
  let d : Int := count + 137438953472
  (2 * polynomialLoop u d 8 * 2 ^ 96) /
    (45045 * powerManual d 15)

theorem loop_weight_eq_host (count : Nat) :
    loopWeight count = Cryptopals.RC4ReferenceIntegerModel.hostWeight count := by
  change (2 * polynomialLoop ((count : Int) - 137438953472)
      ((count : Int) + 137438953472) 8 * 2 ^ 96) /
      (45045 * powerManual ((count : Int) + 137438953472) 15) =
    (Cryptopals.RC4ReferenceIntegerModel.polynomialNumerator count * 2 ^ 96) /
      (45045 * ((count : Int) + 137438953472) ^ 15)
  rw [power_manual_correct, ← eight_term_numerator_eq_model]

theorem loop_weight_eq_certified_model (count : Nat) :
    loopWeight count = Cryptopals.RC4ReferenceFixedWeight.weight count := by
  rw [loop_weight_eq_host,
    Cryptopals.RC4ReferenceIntegerModel.host_weight_eq_model]

def scoreLoop (counts referenceCount : Fin 256 → Nat)
    (candidate : Fin 256) : Int :=
  (List.finRange 256).foldl
    (fun acc value => acc +
      (counts (value ^^^ candidate) : Int) * loopWeight (referenceCount value)) 0

theorem score_loop_eq_host (counts referenceCount : Fin 256 → Nat)
    (candidate : Fin 256) :
    scoreLoop counts referenceCount candidate =
      Cryptopals.RC4ReferenceIntegerModel.hostScore
        counts referenceCount candidate := by
  let term : Fin 256 → Int := fun value =>
    (counts (value ^^^ candidate) : Int) * loopWeight (referenceCount value)
  have fold_sum : ∀ (items : List (Fin 256)) (acc : Int),
      items.foldl (fun total value => total + term value) acc =
        acc + (items.map term).sum := by
    intro items
    induction items with
    | nil => simp
    | cons head tail ih =>
        intro acc
        simp only [List.foldl_cons, List.map_cons, List.sum_cons]
        rw [ih]
        ring
  calc
    scoreLoop counts referenceCount candidate =
        ((List.finRange 256).map term).sum := by
          change (List.finRange 256).foldl
            (fun acc value => acc + term value) 0 = _
          simpa using fold_sum (List.finRange 256) 0
    _ = ∑ value : Fin 256, term value := by
      rw [← List.sum_toFinset term (List.nodup_finRange 256),
        List.toFinset_finRange]
    _ = Cryptopals.RC4ReferenceIntegerModel.hostScore
        counts referenceCount candidate := by
          simp only [term, loop_weight_eq_host,
            Cryptopals.RC4ReferenceIntegerModel.hostScore]

end Cryptopals.RC4ReferencePowerLoop
