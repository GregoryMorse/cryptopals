import SEAEtaHostFiberBridge
import SEAThreeEtaParameter

set_option autoImplicit false

/-! Small exact certificates for the level-three eta generator. Expanding
the entire fixed-precision array at once exceeds Lean's normal heartbeat
budget, so we reduce its coefficient recurrences one stage at a time. -/
namespace Cryptopals.SEAThreeEtaGenerated

theorem source_s_three : Cryptopals.SEAEtaParameters.sourceS 3 = 6 := by
  have witness : ∃ n : Nat, ((n + 1) * (3 - 1)) % 12 = 0 :=
    ⟨11, by decide⟩
  have h : Nat.find witness = 5 := by
    apply (Nat.find_eq_iff witness).mpr
    constructor
    · decide
    · intro n hn
      interval_cases n <;> decide
  change Nat.find witness + 1 = 6
  omega

theorem source_v_three : Cryptopals.SEAEtaParameters.sourceV 3 = 1 := by
  unfold Cryptopals.SEAEtaParameters.sourceV
  rw [source_s_three]

theorem leading_generated_row (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 0 0 = 1 := by
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 0 0 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  simp [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell, base]

theorem eta_zero : Cryptopals.SEAEtaSourceLoop.whileCell 15 0 = 1 := by
  rw [Cryptopals.SEAEtaSourceLoop.while_cell_correct 15 0 (by decide) (by decide)]
  simpa [Cryptopals.SEAEtaFormalUnit.etaCoefficients,
    Cryptopals.SEAEtaSourceLoop.eulerCoefficient] using
    (Cryptopals.SEAEtaFormalUnit.eta_constant (R := Int))

theorem eta_one : Cryptopals.SEAEtaSourceLoop.whileCell 15 1 = -1 := by
  rw [Cryptopals.SEAEtaSourceLoop.while_cell_correct 15 1 (by decide) (by decide)]
  simpa [Cryptopals.SEAEtaSourceLoop.lowerExponent] using
    (Cryptopals.SEAEtaSourceLoop.lower_coefficient 1)

theorem eta_two : Cryptopals.SEAEtaSourceLoop.whileCell 15 2 = -1 := by
  rw [Cryptopals.SEAEtaSourceLoop.while_cell_correct 15 2 (by decide) (by decide)]
  simpa [Cryptopals.SEAEtaSourceLoop.upperExponent] using
    (Cryptopals.SEAEtaSourceLoop.upper_coefficient 1)

theorem eta_three : Cryptopals.SEAEtaSourceLoop.whileCell 15 3 = 0 := by
  rw [Cryptopals.SEAEtaSourceLoop.while_cell_correct 15 3 (by decide) (by decide)]
  have outside : (3 : Nat) ∉ Set.range pentagonal := by
    rintro ⟨k, hk⟩
    have equation : k * (3 * k - 1) = 6 := by
      nlinarith [two_mul_natCast_pentagonal k]
    have low : -1 ≤ k := by nlinarith [sq_nonneg (k + 2)]
    have high : k ≤ 1 := by nlinarith [sq_nonneg (k - 2)]
    interval_cases k <;> norm_num at equation
  exact PowerSeries.coeff_pentagonalSeries_eq_zero Int outside

theorem eta_four : Cryptopals.SEAEtaSourceLoop.whileCell 15 4 = 0 := by
  rw [Cryptopals.SEAEtaSourceLoop.while_cell_correct 15 4 (by decide) (by decide)]
  have outside : (4 : Nat) ∉ Set.range pentagonal := by
    rintro ⟨k, hk⟩
    have equation : k * (3 * k - 1) = 8 := by
      nlinarith [two_mul_natCast_pentagonal k]
    have low : -1 ≤ k := by nlinarith [sq_nonneg (k + 2)]
    have high : k ≤ 1 := by nlinarith [sq_nonneg (k - 2)]
    interval_cases k <;> norm_num at equation
  exact PowerSeries.coeff_pentagonalSeries_eq_zero Int outside

private def substituted (n : Nat) : Int :=
  Cryptopals.SEAEtaPhase.finitePrefix
    (Cryptopals.SEAEtaSubstitution.sourceSubstitute (R := Int) 15 3) 15 n

private noncomputable def inverseSub (n : Nat) : Int :=
  Cryptopals.SEAEtaPhase.inverseUnitCoefficient substituted n

private theorem substituted_zero : substituted 0 = 1 := by
  simp [substituted, Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute, eta_zero]

private theorem substituted_one : substituted 1 = 0 := by
  simp [substituted, Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute]

private theorem substituted_two : substituted 2 = 0 := by
  simp [substituted, Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute]

private theorem substituted_three : substituted 3 = -1 := by
  simp [substituted, Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute, eta_one]

private theorem substituted_four : substituted 4 = 0 := by
  simp [substituted, Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute]

private theorem inverse_sub_zero : inverseSub 0 = 1 := by
  simp [inverseSub, Cryptopals.SEAEtaPhase.inverseUnitCoefficient]

private theorem inverse_sub_one : inverseSub 1 = 0 := by
  norm_num [inverseSub, Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    Fin.sum_univ_succ, substituted_one]

private theorem inverse_sub_two : inverseSub 2 = 0 := by
  norm_num [inverseSub, Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    Fin.sum_univ_succ, substituted_one, substituted_two]

private theorem inverse_sub_three : inverseSub 3 = 1 := by
  change Cryptopals.SEAEtaPhase.inverseUnitCoefficient substituted 3 = 1
  rw [Cryptopals.SEAEtaPhase.inverse_unit_coefficient_succ]
  change -(∑ j ∈ Finset.range 3, inverseSub j * substituted (3 - j)) = 1
  norm_num [Finset.sum_range_succ,
    inverse_sub_zero, inverse_sub_one, inverse_sub_two,
    substituted_one, substituted_two, substituted_three]

private theorem inverse_sub_four : inverseSub 4 = 0 := by
  change Cryptopals.SEAEtaPhase.inverseUnitCoefficient substituted 4 = 0
  rw [Cryptopals.SEAEtaPhase.inverse_unit_coefficient_succ]
  change -(∑ j ∈ Finset.range 4, inverseSub j * substituted (4 - j)) = 0
  norm_num [Finset.sum_range_succ,
    inverse_sub_zero, inverse_sub_one, inverse_sub_two, inverse_sub_three,
    substituted_one, substituted_two, substituted_three, substituted_four]

theorem quotient_one : Cryptopals.SEAEtaFormalUnit.sourceQuotientCell
    (R := Int) 15 3 1 = -1 := by
  norm_num [Cryptopals.SEAEtaFormalUnit.sourceQuotientCell,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute,
    eta_zero, eta_one]

theorem quotient_zero : Cryptopals.SEAEtaFormalUnit.sourceQuotientCell
    (R := Int) 15 3 0 = 1 := by
  norm_num [Cryptopals.SEAEtaFormalUnit.sourceQuotientCell,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    eta_zero]

theorem quotient_two : Cryptopals.SEAEtaFormalUnit.sourceQuotientCell
    (R := Int) 15 3 2 = -1 := by
  norm_num [Cryptopals.SEAEtaFormalUnit.sourceQuotientCell,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ,
    Fin.sum_univ_succ,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    Cryptopals.SEAEtaSubstitution.sourceSubstitute,
    eta_zero, eta_one, eta_two]

theorem quotient_three : Cryptopals.SEAEtaFormalUnit.sourceQuotientCell
    (R := Int) 15 3 3 = 1 := by
  change Cryptopals.SEAEtaPhase.convolutionCoefficient
    (Cryptopals.SEAEtaPhase.finitePrefix
      (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell 15 k : Int)) 15)
    inverseSub 3 = 1
  norm_num [Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ, Cryptopals.SEAEtaPhase.finitePrefix,
    eta_zero, eta_one, eta_two, eta_three,
    inverse_sub_zero, inverse_sub_one, inverse_sub_two, inverse_sub_three]

theorem quotient_four : Cryptopals.SEAEtaFormalUnit.sourceQuotientCell
    (R := Int) 15 3 4 = -1 := by
  change Cryptopals.SEAEtaPhase.convolutionCoefficient
    (Cryptopals.SEAEtaPhase.finitePrefix
      (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell 15 k : Int)) 15)
    inverseSub 4 = -1
  norm_num [Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ, Cryptopals.SEAEtaPhase.finitePrefix,
    eta_zero, eta_one, eta_two, eta_three, eta_four,
    inverse_sub_zero, inverse_sub_one, inverse_sub_two,
    inverse_sub_three, inverse_sub_four]

theorem power_first (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base degree 1 =
      (degree : Int) * base 1 := by
  induction degree with
  | zero => simp [Cryptopals.SEAEtaPowerStreams.powerStream,
      Cryptopals.SEAEtaPowerStreams.oneStream]
  | succ degree ih =>
      simp only [Cryptopals.SEAEtaPowerStreams.powerStream,
        Cryptopals.SEAEtaPhase.convolutionCoefficient]
      simp [Finset.sum_range_succ, constant,
        Cryptopals.SEAEtaJTriangular.power_stream_constant_one,
        ih]
      ring

theorem power_second_step (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base (degree + 1) 2 =
      Cryptopals.SEAEtaPowerStreams.powerStream base degree 2 +
        (degree : Int) * base 1 * base 1 + base 2 := by
  simp only [Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient]
  simp [Finset.sum_range_succ, constant,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one,
    power_first]
  ring

theorem power_second (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base degree 2 =
      (degree : Int) * base 2 +
        (Nat.choose degree 2 : Int) * base 1 ^ 2 := by
  induction degree with
  | zero => simp [Cryptopals.SEAEtaPowerStreams.powerStream,
      Cryptopals.SEAEtaPowerStreams.oneStream]
  | succ degree ih =>
      rw [power_second_step base constant degree, ih]
      have pascal : Nat.choose (degree + 1) 2 =
          Nat.choose degree 2 + degree := by
        simp [Nat.choose_succ_succ, Nat.choose_one_right, add_comm]
      rw [pascal]
      push_cast
      ring

theorem power_third_step (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base (degree + 1) 3 =
      Cryptopals.SEAEtaPowerStreams.powerStream base degree 3 +
        Cryptopals.SEAEtaPowerStreams.powerStream base degree 2 * base 1 +
        (degree : Int) * base 1 * base 2 + base 3 := by
  simp only [Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient]
  simp [Finset.sum_range_succ, constant,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one,
    power_first]
  ring

theorem power_third (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base degree 3 =
      (degree : Int) * base 3 +
        2 * (Nat.choose degree 2 : Int) * base 1 * base 2 +
        (Nat.choose degree 3 : Int) * base 1 ^ 3 := by
  induction degree with
  | zero => simp [Cryptopals.SEAEtaPowerStreams.powerStream,
      Cryptopals.SEAEtaPowerStreams.oneStream]
  | succ degree ih =>
      rw [power_third_step base constant degree, ih,
        power_second base constant degree]
      have choose2 : Nat.choose (degree + 1) 2 =
          Nat.choose degree 2 + degree := by
        simp [Nat.choose_succ_succ, Nat.choose_one_right, add_comm]
      have choose3 : Nat.choose (degree + 1) 3 =
          Nat.choose degree 3 + Nat.choose degree 2 := by
        simp [Nat.choose_succ_succ, add_comm]
      rw [choose2, choose3]
      push_cast
      ring

theorem power_fourth_step (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base (degree + 1) 4 =
      Cryptopals.SEAEtaPowerStreams.powerStream base degree 4 +
        Cryptopals.SEAEtaPowerStreams.powerStream base degree 3 * base 1 +
        Cryptopals.SEAEtaPowerStreams.powerStream base degree 2 * base 2 +
        (degree : Int) * base 1 * base 3 + base 4 := by
  simp only [Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient]
  simp [Finset.sum_range_succ, constant,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one,
    power_first]
  ring

theorem power_fourth (base : Nat → Int) (constant : base 0 = 1)
    (degree : Nat) :
    Cryptopals.SEAEtaPowerStreams.powerStream base degree 4 =
      (degree : Int) * base 4 +
        2 * (Nat.choose degree 2 : Int) * base 1 * base 3 +
        (Nat.choose degree 2 : Int) * base 2 ^ 2 +
        3 * (Nat.choose degree 3 : Int) * base 1 ^ 2 * base 2 +
        (Nat.choose degree 4 : Int) * base 1 ^ 4 := by
  induction degree with
  | zero => simp [Cryptopals.SEAEtaPowerStreams.powerStream,
      Cryptopals.SEAEtaPowerStreams.oneStream]
  | succ degree ih =>
      rw [power_fourth_step base constant degree, ih,
        power_third base constant degree,
        power_second base constant degree]
      have choose2 : Nat.choose (degree + 1) 2 =
          Nat.choose degree 2 + degree := by
        simp [Nat.choose_succ_succ, Nat.choose_one_right, add_comm]
      have choose3 : Nat.choose (degree + 1) 3 =
          Nat.choose degree 3 + Nat.choose degree 2 := by
        simp [Nat.choose_succ_succ, add_comm]
      have choose4 : Nat.choose (degree + 1) 4 =
          Nat.choose degree 4 + Nat.choose degree 3 := by
        simp [Nat.choose_succ_succ, add_comm]
      rw [choose2, choose3, choose4]
      push_cast
      ring

theorem unit_one : Cryptopals.SEAEtaFormalUnit.sourceUnitCell
    (R := Int) 15 3 6 1 = -12 := by
  unfold Cryptopals.SEAEtaFormalUnit.sourceUnitCell
  rw [Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact]
  simp [Cryptopals.SEAEtaPhase.finitePrefix,
    power_first _ quotient_zero, quotient_one]

theorem unit_zero : Cryptopals.SEAEtaFormalUnit.sourceUnitCell
    (R := Int) 15 3 6 0 = 1 := by
  unfold Cryptopals.SEAEtaFormalUnit.sourceUnitCell
  rw [Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact]
  simp [Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one _ quotient_zero]

theorem unit_two : Cryptopals.SEAEtaFormalUnit.sourceUnitCell
    (R := Int) 15 3 6 2 = 54 := by
  unfold Cryptopals.SEAEtaFormalUnit.sourceUnitCell
  rw [Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact]
  have choose12 : Nat.choose 12 2 = 66 := by decide
  norm_num [Cryptopals.SEAEtaPhase.finitePrefix,
    power_second _ quotient_zero, quotient_one, quotient_two, choose12]

theorem unit_three : Cryptopals.SEAEtaFormalUnit.sourceUnitCell
    (R := Int) 15 3 6 3 = -76 := by
  unfold Cryptopals.SEAEtaFormalUnit.sourceUnitCell
  rw [Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact]
  have choose12two : Nat.choose 12 2 = 66 := by decide
  have choose12three : Nat.choose 12 3 = 220 := by decide
  norm_num [Cryptopals.SEAEtaPhase.finitePrefix,
    power_third _ quotient_zero, quotient_one, quotient_two,
    quotient_three, choose12two, choose12three]

theorem unit_four : Cryptopals.SEAEtaFormalUnit.sourceUnitCell
    (R := Int) 15 3 6 4 = -243 := by
  unfold Cryptopals.SEAEtaFormalUnit.sourceUnitCell
  rw [Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact]
  have choose12two : Nat.choose 12 2 = 66 := by decide
  have choose12three : Nat.choose 12 3 = 220 := by decide
  have choose12four : Nat.choose 12 4 = 495 := by decide
  norm_num [Cryptopals.SEAEtaPhase.finitePrefix,
    power_fourth _ quotient_zero, quotient_one, quotient_two,
    quotient_three, quotient_four,
    choose12two, choose12three, choose12four]

private theorem e4_one : Cryptopals.SEAEtaJUnit.e4Coefficient
    (R := Int) 1 = 240 := by
  norm_num [Cryptopals.SEAEtaJUnit.e4Coefficient,
    Finset.sum_range_succ]

private theorem eta_unit_one : Cryptopals.SEAEtaFormalUnit.etaCoefficients
    (R := Int) 1 = -1 := by
  simpa [Cryptopals.SEAEtaFormalUnit.etaCoefficients,
    Cryptopals.SEAEtaSourceLoop.eulerCoefficient,
    Cryptopals.SEAEtaSourceLoop.lowerExponent] using
    (Cryptopals.SEAEtaSourceLoop.lower_coefficient 1)

theorem j_unit_one : Cryptopals.SEAEtaJUnit.jUnitCoefficient
    (R := Int) 1 = 744 := by
  have e4zero := Cryptopals.SEAEtaJUnit.e4_constant (R := Int)
  have etazero := Cryptopals.SEAEtaFormalUnit.eta_constant (R := Int)
  have e4power : Cryptopals.SEAEtaPowerStreams.powerStream
      (Cryptopals.SEAEtaJUnit.e4Coefficient (R := Int)) 3 1 = 720 := by
    rw [power_first _ e4zero]
    norm_num [e4_one]
  have etapower : Cryptopals.SEAEtaPowerStreams.powerStream
      (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := Int)) 24 1 = -24 := by
    rw [power_first _ etazero]
    norm_num [eta_unit_one]
  have inverseone : Cryptopals.SEAEtaPhase.inverseUnitCoefficient
      (Cryptopals.SEAEtaPowerStreams.powerStream
        (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := Int)) 24) 1 = 24 := by
    norm_num [Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
      Fin.sum_univ_succ, etapower]
  have inversezero : Cryptopals.SEAEtaPhase.inverseUnitCoefficient
      (Cryptopals.SEAEtaPowerStreams.powerStream
        (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := Int)) 24) 0 = 1 := by
    simp [Cryptopals.SEAEtaPhase.inverseUnitCoefficient]
  norm_num [Cryptopals.SEAEtaJUnit.jUnitCoefficient,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one _ e4zero,
    e4power, inverseone, inversezero]

theorem first_target : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 1 5 0 = -36 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPowerStreams.oneStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ, unit_one]

theorem second_target : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 2 5 0 = 756 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    power_second _ unit_zero, unit_one, unit_two]

theorem third_target_zero : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 3 5 0 = 3 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one _ unit_zero]

theorem third_target_one : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 3 5 1 = -17532 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    power_third _ unit_zero, unit_one, unit_two, unit_three]

theorem fourth_target_zero : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 4 5 0 = -144 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    power_first _ unit_zero, unit_one]

theorem first_target_one : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 1 5 1 = 0 := by
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPowerStreams.oneStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.inverseUnitCoefficient,
    Finset.sum_range_succ, unit_four]

theorem fourth_target_one : Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
    (R := Int) 3 6 1 4 5 1 = 424548 := by
  have choose4two : Nat.choose 4 2 = 6 := by decide
  norm_num [Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell,
    Cryptopals.SEAEtaPhase.sourceIndex,
    Cryptopals.SEAEtaPowerStreams.finite_power_stream_exact,
    Cryptopals.SEAEtaPhase.finitePrefix,
    power_fourth _ unit_zero, unit_one, unit_two, unit_three, unit_four,
    choose4two]

/-- The first checked Newton product reads the already-certified host
power-sum cell and the unit base coefficient. -/
theorem first_newton_total (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = -36 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, base]

theorem first_newton_accepts (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some 36 := by
  rw [first_newton_total coeff base]
  decide

theorem first_newton_next_total (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 1
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = 0 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, first_target_one,
    baseZero, baseOne]

theorem first_newton_next_accepts (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 1
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some 0 := by
  rw [first_newton_next_total coeff baseZero baseOne]
  decide

theorem first_checked_newton_coefficient (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1)
    (accepted : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some (coeff 1 0)) :
    coeff 1 0 = 36 := by
  rw [first_newton_total coeff base] at accepted
  norm_num [Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide] at accepted
  exact accepted.symm

/-- The first stored `X³` eta-relation row is recovered by the host's
descending `j` elimination, not inserted from a coefficient table. -/
theorem first_generated_row (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1)
    (accepted : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some (coeff 1 0)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 1 0 = 36 := by
  have cell := first_checked_newton_coefficient coeff base accepted
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 1 0 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  simp [
    Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell,
    cell]

theorem second_newton_total (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) (first : coeff 1 0 = 36) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 2 5 0
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = -540 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, second_target, base, first]

theorem second_newton_accepts (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) (first : coeff 1 0 = 36) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 2 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 2 = some 270 := by
  rw [second_newton_total coeff base first]
  decide

/-- The checked second Newton row produces the source's `X²` coefficient
`270`; no precomputed modular-polynomial coefficient is used. -/
theorem second_generated_row (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1)
    (acceptedFirst : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some (coeff 1 0))
    (acceptedSecond : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 2 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 2 = some (coeff 2 0)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 2 0 = 270 := by
  have first := first_checked_newton_coefficient coeff base acceptedFirst
  have value := second_newton_accepts coeff base first
  rw [value] at acceptedSecond
  have cell : coeff 2 0 = 270 := Option.some.inj acceptedSecond.symm
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 2 0 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  simp [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell,
    cell]

theorem third_newton_leading_total (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 0
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = 3 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, third_target_zero, base]

theorem third_newton_leading_accepts (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some (-1) := by
  rw [third_newton_leading_total coeff base]
  decide

theorem third_newton_next_total (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (first : coeff 1 0 = 36) (second : coeff 2 0 = 270) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 1
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = -36 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, second_target,
    third_target_zero, third_target_one,
    baseZero, baseOne, first, second]

theorem third_newton_next_accepts (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (first : coeff 1 0 = 36) (second : coeff 2 0 = 270) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 1
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some 12 := by
  rw [third_newton_next_total coeff baseZero baseOne first second]
  decide

/-- The first Newton cell of the `X` row becomes the coefficient of `Y`
after reversing the descending extraction order. It is exactly `-1`. -/
theorem third_generated_y_coefficient (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1)
    (accepted : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some (coeff 3 0)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 3 1 = -1 := by
  have value := third_newton_leading_accepts coeff base
  rw [value] at accepted
  have cell : coeff 3 0 = -1 := Option.some.inj accepted.symm
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 3 1 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  rw [Cryptopals.SEAEtaJExtraction.extracted_prefix_stable
    (Cryptopals.SEAEtaJUnit.jUnitCoefficient (R := Int))
    (coeff 3) 1 1 0 (by decide)]
  simp [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell, cell]

/-- The second Newton cell of the `X` row becomes its constant `756`: its
raw value is `12`, and triangular `j` subtraction removes `-744` from
the already-proved `-Y` term. -/
theorem third_generated_constant (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (acceptedFirst : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some (coeff 1 0))
    (acceptedSecond : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 2 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 2 = some (coeff 2 0))
    (acceptedThirdZero : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some (coeff 3 0))
    (acceptedThirdOne : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 1
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some (coeff 3 1)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 3 0 = 756 := by
  have first := first_checked_newton_coefficient coeff baseZero acceptedFirst
  have secondValue := second_newton_accepts coeff baseZero first
  rw [secondValue] at acceptedSecond
  have second : coeff 2 0 = 270 := Option.some.inj acceptedSecond.symm
  have thirdZeroValue := third_newton_leading_accepts coeff baseZero
  rw [thirdZeroValue] at acceptedThirdZero
  have thirdZero : coeff 3 0 = -1 := Option.some.inj acceptedThirdZero.symm
  have thirdOneValue := third_newton_next_accepts coeff
    baseZero baseOne first second
  rw [thirdOneValue] at acceptedThirdOne
  have thirdOne : coeff 3 1 = 12 := Option.some.inj acceptedThirdOne.symm
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 3 0 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  norm_num [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell,
    Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPowerStreams.oneStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ, thirdZero, thirdOne, j_unit_one]

theorem fourth_newton_leading_total (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) (first : coeff 1 0 = 36)
    (third : coeff 3 0 = -1) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 0
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = 0 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, third_target_zero,
    fourth_target_zero, base, first, third]

theorem fourth_newton_leading_accepts (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) (first : coeff 1 0 = 36)
    (third : coeff 3 0 = -1) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 4 = some 0 := by
  rw [fourth_newton_leading_total coeff base first third]
  decide

theorem fourth_generated_y_coefficient (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1)
    (acceptedFirst : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 1 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 1 = some (coeff 1 0))
    (acceptedThird : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 3 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 3 = some (coeff 3 0))
    (acceptedFourth : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 0
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 4 = some (coeff 4 0)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 4 1 = 0 := by
  have first := first_checked_newton_coefficient coeff base acceptedFirst
  have thirdValue := third_newton_leading_accepts coeff base
  rw [thirdValue] at acceptedThird
  have third : coeff 3 0 = -1 := Option.some.inj acceptedThird.symm
  have fourthValue := fourth_newton_leading_accepts coeff base first third
  rw [fourthValue] at acceptedFourth
  have cell : coeff 4 0 = 0 := Option.some.inj acceptedFourth.symm
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 4 1 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  rw [Cryptopals.SEAEtaJExtraction.extracted_prefix_stable
    (Cryptopals.SEAEtaJUnit.jUnitCoefficient (R := Int))
    (coeff 4) 1 1 0 (by decide)]
  simp [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell, cell]

theorem fourth_newton_next_total (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (firstZero : coeff 1 0 = 36) (firstOne : coeff 1 1 = 0)
    (second : coeff 2 0 = 270)
    (thirdZero : coeff 3 0 = -1) (thirdOne : coeff 3 1 = 12) :
    Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 1
      (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
        (R := Int) 3 6 1 a 5 b) coeff = -2916 := by
  norm_num [Cryptopals.SEAEtaPhase.hostNewtonTotal,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Cryptopals.SEAEtaPhase.finitePrefix,
    Finset.sum_range_succ, first_target, first_target_one,
    second_target, third_target_zero, third_target_one,
    fourth_target_zero, fourth_target_one,
    baseZero, baseOne, firstZero, firstOne, second, thirdZero, thirdOne]

theorem fourth_newton_next_accepts (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (firstZero : coeff 1 0 = 36) (firstOne : coeff 1 1 = 0)
    (second : coeff 2 0 = 270)
    (thirdZero : coeff 3 0 = -1) (thirdOne : coeff 3 1 = 12) :
    Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 1
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 4 = some 729 := by
  rw [fourth_newton_next_total coeff baseZero baseOne firstZero firstOne
    second thirdZero thirdOne]
  decide

theorem fourth_generated_constant (coeff : Nat → Nat → Int)
    (baseZero : coeff 0 0 = 1) (baseOne : coeff 0 1 = 0)
    (firstZero : coeff 1 0 = 36) (firstOne : coeff 1 1 = 0)
    (second : coeff 2 0 = 270)
    (thirdZero : coeff 3 0 = -1) (thirdOne : coeff 3 1 = 12)
    (fourthZero : coeff 4 0 = 0)
    (acceptedFourthOne : Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
      (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 4 5 1
        (fun a b => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
          (R := Int) 3 6 1 a 5 b) coeff)) 4 = some (coeff 4 1)) :
    Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 4 0 = 729 := by
  have value := fourth_newton_next_accepts coeff baseZero baseOne
    firstZero firstOne second thirdZero thirdOne
  rw [value] at acceptedFourthOne
  have fourthOne : coeff 4 1 = 729 := Option.some.inj acceptedFourthOne.symm
  rw [Cryptopals.SEAEtaRelationSpecialization.integerRow_eq_extract
    3 coeff 4 0 (by simp [source_v_three])]
  simp only [
    source_v_three, Nat.reduceMul, Nat.reduceDiv, Nat.reduceSub,
    Nat.reduceAdd]
  norm_num [Cryptopals.SEAEtaJExtraction.extractedPrefix,
    Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell,
    Cryptopals.SEAEtaPowerStreams.powerStream,
    Cryptopals.SEAEtaPowerStreams.oneStream,
    Cryptopals.SEAEtaPhase.convolutionCoefficient,
    Finset.sum_range_succ, fourthZero, fourthOne, j_unit_one]

theorem assembled_generated_eq_relation (coeff : Nat → Nat → Int)
    (row0 : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 0 0 = 1)
    (row1 : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 1 0 = 36)
    (row2 : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 2 0 = 270)
    (row3zero : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 3 0 = 756)
    (row3one : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 3 1 = -1)
    (row4zero : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 4 0 = 729)
    (row4one : Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff 4 1 = 0)
    (j : Int) :
    Cryptopals.SEAEtaRelationSpecialization.assembledFiber 4
      (Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3)
      (Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff) j =
        Cryptopals.SEAThreeEtaParameter.relationFiber j := by
  simp [Cryptopals.SEAEtaRelationSpecialization.assembledFiber,
    Cryptopals.SEAEtaHostFiberBridge.sourceWidth, source_v_three,
    Finset.sum_range_succ, row0, row1, row2, row3zero, row3one,
    row4zero, row4one, Cryptopals.SEAThreeEtaParameter.relationFiber]
  have castC (n : Int) : (Polynomial.C n : Polynomial Int) = n := by
    simp
  simp only [← Polynomial.C_mul_X_pow_eq_monomial, castC]
  ring

/-- The seven retained host cells, with exact integer Newton division,
assemble the complete level-three eta equation. The unused high-precision
cells remain governed by the source's separate residual check. -/
theorem checked_assembled_eq_relation (coeff : Nat → Nat → Int)
    (base : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ 4 → k < 5 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 a 5
          k (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 b 5 c) coeff)) a = some (coeff a k))
    (j : Int) :
    Cryptopals.SEAEtaRelationSpecialization.assembledFiber 4
      (Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3)
      (Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff) j =
        Cryptopals.SEAThreeEtaParameter.relationFiber j := by
  have baseZero : coeff 0 0 = 1 := by simpa using base 0 (by decide)
  have baseOne : coeff 0 1 = 0 := by simpa using base 1 (by decide)
  have a10 := accepted 1 0 (by decide) (by decide) (by decide)
  have a11 := accepted 1 1 (by decide) (by decide) (by decide)
  have a20 := accepted 2 0 (by decide) (by decide) (by decide)
  have a30 := accepted 3 0 (by decide) (by decide) (by decide)
  have a31 := accepted 3 1 (by decide) (by decide) (by decide)
  have a40 := accepted 4 0 (by decide) (by decide) (by decide)
  have a41 := accepted 4 1 (by decide) (by decide) (by decide)
  have c10 := first_checked_newton_coefficient coeff baseZero a10
  have c11Value := first_newton_next_accepts coeff baseZero baseOne
  rw [c11Value] at a11
  have c11 : coeff 1 1 = 0 := Option.some.inj a11.symm
  have c20Value := second_newton_accepts coeff baseZero c10
  rw [c20Value] at a20
  have c20 : coeff 2 0 = 270 := Option.some.inj a20.symm
  have c30Value := third_newton_leading_accepts coeff baseZero
  rw [c30Value] at a30
  have c30 : coeff 3 0 = -1 := Option.some.inj a30.symm
  have c31Value := third_newton_next_accepts coeff baseZero baseOne c10 c20
  rw [c31Value] at a31
  have c31 : coeff 3 1 = 12 := Option.some.inj a31.symm
  have c40Value := fourth_newton_leading_accepts coeff baseZero c10 c30
  rw [c40Value] at a40
  have c40 : coeff 4 0 = 0 := Option.some.inj a40.symm
  apply assembled_generated_eq_relation coeff
  · exact leading_generated_row coeff baseZero
  · exact first_generated_row coeff baseZero
      (accepted 1 0 (by decide) (by decide) (by decide))
  · exact second_generated_row coeff baseZero
      (accepted 1 0 (by decide) (by decide) (by decide))
      (accepted 2 0 (by decide) (by decide) (by decide))
  · exact third_generated_constant coeff baseZero baseOne
      (accepted 1 0 (by decide) (by decide) (by decide))
      (accepted 2 0 (by decide) (by decide) (by decide))
      (accepted 3 0 (by decide) (by decide) (by decide))
      (accepted 3 1 (by decide) (by decide) (by decide))
  · exact third_generated_y_coefficient coeff baseZero
      (accepted 3 0 (by decide) (by decide) (by decide))
  · exact fourth_generated_constant coeff baseZero baseOne c10 c11 c20
      c30 c31 c40 a41
  · exact fourth_generated_y_coefficient coeff baseZero
      (accepted 1 0 (by decide) (by decide) (by decide))
      (accepted 3 0 (by decide) (by decide) (by decide))
      (accepted 4 0 (by decide) (by decide) (by decide))

/-- The checked source-shaped finite-field fiber is the explicit level-three
eta polynomial, with the host's low-first Y ordering. -/
theorem checked_field_fiber_eq_relation (p : Nat)
    [Fact (Nat.Prime p)] (guard : 7 < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ 4 → k < 5 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 a 5
          k (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 b 5 c) coeff)) a = some (coeff a k))
    (j : Int) :
    Cryptopals.SEAEtaRelationSpecialization.assembledFiber 4
      (Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3)
      (Cryptopals.SEAEtaRelationSpecialization.fieldRow p 3 2)
      (j : ZMod p) =
        Cryptopals.SEAThreeEtaParameter.relationFiber (j : ZMod p) := by
  haveI : Fact (Nat.Prime 3) := ⟨by decide⟩
  have liftedBase : ∀ k < Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2,
      coeff 0 k = if k = 0 then 1 else 0 := by
    intro k inside
    exact base k (by simpa [source_v_three] using inside)
  have liftedAccepted : ∀ a k, 0 < a → a ≤ 3 + 1 →
      k < Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3
          (Cryptopals.SEAEtaParameters.sourceV 3) a
          (Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2) k
          (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 (Cryptopals.SEAEtaParameters.sourceS 3)
            (Cryptopals.SEAEtaParameters.sourceV 3) b
            (Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2) c) coeff)) a =
            some (coeff a k) := by
    intro a k positive bound inside
    simpa [source_v_three, source_s_three] using
      (accepted a k positive (by omega)
        (by simpa [source_v_three] using inside))
  have bridge := Cryptopals.SEAEtaRelationSpecialization.checked_relation_specializes
    p 3 2 (by simpa using guard) coeff liftedBase liftedAccepted j
  have widthSame : Cryptopals.SEAEtaRelationSpecialization.width 3 =
      Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3 := by
    funext i
    rfl
  calc
    _ = (Cryptopals.SEAEtaRelationSpecialization.assembledFiber 4
          (Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3)
          (Cryptopals.SEAEtaRelationSpecialization.integerRow 3 coeff)
          j).map (Int.castRingHom (ZMod p)) := by
            simpa only [widthSame] using bridge.symm
    _ = (Cryptopals.SEAThreeEtaParameter.relationFiber j).map
          (Int.castRingHom (ZMod p)) := by
            rw [checked_assembled_eq_relation coeff base accepted j]
    _ = Cryptopals.SEAThreeEtaParameter.relationFiber (j : ZMod p) := by
          simp [Cryptopals.SEAThreeEtaParameter.relationFiber]
          have c36 : (Polynomial.C (36 : ZMod p) : Polynomial (ZMod p)) = 36 := by
            exact Polynomial.C_eq_natCast (R := ZMod p) 36
          have c270 : (Polynomial.C (270 : ZMod p) : Polynomial (ZMod p)) = 270 := by
            exact Polynomial.C_eq_natCast (R := ZMod p) 270
          have c756 : (Polynomial.C (756 : ZMod p) : Polynomial (ZMod p)) = 756 := by
            exact Polynomial.C_eq_natCast (R := ZMod p) 756
          have c729 : (Polynomial.C (729 : ZMod p) : Polynomial (ZMod p)) = 729 := by
            exact Polynomial.C_eq_natCast (R := ZMod p) 729
          rw [c36, c270, c756, c729]

theorem level_three_constant_nonzero (p : Nat)
    [Fact (Nat.Prime p)] (guard : 7 < p) : (729 : ZMod p) ≠ 0 := by
  intro zero
  have prime : Nat.Prime p := Fact.out
  have divides : p ∣ 729 := (ZMod.natCast_eq_zero_iff 729 p).mp zero
  have dividesPower : p ∣ 3 ^ 6 := by simpa using divides
  have dividesThree : p ∣ 3 := prime.dvd_of_dvd_pow dividesPower
  have small : p ≤ 3 := Nat.le_of_dvd (by decide) dividesThree
  omega

/-- Every root of the generated finite-field fiber is nonzero and
satisfies the classical level-three modular equation with the eta
quotient target. -/
theorem checked_generated_root_phi3 (p : Nat)
    [Fact (Nat.Prime p)] (guard : 7 < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ 4 → k < 5 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 a 5
          k (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 b 5 c) coeff)) a = some (coeff a k))
    (j : Int) (h : ZMod p)
    (root : (Cryptopals.SEAEtaRelationSpecialization.assembledFiber 4
      (Cryptopals.SEAEtaHostFiberBridge.sourceWidth 3)
      (Cryptopals.SEAEtaRelationSpecialization.fieldRow p 3 2)
      (j : ZMod p)).eval h = 0) :
    Cryptopals.SEAThreeModularPolynomial.phi3 (j : ZMod p)
      (Cryptopals.SEAThreeEtaParameter.quotientJ h) = 0 := by
  rw [checked_field_fiber_eq_relation p guard coeff base accepted j] at root
  have nonzero := Cryptopals.SEAThreeEtaParameter.eta_fiber_root_nonzero
    h (j : ZMod p) (level_three_constant_nonzero p guard) root
  exact Cryptopals.SEAThreeEtaParameter.classical_phi3_of_eta_fiber_root
    h (j : ZMod p) nonzero root

end Cryptopals.SEAThreeEtaGenerated
