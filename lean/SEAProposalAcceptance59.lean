import SEAElkiesProposalGuards59
import SEAEtaCanonicalModel59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The native generic stage guards suffice for every inverse in the
literal compiled proposal. In particular source discriminant and numeric
denominators are derived, not silently added acceptance hypotheses. -/
namespace Cryptopals.SEAProposalAcceptance59

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAElkiesProposalProgram59 SEAElkiesProposalGuards59

variable {A R F : Type*} [CommRing A] [CommRing R] [Field F]

theorem stage_guards_imply_compiled_b (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R)
    (aGood : Good evaluate a) (bGood : Good evaluate b) (gGood : Good evaluate g)
    (accepted : Guards ((stages (expressionArithmetic coefficients P) ell s a b g).map (value evaluate))
      (value evaluate g)) :
    Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b := by
  let E := stages (expressionArithmetic coefficients P) ell s a b g
  have fourNZ : value evaluate E.e4≠0 := accepted.four
  have sixNZ : value evaluate E.e6≠0 := accepted.six
  have dgNZ : value evaluate E.dg≠0 := accepted.dg
  have djNZ : value evaluate E.dj≠0 := accepted.dj
  have differenceNZ : value evaluate E.e2≠0 := accepted.difference
  have ratioNZ : value evaluate E.e0≠0 := accepted.ratio
  have targetFourNZ : value evaluate E.e4L≠0 := accepted.targetFour
  have targetJNZ : value evaluate E.jL≠0 := accepted.targetJ
  have targetDeltaNZ : value evaluate E.deltaL≠0 := accepted.targetDelta
  have dualNZ : value evaluate E.dualY≠0 := accepted.dual
  have gNZ : value evaluate g≠0 := accepted.etaRoot
  have threeNZ : value evaluate (natural 3)≠0 := by
    change value evaluate (-a/natural 3)≠0 at fourNZ
    rw [value_div] at fourNZ
    exact (div_ne_zero_iff.mp fourNZ).2
  have twoNZ : value evaluate (natural 2)≠0 := by
    change value evaluate (-b/natural 2)≠0 at sixNZ
    rw [value_div] at sixNZ
    exact (div_ne_zero_iff.mp sixNZ).2
  have twoField : NeZero (2:F) := ⟨by simpa only [value_natural, Nat.cast_ofNat] using twoNZ⟩
  have threeField : NeZero (3:F) := ⟨by simpa only [value_natural, Nat.cast_ofNat] using threeNZ⟩
  have twelveNZ : value evaluate (natural 12)≠0 := by
    simpa only [value_natural, Nat.cast_ofNat] using (SEAEtaCanonicalModel59.twelve_nonzero (F := F))
  have constantNZ : value evaluate (natural 1728)≠0 := by
    simpa only [value_natural, Nat.cast_ofNat] using (SEAEtaCanonicalModel59.invariant_constant_nonzero (F := F))
  have ellNZ : value evaluate (natural ell)≠0 := by
    change value evaluate ((_)/ (natural ell*natural ell))≠0 at targetFourNZ
    rw [value_div, value_mul] at targetFourNZ
    exact (mul_ne_zero_iff.mp (div_ne_zero_iff.mp targetFourNZ).2).1
  have sNZ : value evaluate (natural (R := R) s)≠0 := by
    change value evaluate ((-natural (R := R) 12*E.e6*E.dj)/((natural (R := R) s*E.e4)*E.dg))≠0 at differenceNZ
    rw [value_div, value_mul, value_mul] at differenceNZ
    exact (mul_ne_zero_iff.mp (mul_ne_zero_iff.mp (div_ne_zero_iff.mp differenceNZ).2).1).1
  have jNZ : value evaluate E.j≠0 := by
    change value evaluate (E.j*partialAt coefficients P g E.j 0 1)≠0 at djNZ
    rw [value_mul] at djNZ
    exact (mul_ne_zero_iff.mp djNZ).1
  have deltaNZ : value evaluate E.delta≠0 := by
    change value evaluate (power E.e4 3/E.delta)≠0 at jNZ
    rw [value_div] at jNZ
    exact (div_ne_zero_iff.mp jNZ).2
  have fourGood : Good evaluate E.e4 := by
    change Good evaluate (-a/natural 3)
    exact (good_divide evaluate _ _).mpr
      ⟨(good_negative evaluate _).mpr aGood, good_natural evaluate 3, threeNZ⟩
  have sixGood : Good evaluate E.e6 := by
    change Good evaluate (-b/natural 2)
    exact (good_divide evaluate _ _).mpr
      ⟨(good_negative evaluate _).mpr bGood, good_natural evaluate 2, twoNZ⟩
  have deltaGood : Good evaluate E.delta := by
    change Good evaluate ((power E.e4 3-power E.e6 2)/natural 1728)
    exact (good_divide evaluate _ _).mpr
      ⟨(good_minus evaluate _ _).mpr ⟨good_power _ _ _ fourGood, good_power _ _ _ sixGood⟩,
        good_natural evaluate 1728, constantNZ⟩
  have jGood : Good evaluate E.j := by
    change Good evaluate (power E.e4 3/E.delta)
    exact (good_divide evaluate _ _).mpr ⟨good_power _ _ _ fourGood, deltaGood, deltaNZ⟩
  have partialGood (dx dy : ℕ) : Good evaluate (partialAt coefficients P g E.j dx dy) :=
    good_partial_at coefficients evaluate P g E.j dx dy gGood jGood
  have dgGood : Good evaluate E.dg := by
    change Good evaluate (g*partialAt coefficients P g E.j 1 0)
    exact (good_times evaluate _ _).mpr ⟨gGood, partialGood 1 0⟩
  have djGood : Good evaluate E.dj := by
    change Good evaluate (E.j*partialAt coefficients P g E.j 0 1)
    exact (good_times evaluate _ _).mpr ⟨jGood, partialGood 0 1⟩
  have differenceGood : Good evaluate E.e2 := by
    change Good evaluate ((-natural (R := R) 12*E.e6*E.dj)/((natural (R := R) s*E.e4)*E.dg))
    apply (good_divide evaluate _ _).mpr
    refine ⟨?_, ?_, ?_⟩
    · exact (good_times evaluate _ _).mpr
        ⟨(good_times evaluate _ _).mpr
          ⟨(good_negative evaluate _).mpr (good_natural evaluate 12), sixGood⟩, djGood⟩
    · exact (good_times evaluate _ _).mpr
        ⟨(good_times evaluate _ _).mpr ⟨good_natural evaluate s, fourGood⟩, dgGood⟩
    · rw [value_mul, value_mul]
      exact mul_ne_zero (mul_ne_zero sNZ fourNZ) dgNZ
  have gDotGood : Good evaluate ((-natural (R := R) s/natural (R := R) 12)*E.e2*g) := by
    simp only [good_times, good_divide, good_negative, good_natural,
      differenceGood, gGood]
    all_goals aesop
  have jDotGood : Good evaluate ((-E.e4*E.e4*E.e6)/E.delta) := by
    simp only [good_divide, good_times, good_negative, fourGood, sixGood, deltaGood, and_self]
    all_goals aesop
  have ratioGood : Good evaluate E.e0 := by
    change Good evaluate (E.e6/(E.e4*E.e2))
    simp only [good_divide, good_times, sixGood, fourGood, differenceGood, value_mul,
      mul_ne_zero_iff, and_self]
    all_goals aesop
  have dgDotGood : Good evaluate E.dgDot := by
    change Good evaluate (((-natural (R := R) s/natural (R := R) 12)*E.e2*g)*partialAt coefficients P g E.j 1 0+
      g*(((-natural (R := R) s/natural (R := R) 12)*E.e2*g)*partialAt coefficients P g E.j 2 0+
        ((-E.e4*E.e4*E.e6)/E.delta)*partialAt coefficients P g E.j 1 1))
    simp only [good_plus, good_times, gDotGood, jDotGood, partialGood, gGood, and_self]
  have djDotGood : Good evaluate E.djDot := by
    change Good evaluate (((-E.e4*E.e4*E.e6)/E.delta)*partialAt coefficients P g E.j 0 1+
      E.j*(((-E.e4*E.e4*E.e6)/E.delta)*partialAt coefficients P g E.j 0 2+
        ((-natural (R := R) s/natural (R := R) 12)*E.e2*g)*partialAt coefficients P g E.j 1 1))
    simp only [good_plus, good_times, gDotGood, jDotGood, partialGood, jGood, and_self]
  have ratioDotGood : Good evaluate E.e0Dot := by
    change Good evaluate ((-natural (R := R) s*E.dgDot/natural (R := R) 12-E.e0*E.djDot)/E.dj)
    simp only [good_divide, good_minus, good_times, good_negative, good_natural, dgDotGood,
      ratioGood, djDotGood, djGood, and_self]
    all_goals aesop
  have fourthGood : Good evaluate E.e4L := by
    change Good evaluate ((E.e4-E.e2*(natural (R := R) 12*E.e0Dot/E.e0+natural (R := R) 6*E.e4*E.e4/E.e6-natural (R := R) 4*E.e6/E.e4)+E.e2*E.e2)/
      (natural ell*natural ell))
    simp only [good_divide, good_plus, good_minus, good_times, good_natural, fourGood, sixGood,
      differenceGood, ratioDotGood, ratioGood, value_mul,
      mul_ne_zero_iff, and_self]
    all_goals aesop
  have targetDeltaGood : Good evaluate E.deltaL := by
    change Good evaluate (E.delta*power g (12/s)/power (natural ell) 12)
    simp only [good_divide, good_times, deltaGood, good_power _ _ _ gGood,
      good_power _ _ _ (good_natural evaluate ell), value_power,
      and_self]
    all_goals aesop
  have targetJGood : Good evaluate E.jL := by
    change Good evaluate (power E.e4L 3/E.deltaL)
    exact (good_divide evaluate _ _).mpr ⟨good_power _ _ _ fourthGood, targetDeltaGood, targetDeltaNZ⟩
  have fGood : Good evaluate E.f := by
    change Good evaluate (power (natural ell) s/g)
    exact (good_divide evaluate _ _).mpr ⟨good_power _ _ _ (good_natural evaluate ell), gGood, gNZ⟩
  have dualGood (dx dy : ℕ) : Good evaluate (partialAt coefficients P E.f E.jL dx dy) :=
    good_partial_at coefficients evaluate P E.f E.jL dx dy fGood targetJGood
  have fDotGood : Good evaluate E.fDot := by
    change Good evaluate (natural (R := R) s*E.e2*E.f/natural (R := R) 12)
    simp only [good_divide, good_times, good_natural, differenceGood, fGood, and_self]
    all_goals aesop
  have dualDotGood : Good evaluate E.jLDot := by
    change Good evaluate (-E.fDot*partialAt coefficients P E.f E.jL 1 0/(natural ell*E.dualY))
    have dualYGood : Good evaluate E.dualY := dualGood 0 1
    simp only [good_divide, good_times, good_negative, fDotGood, dualGood, good_natural,
      dualYGood, value_mul, mul_ne_zero_iff, and_self]
    all_goals aesop
  change Good evaluate ((-natural (R := R) 2*power (natural ell) 6)*((-E.e4L*E.jLDot)/E.jL))
  simp only [good_times, good_negative, good_natural, good_power _ _ _ (good_natural evaluate ell),
    good_divide, fourthGood, dualDotGood, targetJGood, and_self]
  all_goals aesop

theorem native_guards_imply_compiled_b (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R)
    (aGood : Good evaluate a) (bGood : Good evaluate b) (gGood : Good evaluate g)
    (accepted : Guards (stages (fieldArithmetic (evaluate.comp coefficients) P) ell s
      (value evaluate a) (value evaluate b) (value evaluate g)) (value evaluate g)) :
    Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b := by
  apply stage_guards_imply_compiled_b coefficients evaluate P ell s a b g aGood bGood gGood
  rw [stages_map _ _ (value evaluate) (expression_arithmetic_preserves coefficients evaluate P)]
  exact accepted

theorem compiled_b_iff_native_guards (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R)
    (aGood : Good evaluate a) (bGood : Good evaluate b) (gGood : Good evaluate g) :
    Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b ↔
      Guards (stages (fieldArithmetic (evaluate.comp coefficients) P) ell s
        (value evaluate a) (value evaluate b) (value evaluate g)) (value evaluate g) := by
  exact ⟨compiled_b_implies_native_guards coefficients evaluate P ell s a b g,
    native_guards_imply_compiled_b coefficients evaluate P ell s a b g aGood bGood gGood⟩

end Cryptopals.SEAProposalAcceptance59
