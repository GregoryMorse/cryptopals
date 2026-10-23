import SEAElkiesProposalScale59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Recover the actual generic branch's nonzero guards from its compiled
sixth-weight output. Named stages preserve the literal program and allow
local guard extraction without expanding its whole rational syntax. -/
namespace Cryptopals.SEAElkiesProposalGuards59

open SEAElkiesProposalProgram59 SEAEtaRationalExpression59
open SEAElkiesRationalKernel59 SEAElkiesRationalGuards59 SEAEtaRationalPolynomial59

structure Stages (T : Type*) where
  e4 : T
  e6 : T
  delta : T
  j : T
  dg : T
  dj : T
  deltaL : T
  e2 : T
  e0 : T
  dgDot : T
  djDot : T
  e0Dot : T
  e4L : T
  jL : T
  f : T
  fDot : T
  jLDot : T
  e6L : T
  dualY : T

def Stages.map {T U : Type*} (f : T → U) (p : Stages T) : Stages U :=
  ⟨f p.e4, f p.e6, f p.delta, f p.j, f p.dg, f p.dj, f p.deltaL, f p.e2,
    f p.e0, f p.dgDot, f p.djDot, f p.e0Dot, f p.e4L, f p.jL, f p.f,
    f p.fDot, f p.jLDot, f p.e6L, f p.dualY⟩

def stages {T : Type*} (ops : Arithmetic T) (ell s : ℕ) (a b g : T) : Stages T :=
  let e4 := ops.div (ops.neg a) (ops.natural 3)
  let e6 := ops.div (ops.neg b) (ops.natural 2)
  let delta := ops.div (ops.sub (ops.power e4 3) (ops.power e6 2)) (ops.natural 1728)
  let j := ops.div (ops.power e4 3) delta
  let eg := ops.modularPartial g j 1 0
  let ej := ops.modularPartial g j 0 1
  let exy := ops.modularPartial g j 1 1
  let dg := ops.mul g eg
  let dj := ops.mul j ej
  let deltaL := ops.div (ops.mul delta (ops.power g (12/s))) (ops.power (ops.natural ell) 12)
  let e2 := ops.div (ops.mul (ops.mul (ops.neg (ops.natural 12)) e6) dj)
    (ops.mul (ops.mul (ops.natural s) e4) dg)
  let gDot := ops.mul (ops.mul (ops.div (ops.neg (ops.natural s)) (ops.natural 12)) e2) g
  let jDot := ops.div (ops.mul (ops.mul (ops.neg e4) e4) e6) delta
  let e0 := ops.div e6 (ops.mul e4 e2)
  let dgDot := ops.add (ops.mul gDot eg)
    (ops.mul g (ops.add (ops.mul gDot (ops.modularPartial g j 2 0)) (ops.mul jDot exy)))
  let djDot := ops.add (ops.mul jDot ej)
    (ops.mul j (ops.add (ops.mul jDot (ops.modularPartial g j 0 2)) (ops.mul gDot exy)))
  let e0Dot := ops.div (ops.sub (ops.div (ops.mul (ops.neg (ops.natural s)) dgDot) (ops.natural 12))
    (ops.mul e0 djDot)) dj
  let e4L := ops.div
    (ops.add (ops.sub e4 (ops.mul e2
      (ops.sub
        (ops.add (ops.div (ops.mul (ops.natural 12) e0Dot) e0)
          (ops.div (ops.mul (ops.mul (ops.natural 6) e4) e4) e6))
        (ops.div (ops.mul (ops.natural 4) e6) e4)))) (ops.mul e2 e2))
    (ops.mul (ops.natural ell) (ops.natural ell))
  let jL := ops.div (ops.power e4L 3) deltaL
  let f := ops.div (ops.power (ops.natural ell) s) g
  let fDot := ops.div (ops.mul (ops.mul (ops.natural s) e2) f) (ops.natural 12)
  let jLDot := ops.div (ops.mul (ops.neg fDot) (ops.modularPartial f jL 1 0))
    (ops.mul (ops.natural ell) (ops.modularPartial f jL 0 1))
  let e6L := ops.div (ops.mul (ops.neg e4L) jLDot) jL
  ⟨e4, e6, delta, j, dg, dj, deltaL, e2, e0, dgDot, djDot, e0Dot,
    e4L, jL, f, fDot, jLDot, e6L, ops.modularPartial f jL 0 1⟩

theorem proposal_from_stages {T : Type*} (ops : Arithmetic T) (ell s : Nat) (a b g : T) :
    let p := stages ops ell s a b g
    genericProposal ops ell s a b g =
      (⟨ops.mul (ops.mul (ops.neg (ops.natural 3)) (ops.power (ops.natural ell) 4)) p.e4L,
       ops.mul (ops.mul (ops.neg (ops.natural 2)) (ops.power (ops.natural ell) 6)) p.e6L,
       ops.div (ops.mul (ops.neg (ops.natural ell)) p.e2) (ops.natural 2)⟩ : Proposal T) := by rfl

theorem stages_map {T U : Type*} (source : Arithmetic T) (target : Arithmetic U)
    (f : T → U) (preserves : Preserves source target f) (ell s : Nat) (a b g : T) :
    (stages source ell s a b g).map f = stages target ell s (f a) (f b) (f g) := by
  simp only [stages, Stages.map, preserves.natural, preserves.add, preserves.sub,
    preserves.mul, preserves.div, preserves.neg, preserves.power, preserves.modularPartial]

variable {F R A : Type*} [Field F] [CommRing R] [CommRing A]

structure Guards (p : Stages F) (g : F) : Prop where
  four : p.e4 ≠ 0
  six : p.e6 ≠ 0
  dg : p.dg ≠ 0
  dj : p.dj ≠ 0
  difference : p.e2 ≠ 0
  ratio : p.e0 ≠ 0
  targetFour : p.e4L ≠ 0
  targetJ : p.jL ≠ 0
  targetDelta : p.deltaL ≠ 0
  dual : p.dualY ≠ 0
  etaRoot : g ≠ 0

theorem compiled_b_implies_stage_guards (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : Nat) (a b g : Expr R)
    (good : Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b) :
    Guards ((stages (expressionArithmetic coefficients P) ell s a b g).map (value evaluate))
      (value evaluate g) := by
  let E := stages (expressionArithmetic coefficients P) ell s a b g
  change Good evaluate ((-2 * power (natural ell) 6) * E.e6L) at good
  have sixGood := ((good_times evaluate _ _).mp good).2
  change Good evaluate ((-E.e4L * E.jLDot) / E.jL) at sixGood
  have sixParts := (good_divide evaluate _ _).mp sixGood
  have fourthGood := (good_negative evaluate _).mp
    (((good_times evaluate _ _).mp sixParts.1).1)
  have dualGood := ((good_times evaluate _ _).mp sixParts.1).2
  have targetJNZ : value evaluate E.jL ≠ 0 := sixParts.2.2
  have jGood := sixParts.2.1
  change Good evaluate (power E.e4L 3 / E.deltaL) at jGood
  have deltaLNZ : value evaluate E.deltaL ≠ 0 := ((good_divide evaluate _ _).mp jGood).2.2
  have targetFourNZ : value evaluate E.e4L ≠ 0 := by
    intro zero
    apply targetJNZ
    change value evaluate (power E.e4L 3 / E.deltaL) = 0
    rw [value_div, value_power, zero]
    simp
  change Good evaluate ((E.e4 - E.e2 *
      (12*E.e0Dot/E.e0 + 6*E.e4*E.e4/E.e6 - 4*E.e6/E.e4) + E.e2*E.e2) /
        (natural ell * natural ell)) at fourthGood
  have numeratorGood := ((good_divide evaluate _ _).mp fourthGood).1
  have subtractGood := ((good_plus evaluate _ _).mp numeratorGood).1
  have productGood := ((good_minus evaluate _ _).mp subtractGood).2
  have differenceGood := ((good_times evaluate _ _).mp productGood).1
  have bracketGood := ((good_times evaluate _ _).mp productGood).2
  have bracketParts := (good_minus evaluate _ _).mp bracketGood
  have fourNZ : value evaluate E.e4 ≠ 0 := ((good_divide evaluate _ _).mp bracketParts.2).2.2
  have leftParts := (good_plus evaluate _ _).mp bracketParts.1
  have sixNZ : value evaluate E.e6 ≠ 0 := ((good_divide evaluate _ _).mp leftParts.2).2.2
  have ratioParts := (good_divide evaluate _ _).mp leftParts.1
  have ratioNZ : value evaluate E.e0 ≠ 0 := ratioParts.2.2
  have ratioGood := ratioParts.2.1
  have derivativeGood := ((good_times evaluate _ _).mp ratioParts.1).2
  change Good evaluate ((-natural s * E.dgDot / 12 - E.e0 * E.djDot) / E.dj) at derivativeGood
  have djNZ : value evaluate E.dj ≠ 0 := ((good_divide evaluate _ _).mp derivativeGood).2.2
  change Good evaluate (-12 * E.e6 * E.dj / ((natural s * E.e4) * E.dg)) at differenceGood
  have dgNonzero := ((good_divide evaluate _ _).mp differenceGood).2.2
  rw [value_mul] at dgNonzero
  have dgNZ := (mul_ne_zero_iff.mp dgNonzero).2
  change Good evaluate (E.e6 / (E.e4 * E.e2)) at ratioGood
  have differenceNonzero := ((good_divide evaluate _ _).mp ratioGood).2.2
  rw [value_mul] at differenceNonzero
  have differenceNZ := (mul_ne_zero_iff.mp differenceNonzero).2
  change Good evaluate (-E.fDot * partialAt coefficients P E.f E.jL 1 0 /
    (natural ell * E.dualY)) at dualGood
  have dualParts := (good_divide evaluate _ _).mp dualGood
  have dualNonzero := dualParts.2.2
  rw [value_mul] at dualNonzero
  have dualNZ := (mul_ne_zero_iff.mp dualNonzero).2
  have fDotGood := (good_negative evaluate _).mp
    (((good_times evaluate _ _).mp dualParts.1).1)
  change Good evaluate (natural s * E.e2 * E.f / 12) at fDotGood
  have fGood := ((good_times evaluate _ _).mp (((good_divide evaluate _ _).mp fDotGood).1)).2
  change Good evaluate (power (natural ell) s / g) at fGood
  have gNZ := ((good_divide evaluate _ _).mp fGood).2.2
  exact ⟨fourNZ, sixNZ, dgNZ, djNZ, differenceNZ, ratioNZ, targetFourNZ, targetJNZ,
    deltaLNZ, dualNZ, gNZ⟩

theorem compiled_b_implies_native_guards (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : Nat) (a b g : Expr R)
    (good : Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b) :
    Guards (stages (fieldArithmetic (evaluate.comp coefficients) P) ell s
      (value evaluate a) (value evaluate b) (value evaluate g)) (value evaluate g) := by
  rw [← stages_map _ _ (value evaluate) (expression_arithmetic_preserves coefficients evaluate P)]
  exact compiled_b_implies_stage_guards coefficients evaluate P ell s a b g good

theorem stage_fourth_scale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : Nat) (q a b g : F) (qNZ : q ≠ 0) (threeNZ : (3:F) ≠ 0) (ellNZ : (ell:F) ≠ 0) :
    (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).e4L =
      q^2*(stages (fieldArithmetic coefficients P) ell s a b g).e4L := by
  have same := congrArg Proposal.a
    (SEAElkiesProposalScale59.literal_proposal_scale coefficients P ell s q a b g qNZ)
  rw [proposal_from_stages, proposal_from_stages] at same
  change -3*(ell:F)^4*(stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).e4L =
    q^2*(-3*(ell:F)^4*(stages (fieldArithmetic coefficients P) ell s a b g).e4L) at same
  apply mul_left_cancel₀ (mul_ne_zero (neg_ne_zero.mpr threeNZ) (pow_ne_zero 4 ellNZ))
  linear_combination same

theorem stage_target_delta_scale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : Nat) (q a b g : F) :
    (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).deltaL =
      q^6*(stages (fieldArithmetic coefficients P) ell s a b g).deltaL := by
  change (((-(q^2*a)/3)^3-(-(q^3*b)/2)^2)/1728)*g^(12/s)/(ell:F)^12 =
    q^6*((((-a/3)^3-(-b/2)^2)/1728)*g^(12/s)/(ell:F)^12)
  rw [SEAElkiesProposalScale59.source_delta_scale]
  ring

theorem stage_target_j_scale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : Nat) (q a b g : F) (qNZ : q ≠ 0) (threeNZ : (3:F) ≠ 0) (ellNZ : (ell:F) ≠ 0) :
    (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).jL =
      (stages (fieldArithmetic coefficients P) ell s a b g).jL := by
  change (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).e4L^3 /
    (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g).deltaL =
    (stages (fieldArithmetic coefficients P) ell s a b g).e4L^3 /
    (stages (fieldArithmetic coefficients P) ell s a b g).deltaL
  rw [stage_fourth_scale coefficients P ell s q a b g qNZ threeNZ ellNZ,
    stage_target_delta_scale, mul_pow, ← pow_mul, show 2*3=6 from rfl,
    mul_div_mul_left _ _ (pow_ne_zero 6 qNZ)]

end Cryptopals.SEAElkiesProposalGuards59
