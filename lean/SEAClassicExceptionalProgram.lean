import SEAClassicFieldProgram
import SEAClassicExceptionalAlgebra

set_option autoImplicit false
set_option maxRecDepth 20000
set_option maxHeartbeats 2400000

/-! Both literal exceptional schedules have the corrected twice-
differentiated fourth weight and the exact square-root argument. The
post-root schedules retain both sixth-power calls and both field signs. -/
namespace Cryptopals.SEAClassicExceptionalProgram

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicFieldProgram

variable {F : Type} [Field F]

structure Data (F : Type) where
  fourth : F
  delta : F
  j : F
  argument : F

def fourthRegister (csharp : Bool) : Nat := if csharp then 64 else 62
def deltaRegister (csharp : Bool) : Nat := if csharp then 39 else 37
def jRegister (csharp : Bool) : Nat := if csharp then 69 else 66

def project (csharp : Bool) (env : Nat → F) : Data F :=
  ⟨env (fourthRegister csharp),env (deltaRegister csharp),env (jRegister csharp),
    env (SEAClassicBranchLayout.rootRegister csharp-1)⟩

def compute (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) : Data F :=
  project csharp (evaluate (operation partials)
    (SEAClassicBranchLayout.prepare csharp ell s++SEAClassicBranchLayout.suffix csharp false ell s) 3 (initial a b g))

def model (partials : F → F → Nat → Nat → F) (ell s : Nat) (a b g : F) : Data F :=
  let four := -a/3
  let six := -b/2
  let delta := (four^3-six^2)/1728
  let j := four^3/delta
  let dg := g*partials g j 1 0
  let deltaL := delta*g^(12/s)/(ell:F)^12
  let jDot := (-four)*four*six/delta
  let differenceDot := 12*partials g j 0 2*jDot^2/((s:F)*dg)
  let fourth := (four+12*differenceDot)/(ell:F)^2
  let targetJ := fourth^3/deltaL
  ⟨fourth,deltaL,targetJ,(targetJ-1728)*deltaL⟩

private theorem squareForm (value : F) : value*value=value^2 := (pow_two value).symm
private theorem cubeForm (value : F) : value^2*value=value^3 := (pow_succ value 2).symm
private theorem coefficientSquare (coefficient value : F) : coefficient*value*value=coefficient*value^2 := by
  rw [mul_assoc,pow_two]

theorem compute_exact (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    compute partials csharp ell s a b g=model partials ell s a b g := by
  unfold model
  extract_lets four six delta j dg deltaL jDot differenceDot fourth targetJ
  have v_four : -a*(3:F)⁻¹=four := by simp only [four,div_eq_mul_inv]
  have v_six : -b*(2:F)⁻¹=six := by simp only [six,div_eq_mul_inv]
  have v_delta : (four^3-six^2)*(1728:F)⁻¹=delta := by simp only [delta,div_eq_mul_inv]
  have v_j : four^3*delta⁻¹=j := by simp only [j,div_eq_mul_inv]
  have v_dg : g*partials g j 1 0=dg := rfl
  have v_deltaL : delta*g^(12/s)*((ell:F)^12)⁻¹=deltaL := by simp only [deltaL,div_eq_mul_inv]
  have v_jDot : (-four)*four*six*delta⁻¹=jDot := by simp only [jDot,div_eq_mul_inv]
  have v_differenceDot : (12:F)*partials g j 0 2*jDot^2*((s:F)*dg)⁻¹=differenceDot := by simp only [differenceDot,div_eq_mul_inv]
  have v_fourth : (four+(12:F)*differenceDot)*((ell:F)^2)⁻¹=fourth := by simp only [fourth,div_eq_mul_inv]
  have v_targetJ : fourth^3*deltaL⁻¹=targetJ := by simp only [targetJ,div_eq_mul_inv]
  clear_value four six delta j dg deltaL jDot differenceDot fourth targetJ
  cases csharp
  · let values : Nat → F := fun
      | 0 => a
      | 1 => b
      | 2 => g
      | 3 => (-a)
      | 4 => (3:F)
      | 5 => ((3:F))⁻¹
      | 6 => four
      | 7 => four
      | 8 => (-b)
      | 9 => (2:F)
      | 10 => ((2:F))⁻¹
      | 11 => six
      | 12 => six
      | 13 => (four)^(3)
      | 14 => (six)^(2)
      | 15 => ((four)^(3)-(six)^(2))
      | 16 => (1728:F)
      | 17 => ((1728:F))⁻¹
      | 18 => delta
      | 19 => delta
      | 20 => (four)^(3)
      | 21 => (delta)⁻¹
      | 22 => j
      | 23 => j
      | 24 => (partials g j 1 0)
      | 25 => (partials g j 0 1)
      | 26 => (partials g j 1 1)
      | 27 => dg
      | 28 => dg
      | 29 => (j*(partials g j 0 1))
      | 30 => (j*(partials g j 0 1))
      | 31 => (g)^(12/s)
      | 32 => (delta*(g)^(12/s))
      | 33 => (ell:F)
      | 34 => ((ell:F))^(12)
      | 35 => (((ell:F))^(12))⁻¹
      | 36 => deltaL
      | 37 => deltaL
      | 38 => (-four)
      | 39 => (-(four)^(2))
      | 40 => ((-(four)^(2))*six)
      | 41 => (delta)⁻¹
      | 42 => jDot
      | 43 => jDot
      | 44 => (12:F)
      | 45 => (partials g j 0 2)
      | 46 => ((12:F)*(partials g j 0 2))
      | 47 => (jDot)^(2)
      | 48 => (((12:F)*(partials g j 0 2))*(jDot)^(2))
      | 49 => (s:F)
      | 50 => ((s:F)*dg)
      | 51 => (((s:F)*dg))⁻¹
      | 52 => differenceDot
      | 53 => differenceDot
      | 54 => (12:F)
      | 55 => ((12:F)*differenceDot)
      | 56 => (four+((12:F)*differenceDot))
      | 57 => (ell:F)
      | 58 => (ell:F)
      | 59 => ((ell:F))^(2)
      | 60 => (((ell:F))^(2))⁻¹
      | 61 => fourth
      | 62 => fourth
      | 63 => (fourth)^(3)
      | 64 => (deltaL)⁻¹
      | 65 => targetJ
      | 66 => targetJ
      | 67 => (1728:F)
      | 68 => (targetJ-(1728:F))
      | 69 => ((targetJ-(1728:F))*deltaL)
      | _ => 0
    have certificate : SEAHeightProgramCertificate.Certificate (operation partials) values (SEAClassicTargetProgram.pythonPrepareCode ell s++SEAClassicTargetProgram.pythonExceptionalCode ell s) 3 := by
      simp only [SEAHeightProgramCertificate.Certificate,SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.cons_append,List.nil_append,
        values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,
        Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,
        coefficientSquare,neg_mul,v_four,v_six,v_delta,
        v_j,v_dg,v_deltaL,v_jDot,v_differenceDot,
        v_fourth,v_targetJ,and_self,true_and]
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.pythonPrepareCode ell s++SEAClassicTargetProgram.pythonExceptionalCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    simp only [compute,project,fourthRegister,deltaRegister,jRegister,SEAClassicBranchLayout.rootRegister,
      SEAClassicBranchLayout.prepare,SEAClassicBranchLayout.suffix,ite_true,ite_false,Bool.false_eq_true]
    congr 1
    · rw [meaning 62 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 37 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 66 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 69 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
  · let values : Nat → F := fun
      | 0 => a
      | 1 => b
      | 2 => g
      | 3 => (-a)
      | 4 => (3:F)
      | 5 => ((3:F))⁻¹
      | 6 => four
      | 7 => four
      | 8 => (-b)
      | 9 => (2:F)
      | 10 => ((2:F))⁻¹
      | 11 => six
      | 12 => six
      | 13 => (four)^(2)
      | 14 => (four)^(3)
      | 15 => (six)^(2)
      | 16 => ((four)^(3)-(six)^(2))
      | 17 => (1728:F)
      | 18 => ((1728:F))⁻¹
      | 19 => delta
      | 20 => delta
      | 21 => (four)^(2)
      | 22 => (four)^(3)
      | 23 => (delta)⁻¹
      | 24 => j
      | 25 => j
      | 26 => (partials g j 1 0)
      | 27 => (partials g j 0 1)
      | 28 => (partials g j 1 1)
      | 29 => dg
      | 30 => dg
      | 31 => (j*(partials g j 0 1))
      | 32 => (j*(partials g j 0 1))
      | 33 => (g)^(12/s)
      | 34 => (delta*(g)^(12/s))
      | 35 => (ell:F)
      | 36 => ((ell:F))^(12)
      | 37 => (((ell:F))^(12))⁻¹
      | 38 => deltaL
      | 39 => deltaL
      | 40 => (-four)
      | 41 => (-(four)^(2))
      | 42 => ((-(four)^(2))*six)
      | 43 => (delta)⁻¹
      | 44 => jDot
      | 45 => jDot
      | 46 => (12:F)
      | 47 => (partials g j 0 2)
      | 48 => ((12:F)*(partials g j 0 2))
      | 49 => (((12:F)*(partials g j 0 2))*jDot)
      | 50 => (((12:F)*(partials g j 0 2))*(jDot)^(2))
      | 51 => (s:F)
      | 52 => ((s:F)*dg)
      | 53 => (((s:F)*dg))⁻¹
      | 54 => differenceDot
      | 55 => differenceDot
      | 56 => (12:F)
      | 57 => ((12:F)*differenceDot)
      | 58 => (four+((12:F)*differenceDot))
      | 59 => (ell:F)
      | 60 => (ell:F)
      | 61 => ((ell:F))^(2)
      | 62 => (((ell:F))^(2))⁻¹
      | 63 => fourth
      | 64 => fourth
      | 65 => (fourth)^(2)
      | 66 => (fourth)^(3)
      | 67 => (deltaL)⁻¹
      | 68 => targetJ
      | 69 => targetJ
      | 70 => (1728:F)
      | 71 => (targetJ-(1728:F))
      | 72 => ((targetJ-(1728:F))*deltaL)
      | _ => 0
    have certificate : SEAHeightProgramCertificate.Certificate (operation partials) values (SEAClassicTargetProgram.csharpPrepareCode ell s++SEAClassicTargetProgram.csharpExceptionalCode ell s) 3 := by
      simp only [SEAHeightProgramCertificate.Certificate,SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.cons_append,List.nil_append,
        values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,
        Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,
        coefficientSquare,neg_mul,v_four,v_six,v_delta,
        v_j,v_dg,v_deltaL,v_jDot,v_differenceDot,
        v_fourth,v_targetJ,and_self,true_and]
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.csharpPrepareCode ell s++SEAClassicTargetProgram.csharpExceptionalCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    simp only [compute,project,fourthRegister,deltaRegister,jRegister,SEAClassicBranchLayout.rootRegister,
      SEAClassicBranchLayout.prepare,SEAClassicBranchLayout.suffix,ite_true,ite_false,Bool.false_eq_true]
    congr 1
    · rw [meaning 64 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 39 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 69 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl
    · rw [meaning 72 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      rfl

theorem model_j (partials : F → F → Nat → Nat → F) (ell s : Nat) (a b g : F) :
    (model partials ell s a b g).j=(model partials ell s a b g).fourth^3/(model partials ell s a b g).delta := rfl

theorem model_argument (partials : F → F → Nat → Nat → F) (ell s : Nat) (a b g : F) :
    (model partials ell s a b g).argument=SEAClassicExceptionalAlgebra.rootArgument
      (model partials ell s a b g).fourth (model partials ell s a b g).delta := rfl

theorem fourth_before_root (csharp : Bool) : fourthRegister csharp < SEAClassicBranchLayout.rootRegister csharp := by
  cases csharp <;> decide

theorem sign_fields (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat)
    (before : Nat → F) (root : F) :
    let after := evaluate (operation partials) (SEAClassicBranchLayout.signs csharp ell s)
      (SEAClassicBranchLayout.rootRegister csharp+1)
      (Function.update before (SEAClassicBranchLayout.rootRegister csharp) root)
    after (SEAClassicTargetValues.signA csharp)= -3*(ell:F)^4*before (fourthRegister csharp) ∧
      after (SEAClassicTargetValues.signPlus csharp)=2*(ell:F)^6*root ∧
      after (SEAClassicTargetValues.signMinus csharp)= -2*(ell:F)^6*root := by
  cases csharp <;> simp [SEAClassicBranchLayout.signs,SEAClassicBranchLayout.rootRegister,
    SEAClassicTargetProgram.pythonSignsCode,SEAClassicTargetProgram.csharpSignsCode,
    SEAClassicTargetValues.signA,SEAClassicTargetValues.signPlus,SEAClassicTargetValues.signMinus,
    fourthRegister,evaluate,operation,Function.update_apply]

end Cryptopals.SEAClassicExceptionalProgram
