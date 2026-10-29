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

attribute [local irreducible] evaluate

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
      dsimp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonExceptionalCode,List.cons_append,List.nil_append]
      refine ⟨by change 0<3; decide,by change 0<3; decide,?_,?_⟩
      · change (-a)=(-a)
        first | rfl | ring
      refine ⟨by change 0<4; decide,by change 0<4; decide,?_,?_⟩
      · change ((3:Int):F)=(3:F)
        first | rfl | norm_num
      refine ⟨by change 4<5; decide,by change 0<5; decide,?_,?_⟩
      · change ((3:F))⁻¹=((3:F))⁻¹
        first | rfl | ring
      refine ⟨by change 3<6; decide,by change 5<6; decide,?_,?_⟩
      · change ((-a)*((3:F))⁻¹)=four
        first | rfl | exact v_four | convert v_four using 1 <;> ring
      refine ⟨by change 6<7; decide,by change 0<7; decide,?_,?_⟩
      · change four=four
        first | rfl | exact v_four | convert v_four using 1 <;> ring
      refine ⟨by change 1<8; decide,by change 0<8; decide,?_,?_⟩
      · change (-b)=(-b)
        first | rfl | ring
      refine ⟨by change 0<9; decide,by change 0<9; decide,?_,?_⟩
      · change ((2:Int):F)=(2:F)
        first | rfl | norm_num
      refine ⟨by change 9<10; decide,by change 0<10; decide,?_,?_⟩
      · change ((2:F))⁻¹=((2:F))⁻¹
        first | rfl | ring
      refine ⟨by change 8<11; decide,by change 10<11; decide,?_,?_⟩
      · change ((-b)*((2:F))⁻¹)=six
        first | rfl | exact v_six | convert v_six using 1 <;> ring
      refine ⟨by change 11<12; decide,by change 0<12; decide,?_,?_⟩
      · change six=six
        first | rfl | exact v_six | convert v_six using 1 <;> ring
      refine ⟨by change 7<13; decide,by change 0<13; decide,?_,?_⟩
      · change (four)^(3)=(four)^(3)
        first | rfl | ring
      refine ⟨by change 12<14; decide,by change 0<14; decide,?_,?_⟩
      · change (six)^(2)=(six)^(2)
        first | rfl | ring
      refine ⟨by change 13<15; decide,by change 14<15; decide,?_,?_⟩
      · change ((four)^(3)-(six)^(2))=((four)^(3)-(six)^(2))
        first | rfl | ring
      refine ⟨by change 0<16; decide,by change 0<16; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 16<17; decide,by change 0<17; decide,?_,?_⟩
      · change ((1728:F))⁻¹=((1728:F))⁻¹
        first | rfl | ring
      refine ⟨by change 15<18; decide,by change 17<18; decide,?_,?_⟩
      · change (((four)^(3)-(six)^(2))*((1728:F))⁻¹)=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 18<19; decide,by change 0<19; decide,?_,?_⟩
      · change delta=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 7<20; decide,by change 0<20; decide,?_,?_⟩
      · change (four)^(3)=(four)^(3)
        first | rfl | ring
      refine ⟨by change 19<21; decide,by change 0<21; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 20<22; decide,by change 21<22; decide,?_,?_⟩
      · change ((four)^(3)*(delta)⁻¹)=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 22<23; decide,by change 0<23; decide,?_,?_⟩
      · change j=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 2<24; decide,by change 23<24; decide,?_,?_⟩
      · change (partials g j 1 0)=(partials g j 1 0)
        first | rfl | ring
      refine ⟨by change 2<25; decide,by change 23<25; decide,?_,?_⟩
      · change (partials g j 0 1)=(partials g j 0 1)
        first | rfl | ring
      refine ⟨by change 2<26; decide,by change 23<26; decide,?_,?_⟩
      · change (partials g j 1 1)=(partials g j 1 1)
        first | rfl | ring
      refine ⟨by change 2<27; decide,by change 24<27; decide,?_,?_⟩
      · change (g*(partials g j 1 0))=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 27<28; decide,by change 0<28; decide,?_,?_⟩
      · change dg=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 23<29; decide,by change 25<29; decide,?_,?_⟩
      · change (j*(partials g j 0 1))=(j*(partials g j 0 1))
        first | rfl | ring
      refine ⟨by change 29<30; decide,by change 0<30; decide,?_,?_⟩
      · change (j*(partials g j 0 1))=(j*(partials g j 0 1))
        first | rfl | ring
      refine ⟨by change 2<31; decide,by change 0<31; decide,?_,?_⟩
      · change (g)^(12/s)=(g)^(12/s)
        first | rfl | ring
      refine ⟨by change 19<32; decide,by change 31<32; decide,?_,?_⟩
      · change (delta*(g)^(12/s))=(delta*(g)^(12/s))
        first | rfl | ring
      refine ⟨by change 0<33; decide,by change 0<33; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 33<34; decide,by change 0<34; decide,?_,?_⟩
      · change ((ell:F))^(12)=((ell:F))^(12)
        first | rfl | ring
      refine ⟨by change 34<35; decide,by change 0<35; decide,?_,?_⟩
      · change (((ell:F))^(12))⁻¹=(((ell:F))^(12))⁻¹
        first | rfl | ring
      refine ⟨by change 32<36; decide,by change 35<36; decide,?_,?_⟩
      · change ((delta*(g)^(12/s))*(((ell:F))^(12))⁻¹)=deltaL
        first | rfl | exact v_deltaL | convert v_deltaL using 1 <;> ring
      refine ⟨by change 36<37; decide,by change 0<37; decide,?_,?_⟩
      · change deltaL=deltaL
        first | rfl | exact v_deltaL | convert v_deltaL using 1 <;> ring
      refine ⟨by change 7<38; decide,by change 0<38; decide,?_,?_⟩
      · change (-four)=(-four)
        first | rfl | ring
      refine ⟨by change 38<39; decide,by change 7<39; decide,?_,?_⟩
      · change ((-four)*four)=(-(four)^(2))
        first | rfl | ring
      refine ⟨by change 39<40; decide,by change 12<40; decide,?_,?_⟩
      · change ((-(four)^(2))*six)=((-(four)^(2))*six)
        first | rfl | ring
      refine ⟨by change 19<41; decide,by change 0<41; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 40<42; decide,by change 41<42; decide,?_,?_⟩
      · change (((-(four)^(2))*six)*(delta)⁻¹)=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 42<43; decide,by change 0<43; decide,?_,?_⟩
      · change jDot=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 0<44; decide,by change 0<44; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 2<45; decide,by change 23<45; decide,?_,?_⟩
      · change (partials g j 0 2)=(partials g j 0 2)
        first | rfl | ring
      refine ⟨by change 44<46; decide,by change 45<46; decide,?_,?_⟩
      · change ((12:F)*(partials g j 0 2))=((12:F)*(partials g j 0 2))
        first | rfl | ring
      refine ⟨by change 43<47; decide,by change 0<47; decide,?_,?_⟩
      · change (jDot)^(2)=(jDot)^(2)
        first | rfl | ring
      refine ⟨by change 46<48; decide,by change 47<48; decide,?_,?_⟩
      · change (((12:F)*(partials g j 0 2))*(jDot)^(2))=(((12:F)*(partials g j 0 2))*(jDot)^(2))
        first | rfl | ring
      refine ⟨by change 0<49; decide,by change 0<49; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 49<50; decide,by change 28<50; decide,?_,?_⟩
      · change ((s:F)*dg)=((s:F)*dg)
        first | rfl | ring
      refine ⟨by change 50<51; decide,by change 0<51; decide,?_,?_⟩
      · change (((s:F)*dg))⁻¹=(((s:F)*dg))⁻¹
        first | rfl | ring
      refine ⟨by change 48<52; decide,by change 51<52; decide,?_,?_⟩
      · change ((((12:F)*(partials g j 0 2))*(jDot)^(2))*(((s:F)*dg))⁻¹)=differenceDot
        first | rfl | exact v_differenceDot | convert v_differenceDot using 1 <;> ring
      refine ⟨by change 52<53; decide,by change 0<53; decide,?_,?_⟩
      · change differenceDot=differenceDot
        first | rfl | exact v_differenceDot | convert v_differenceDot using 1 <;> ring
      refine ⟨by change 0<54; decide,by change 0<54; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 54<55; decide,by change 53<55; decide,?_,?_⟩
      · change ((12:F)*differenceDot)=((12:F)*differenceDot)
        first | rfl | ring
      refine ⟨by change 7<56; decide,by change 55<56; decide,?_,?_⟩
      · change (four+((12:F)*differenceDot))=(four+((12:F)*differenceDot))
        first | rfl | ring
      refine ⟨by change 0<57; decide,by change 0<57; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 0<58; decide,by change 0<58; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 57<59; decide,by change 58<59; decide,?_,?_⟩
      · change ((ell:F)*(ell:F))=((ell:F))^(2)
        first | rfl | ring
      refine ⟨by change 59<60; decide,by change 0<60; decide,?_,?_⟩
      · change (((ell:F))^(2))⁻¹=(((ell:F))^(2))⁻¹
        first | rfl | ring
      refine ⟨by change 56<61; decide,by change 60<61; decide,?_,?_⟩
      · change ((four+((12:F)*differenceDot))*(((ell:F))^(2))⁻¹)=fourth
        first | rfl | exact v_fourth | convert v_fourth using 1 <;> ring
      refine ⟨by change 61<62; decide,by change 0<62; decide,?_,?_⟩
      · change fourth=fourth
        first | rfl | exact v_fourth | convert v_fourth using 1 <;> ring
      refine ⟨by change 62<63; decide,by change 0<63; decide,?_,?_⟩
      · change (fourth)^(3)=(fourth)^(3)
        first | rfl | ring
      refine ⟨by change 37<64; decide,by change 0<64; decide,?_,?_⟩
      · change (deltaL)⁻¹=(deltaL)⁻¹
        first | rfl | ring
      refine ⟨by change 63<65; decide,by change 64<65; decide,?_,?_⟩
      · change ((fourth)^(3)*(deltaL)⁻¹)=targetJ
        first | rfl | exact v_targetJ | convert v_targetJ using 1 <;> ring
      refine ⟨by change 65<66; decide,by change 0<66; decide,?_,?_⟩
      · change targetJ=targetJ
        first | rfl | exact v_targetJ | convert v_targetJ using 1 <;> ring
      refine ⟨by change 0<67; decide,by change 0<67; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 66<68; decide,by change 67<68; decide,?_,?_⟩
      · change (targetJ-(1728:F))=(targetJ-(1728:F))
        first | rfl | ring
      refine ⟨by change 68<69; decide,by change 37<69; decide,?_,?_⟩
      · change ((targetJ-(1728:F))*deltaL)=((targetJ-(1728:F))*deltaL)
        first | rfl | ring
      trivial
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
      dsimp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpExceptionalCode,List.cons_append,List.nil_append]
      refine ⟨by change 0<3; decide,by change 0<3; decide,?_,?_⟩
      · change (-a)=(-a)
        first | rfl | ring
      refine ⟨by change 0<4; decide,by change 0<4; decide,?_,?_⟩
      · change ((3:Int):F)=(3:F)
        first | rfl | norm_num
      refine ⟨by change 4<5; decide,by change 0<5; decide,?_,?_⟩
      · change ((3:F))⁻¹=((3:F))⁻¹
        first | rfl | ring
      refine ⟨by change 3<6; decide,by change 5<6; decide,?_,?_⟩
      · change ((-a)*((3:F))⁻¹)=four
        first | rfl | exact v_four | convert v_four using 1 <;> ring
      refine ⟨by change 6<7; decide,by change 0<7; decide,?_,?_⟩
      · change four=four
        first | rfl | exact v_four | convert v_four using 1 <;> ring
      refine ⟨by change 1<8; decide,by change 0<8; decide,?_,?_⟩
      · change (-b)=(-b)
        first | rfl | ring
      refine ⟨by change 0<9; decide,by change 0<9; decide,?_,?_⟩
      · change ((2:Int):F)=(2:F)
        first | rfl | norm_num
      refine ⟨by change 9<10; decide,by change 0<10; decide,?_,?_⟩
      · change ((2:F))⁻¹=((2:F))⁻¹
        first | rfl | ring
      refine ⟨by change 8<11; decide,by change 10<11; decide,?_,?_⟩
      · change ((-b)*((2:F))⁻¹)=six
        first | rfl | exact v_six | convert v_six using 1 <;> ring
      refine ⟨by change 11<12; decide,by change 0<12; decide,?_,?_⟩
      · change six=six
        first | rfl | exact v_six | convert v_six using 1 <;> ring
      refine ⟨by change 7<13; decide,by change 7<13; decide,?_,?_⟩
      · change (four*four)=(four)^(2)
        first | rfl | ring
      refine ⟨by change 13<14; decide,by change 7<14; decide,?_,?_⟩
      · change ((four)^(2)*four)=(four)^(3)
        first | rfl | ring
      refine ⟨by change 12<15; decide,by change 12<15; decide,?_,?_⟩
      · change (six*six)=(six)^(2)
        first | rfl | ring
      refine ⟨by change 14<16; decide,by change 15<16; decide,?_,?_⟩
      · change ((four)^(3)-(six)^(2))=((four)^(3)-(six)^(2))
        first | rfl | ring
      refine ⟨by change 0<17; decide,by change 0<17; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 17<18; decide,by change 0<18; decide,?_,?_⟩
      · change ((1728:F))⁻¹=((1728:F))⁻¹
        first | rfl | ring
      refine ⟨by change 16<19; decide,by change 18<19; decide,?_,?_⟩
      · change (((four)^(3)-(six)^(2))*((1728:F))⁻¹)=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 19<20; decide,by change 0<20; decide,?_,?_⟩
      · change delta=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 7<21; decide,by change 7<21; decide,?_,?_⟩
      · change (four*four)=(four)^(2)
        first | rfl | ring
      refine ⟨by change 21<22; decide,by change 7<22; decide,?_,?_⟩
      · change ((four)^(2)*four)=(four)^(3)
        first | rfl | ring
      refine ⟨by change 20<23; decide,by change 0<23; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 22<24; decide,by change 23<24; decide,?_,?_⟩
      · change ((four)^(3)*(delta)⁻¹)=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 24<25; decide,by change 0<25; decide,?_,?_⟩
      · change j=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 2<26; decide,by change 25<26; decide,?_,?_⟩
      · change (partials g j 1 0)=(partials g j 1 0)
        first | rfl | ring
      refine ⟨by change 2<27; decide,by change 25<27; decide,?_,?_⟩
      · change (partials g j 0 1)=(partials g j 0 1)
        first | rfl | ring
      refine ⟨by change 2<28; decide,by change 25<28; decide,?_,?_⟩
      · change (partials g j 1 1)=(partials g j 1 1)
        first | rfl | ring
      refine ⟨by change 2<29; decide,by change 26<29; decide,?_,?_⟩
      · change (g*(partials g j 1 0))=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 29<30; decide,by change 0<30; decide,?_,?_⟩
      · change dg=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 25<31; decide,by change 27<31; decide,?_,?_⟩
      · change (j*(partials g j 0 1))=(j*(partials g j 0 1))
        first | rfl | ring
      refine ⟨by change 31<32; decide,by change 0<32; decide,?_,?_⟩
      · change (j*(partials g j 0 1))=(j*(partials g j 0 1))
        first | rfl | ring
      refine ⟨by change 2<33; decide,by change 0<33; decide,?_,?_⟩
      · change (g)^(12/s)=(g)^(12/s)
        first | rfl | ring
      refine ⟨by change 20<34; decide,by change 33<34; decide,?_,?_⟩
      · change (delta*(g)^(12/s))=(delta*(g)^(12/s))
        first | rfl | ring
      refine ⟨by change 0<35; decide,by change 0<35; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 35<36; decide,by change 0<36; decide,?_,?_⟩
      · change ((ell:F))^(12)=((ell:F))^(12)
        first | rfl | ring
      refine ⟨by change 36<37; decide,by change 0<37; decide,?_,?_⟩
      · change (((ell:F))^(12))⁻¹=(((ell:F))^(12))⁻¹
        first | rfl | ring
      refine ⟨by change 34<38; decide,by change 37<38; decide,?_,?_⟩
      · change ((delta*(g)^(12/s))*(((ell:F))^(12))⁻¹)=deltaL
        first | rfl | exact v_deltaL | convert v_deltaL using 1 <;> ring
      refine ⟨by change 38<39; decide,by change 0<39; decide,?_,?_⟩
      · change deltaL=deltaL
        first | rfl | exact v_deltaL | convert v_deltaL using 1 <;> ring
      refine ⟨by change 7<40; decide,by change 0<40; decide,?_,?_⟩
      · change (-four)=(-four)
        first | rfl | ring
      refine ⟨by change 40<41; decide,by change 7<41; decide,?_,?_⟩
      · change ((-four)*four)=(-(four)^(2))
        first | rfl | ring
      refine ⟨by change 41<42; decide,by change 12<42; decide,?_,?_⟩
      · change ((-(four)^(2))*six)=((-(four)^(2))*six)
        first | rfl | ring
      refine ⟨by change 20<43; decide,by change 0<43; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 42<44; decide,by change 43<44; decide,?_,?_⟩
      · change (((-(four)^(2))*six)*(delta)⁻¹)=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 44<45; decide,by change 0<45; decide,?_,?_⟩
      · change jDot=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 0<46; decide,by change 0<46; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 2<47; decide,by change 25<47; decide,?_,?_⟩
      · change (partials g j 0 2)=(partials g j 0 2)
        first | rfl | ring
      refine ⟨by change 46<48; decide,by change 47<48; decide,?_,?_⟩
      · change ((12:F)*(partials g j 0 2))=((12:F)*(partials g j 0 2))
        first | rfl | ring
      refine ⟨by change 48<49; decide,by change 45<49; decide,?_,?_⟩
      · change (((12:F)*(partials g j 0 2))*jDot)=(((12:F)*(partials g j 0 2))*jDot)
        first | rfl | ring
      refine ⟨by change 49<50; decide,by change 45<50; decide,?_,?_⟩
      · change ((((12:F)*(partials g j 0 2))*jDot)*jDot)=(((12:F)*(partials g j 0 2))*(jDot)^(2))
        first | rfl | ring
      refine ⟨by change 0<51; decide,by change 0<51; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 51<52; decide,by change 30<52; decide,?_,?_⟩
      · change ((s:F)*dg)=((s:F)*dg)
        first | rfl | ring
      refine ⟨by change 52<53; decide,by change 0<53; decide,?_,?_⟩
      · change (((s:F)*dg))⁻¹=(((s:F)*dg))⁻¹
        first | rfl | ring
      refine ⟨by change 50<54; decide,by change 53<54; decide,?_,?_⟩
      · change ((((12:F)*(partials g j 0 2))*(jDot)^(2))*(((s:F)*dg))⁻¹)=differenceDot
        first | rfl | exact v_differenceDot | convert v_differenceDot using 1 <;> ring
      refine ⟨by change 54<55; decide,by change 0<55; decide,?_,?_⟩
      · change differenceDot=differenceDot
        first | rfl | exact v_differenceDot | convert v_differenceDot using 1 <;> ring
      refine ⟨by change 0<56; decide,by change 0<56; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 56<57; decide,by change 55<57; decide,?_,?_⟩
      · change ((12:F)*differenceDot)=((12:F)*differenceDot)
        first | rfl | ring
      refine ⟨by change 7<58; decide,by change 57<58; decide,?_,?_⟩
      · change (four+((12:F)*differenceDot))=(four+((12:F)*differenceDot))
        first | rfl | ring
      refine ⟨by change 0<59; decide,by change 0<59; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 0<60; decide,by change 0<60; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 59<61; decide,by change 60<61; decide,?_,?_⟩
      · change ((ell:F)*(ell:F))=((ell:F))^(2)
        first | rfl | ring
      refine ⟨by change 61<62; decide,by change 0<62; decide,?_,?_⟩
      · change (((ell:F))^(2))⁻¹=(((ell:F))^(2))⁻¹
        first | rfl | ring
      refine ⟨by change 58<63; decide,by change 62<63; decide,?_,?_⟩
      · change ((four+((12:F)*differenceDot))*(((ell:F))^(2))⁻¹)=fourth
        first | rfl | exact v_fourth | convert v_fourth using 1 <;> ring
      refine ⟨by change 63<64; decide,by change 0<64; decide,?_,?_⟩
      · change fourth=fourth
        first | rfl | exact v_fourth | convert v_fourth using 1 <;> ring
      refine ⟨by change 64<65; decide,by change 64<65; decide,?_,?_⟩
      · change (fourth*fourth)=(fourth)^(2)
        first | rfl | ring
      refine ⟨by change 65<66; decide,by change 64<66; decide,?_,?_⟩
      · change ((fourth)^(2)*fourth)=(fourth)^(3)
        first | rfl | ring
      refine ⟨by change 39<67; decide,by change 0<67; decide,?_,?_⟩
      · change (deltaL)⁻¹=(deltaL)⁻¹
        first | rfl | ring
      refine ⟨by change 66<68; decide,by change 67<68; decide,?_,?_⟩
      · change ((fourth)^(3)*(deltaL)⁻¹)=targetJ
        first | rfl | exact v_targetJ | convert v_targetJ using 1 <;> ring
      refine ⟨by change 68<69; decide,by change 0<69; decide,?_,?_⟩
      · change targetJ=targetJ
        first | rfl | exact v_targetJ | convert v_targetJ using 1 <;> ring
      refine ⟨by change 0<70; decide,by change 0<70; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 69<71; decide,by change 70<71; decide,?_,?_⟩
      · change (targetJ-(1728:F))=(targetJ-(1728:F))
        first | rfl | ring
      refine ⟨by change 71<72; decide,by change 39<72; decide,?_,?_⟩
      · change ((targetJ-(1728:F))*deltaL)=((targetJ-(1728:F))*deltaL)
        first | rfl | ring
      trivial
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
