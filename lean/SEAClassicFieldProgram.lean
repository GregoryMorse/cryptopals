import SEAClassicTargetValues
import SEAHeightProgramSemantics
import SEAHeightProgramCertificate
import SEAElkiesProposalProgram59

set_option autoImplicit false
set_option maxRecDepth 20000
set_option maxHeartbeats 8000000

/-! Pure field interpretation of both literal classic regular schedules.
Integer powers, modular powers and normalization have their established
field meanings. This identifies the source expressions with the existing
paper proposal before composing successful integer execution. -/
namespace Cryptopals.SEAClassicFieldProgram

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicRawSyntax

-- Keep the shared interpreter opaque to elaboration. Its output is
-- rewritten using the proved certificate, never expanded as a raw tree.
attribute [local irreducible] evaluate

variable {F : Type} [Field F]

def operation (partials : F → F → Nat → Nat → F) : Operation → F → F → F
  | .constant n,_,_ => n
  | .neg,left,_ => -left
  | .add,left,right => left+right
  | .sub,left,right => left-right
  | .mul,left,right => left*right
  | .normalize,left,_ => left
  | .inverse,left,_ => left⁻¹
  | .integerPower n,left,_ | .modularPower n,left,_ => left^n
  | .quotientPower divisor,left,_ => left^(12/divisor)
  | .partialDerivative dx dy,left,right => partials left right dx dy

def paper (partials : F → F → Nat → Nat → F) : SEAElkiesProposalProgram59.Arithmetic F :=
  ⟨Nat.cast,(·+·),(·-·),(·*·),(·/·),Neg.neg,(·^·),partials⟩

def initial (a b g : F) (i : Nat) : F := if i=0 then a else if i=1 then b else if i=2 then g else 0

def regular (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    SEAClassicTargetValues.Target F :=
  SEAClassicTargetValues.regular csharp (evaluate (operation partials)
    (SEAClassicBranchLayout.prepare csharp ell s++SEAClassicBranchLayout.suffix csharp true ell s) 3 (initial a b g))

private theorem squareForm (value : F) : value*value=value^2 := (pow_two value).symm
private theorem cubeForm (value : F) : value^2*value=value^3 := (pow_succ value 2).symm

private theorem mk_congr {a b c x y z : F} (ha : a=x) (hb : b=y) (hc : c=z) :
    (SEAClassicTargetValues.Target.mk a b c)=SEAClassicTargetValues.Target.mk x y z := by
  cases ha
  cases hb
  cases hc
  rfl

def regularPaper (partials : F → F → Nat → Nat → F) (ell s : Nat) (a b g : F) : SEAClassicTargetValues.Target F :=
  let result := SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g
  ⟨result.a,result.b,result.coordinateSum⟩

theorem regular_exact (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    regular partials csharp ell s a b g=regularPaper partials ell s a b g := by
  unfold regularPaper SEAElkiesProposalProgram59.genericProposal
  extract_lets e4 e6 delta j eg ej exy dg dj deltaL e2 gDot jDot e0 dgDot djDot e0Dot e4L jL f fDot jLDot e6L result
  have v_e4 : -a*(3:F)⁻¹=e4 := by simp only [e4,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_e6 : -b*(2:F)⁻¹=e6 := by simp only [e6,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_delta : (e4^3-e6^2)*(1728:F)⁻¹=delta := by simp only [delta,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_j : e4^3*delta⁻¹=j := by simp only [j,paper,div_eq_mul_inv]
  have v_eg : partials g j 1 0=eg := rfl
  have v_ej : partials g j 0 1=ej := rfl
  have v_exy : partials g j 1 1=exy := rfl
  have v_dg : g*eg=dg := rfl
  have v_dj : j*ej=dj := rfl
  have v_deltaL : delta*g^(12/s)*((ell:F)^12)⁻¹=deltaL := by simp only [deltaL,paper,div_eq_mul_inv]
  have v_e2 : -(12:F)*e6*dj*((s:F)*e4*dg)⁻¹=e2 := by simp only [e2,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_gDot : (-(s:F))*(12:F)⁻¹*e2*g=gDot := by simp only [gDot,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_jDot : (-e4)*e4*e6*delta⁻¹=jDot := by simp only [jDot,paper,div_eq_mul_inv]
  have v_e0 : e6*(e4*e2)⁻¹=e0 := by simp only [e0,paper,div_eq_mul_inv]
  have v_dgDot : gDot*eg+g*(gDot*partials g j 2 0+jDot*exy)=dgDot := rfl
  have v_djDot : jDot*ej+j*(jDot*partials g j 0 2+gDot*exy)=djDot := rfl
  have v_e0Dot : ((-(s:F))*dgDot*(12:F)⁻¹-e0*djDot)*dj⁻¹=e0Dot := by simp only [e0Dot,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_e4L : (e4-e2*((12:F)*e0Dot*e0⁻¹+(6:F)*e4*e4*e6⁻¹-(4:F)*e6*e4⁻¹)+e2^2)*((ell:F)^2)⁻¹=e4L := by simp only [e4L,paper,div_eq_mul_inv,Nat.cast_ofNat,squareForm]
  have v_jL : e4L^3*deltaL⁻¹=jL := by simp only [jL,paper,div_eq_mul_inv]
  have v_f : (ell:F)^s*g⁻¹=f := by simp only [f,paper,div_eq_mul_inv]
  have v_fDot : (s:F)*e2*f*(12:F)⁻¹=fDot := by simp only [fDot,paper,div_eq_mul_inv,Nat.cast_ofNat]
  have v_jLDot : (-fDot)*partials f jL 1 0*((ell:F)*partials f jL 0 1)⁻¹=jLDot := by simp only [jLDot,paper,div_eq_mul_inv]
  have v_e6L : (-e4L)*jLDot*jL⁻¹=e6L := by simp only [e6L,paper,div_eq_mul_inv]
  clear_value e4 e6 delta j eg ej exy dg dj deltaL e2 gDot jDot e0 dgDot djDot e0Dot e4L jL f fDot jLDot e6L
  cases csharp
  · let values : Nat → F := fun
      | 0 => a
      | 1 => b
      | 2 => g
      | 3 => (-a)
      | 4 => (3:F)
      | 5 => ((3:F))⁻¹
      | 6 => e4
      | 7 => e4
      | 8 => (-b)
      | 9 => (2:F)
      | 10 => ((2:F))⁻¹
      | 11 => e6
      | 12 => e6
      | 13 => (e4)^(3)
      | 14 => (e6)^(2)
      | 15 => ((e4)^(3)-(e6)^(2))
      | 16 => (1728:F)
      | 17 => ((1728:F))⁻¹
      | 18 => delta
      | 19 => delta
      | 20 => (e4)^(3)
      | 21 => (delta)⁻¹
      | 22 => j
      | 23 => j
      | 24 => eg
      | 25 => ej
      | 26 => exy
      | 27 => dg
      | 28 => dg
      | 29 => dj
      | 30 => dj
      | 31 => (g)^(12/s)
      | 32 => (delta*(g)^(12/s))
      | 33 => (ell:F)
      | 34 => ((ell:F))^(12)
      | 35 => (((ell:F))^(12))⁻¹
      | 36 => deltaL
      | 37 => deltaL
      | 38 => (-e4)
      | 39 => (-(e4)^(2))
      | 40 => ((-(e4)^(2))*e6)
      | 41 => (delta)⁻¹
      | 42 => jDot
      | 43 => jDot
      | 44 => (-(12:F))
      | 45 => ((-(12:F))*e6)
      | 46 => (((-(12:F))*e6)*dj)
      | 47 => (s:F)
      | 48 => ((s:F)*e4)
      | 49 => (((s:F)*e4)*dg)
      | 50 => ((((s:F)*e4)*dg))⁻¹
      | 51 => e2
      | 52 => e2
      | 53 => (-(s:F))
      | 54 => (12:F)
      | 55 => ((12:F))⁻¹
      | 56 => ((-(s:F))*((12:F))⁻¹)
      | 57 => (((-(s:F))*((12:F))⁻¹)*e2)
      | 58 => gDot
      | 59 => gDot
      | 60 => (e4*e2)
      | 61 => ((e4*e2))⁻¹
      | 62 => e0
      | 63 => e0
      | 64 => (gDot*eg)
      | 65 => (partials g j 2 0)
      | 66 => (gDot*(partials g j 2 0))
      | 67 => (jDot*exy)
      | 68 => ((gDot*(partials g j 2 0))+(jDot*exy))
      | 69 => (g*((gDot*(partials g j 2 0))+(jDot*exy)))
      | 70 => dgDot
      | 71 => dgDot
      | 72 => (jDot*ej)
      | 73 => (partials g j 0 2)
      | 74 => (jDot*(partials g j 0 2))
      | 75 => (gDot*exy)
      | 76 => ((jDot*(partials g j 0 2))+(gDot*exy))
      | 77 => (j*((jDot*(partials g j 0 2))+(gDot*exy)))
      | 78 => djDot
      | 79 => djDot
      | 80 => (-(s:F))
      | 81 => ((-(s:F))*dgDot)
      | 82 => (12:F)
      | 83 => ((12:F))⁻¹
      | 84 => (((-(s:F))*dgDot)*((12:F))⁻¹)
      | 85 => (e0*djDot)
      | 86 => ((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))
      | 87 => (dj)⁻¹
      | 88 => e0Dot
      | 89 => e0Dot
      | 90 => (12:F)
      | 91 => ((12:F)*e0Dot)
      | 92 => (e0)⁻¹
      | 93 => (((12:F)*e0Dot)*(e0)⁻¹)
      | 94 => (6:F)
      | 95 => ((6:F)*e4)
      | 96 => (((6:F)*e4)*e4)
      | 97 => (e6)⁻¹
      | 98 => ((((6:F)*e4)*e4)*(e6)⁻¹)
      | 99 => ((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))
      | 100 => (4:F)
      | 101 => ((4:F)*e6)
      | 102 => (e4)⁻¹
      | 103 => (((4:F)*e6)*(e4)⁻¹)
      | 104 => (((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))
      | 105 => (e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))
      | 106 => (e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))
      | 107 => (e2)^(2)
      | 108 => ((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))
      | 109 => (ell:F)
      | 110 => (ell:F)
      | 111 => ((ell:F))^(2)
      | 112 => (((ell:F))^(2))⁻¹
      | 113 => e4L
      | 114 => e4L
      | 115 => (e4L)^(3)
      | 116 => (deltaL)⁻¹
      | 117 => jL
      | 118 => jL
      | 119 => (ell:F)
      | 120 => ((ell:F))^(s)
      | 121 => (g)⁻¹
      | 122 => f
      | 123 => f
      | 124 => (s:F)
      | 125 => ((s:F)*e2)
      | 126 => (((s:F)*e2)*f)
      | 127 => (12:F)
      | 128 => ((12:F))⁻¹
      | 129 => fDot
      | 130 => fDot
      | 131 => (-fDot)
      | 132 => (partials f jL 1 0)
      | 133 => ((-fDot)*(partials f jL 1 0))
      | 134 => (ell:F)
      | 135 => (partials f jL 0 1)
      | 136 => ((ell:F)*(partials f jL 0 1))
      | 137 => (((ell:F)*(partials f jL 0 1)))⁻¹
      | 138 => jLDot
      | 139 => jLDot
      | 140 => (-e4L)
      | 141 => ((-e4L)*jLDot)
      | 142 => (jL)⁻¹
      | 143 => e6L
      | 144 => e6L
      | 145 => (-(3:F))
      | 146 => (ell:F)
      | 147 => ((ell:F))^(4)
      | 148 => ((-(3:F))*((ell:F))^(4))
      | 149 => (((-(3:F))*((ell:F))^(4))*e4L)
      | 150 => (((-(3:F))*((ell:F))^(4))*e4L)
      | 151 => (-(2:F))
      | 152 => (ell:F)
      | 153 => ((ell:F))^(6)
      | 154 => ((-(2:F))*((ell:F))^(6))
      | 155 => (((-(2:F))*((ell:F))^(6))*e6L)
      | 156 => (((-(2:F))*((ell:F))^(6))*e6L)
      | 157 => (-(ell:F))
      | 158 => ((-(ell:F))*e2)
      | 159 => (2:F)
      | 160 => ((2:F))⁻¹
      | 161 => (((-(ell:F))*e2)*((2:F))⁻¹)
      | 162 => (((-(ell:F))*e2)*((2:F))⁻¹)
      | _ => 0
    have certificate : SEAHeightProgramCertificate.Certificate (operation partials) values (SEAClassicTargetProgram.pythonPrepareCode ell s++SEAClassicTargetProgram.pythonRegularCode ell s) 3 := by
      dsimp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.cons_append,List.nil_append]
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
      · change ((-a)*((3:F))⁻¹)=e4
        first | rfl | exact v_e4 | convert v_e4 using 1 <;> ring
      refine ⟨by change 6<7; decide,by change 0<7; decide,?_,?_⟩
      · change e4=e4
        first | rfl | exact v_e4 | convert v_e4 using 1 <;> ring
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
      · change ((-b)*((2:F))⁻¹)=e6
        first | rfl | exact v_e6 | convert v_e6 using 1 <;> ring
      refine ⟨by change 11<12; decide,by change 0<12; decide,?_,?_⟩
      · change e6=e6
        first | rfl | exact v_e6 | convert v_e6 using 1 <;> ring
      refine ⟨by change 7<13; decide,by change 0<13; decide,?_,?_⟩
      · change (e4)^(3)=(e4)^(3)
        first | rfl | ring
      refine ⟨by change 12<14; decide,by change 0<14; decide,?_,?_⟩
      · change (e6)^(2)=(e6)^(2)
        first | rfl | ring
      refine ⟨by change 13<15; decide,by change 14<15; decide,?_,?_⟩
      · change ((e4)^(3)-(e6)^(2))=((e4)^(3)-(e6)^(2))
        first | rfl | ring
      refine ⟨by change 0<16; decide,by change 0<16; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 16<17; decide,by change 0<17; decide,?_,?_⟩
      · change ((1728:F))⁻¹=((1728:F))⁻¹
        first | rfl | ring
      refine ⟨by change 15<18; decide,by change 17<18; decide,?_,?_⟩
      · change (((e4)^(3)-(e6)^(2))*((1728:F))⁻¹)=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 18<19; decide,by change 0<19; decide,?_,?_⟩
      · change delta=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 7<20; decide,by change 0<20; decide,?_,?_⟩
      · change (e4)^(3)=(e4)^(3)
        first | rfl | ring
      refine ⟨by change 19<21; decide,by change 0<21; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 20<22; decide,by change 21<22; decide,?_,?_⟩
      · change ((e4)^(3)*(delta)⁻¹)=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 22<23; decide,by change 0<23; decide,?_,?_⟩
      · change j=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 2<24; decide,by change 23<24; decide,?_,?_⟩
      · change (partials g j 1 0)=eg
        first | rfl | exact v_eg | convert v_eg using 1 <;> ring
      refine ⟨by change 2<25; decide,by change 23<25; decide,?_,?_⟩
      · change (partials g j 0 1)=ej
        first | rfl | exact v_ej | convert v_ej using 1 <;> ring
      refine ⟨by change 2<26; decide,by change 23<26; decide,?_,?_⟩
      · change (partials g j 1 1)=exy
        first | rfl | exact v_exy | convert v_exy using 1 <;> ring
      refine ⟨by change 2<27; decide,by change 24<27; decide,?_,?_⟩
      · change (g*eg)=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 27<28; decide,by change 0<28; decide,?_,?_⟩
      · change dg=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 23<29; decide,by change 25<29; decide,?_,?_⟩
      · change (j*ej)=dj
        first | rfl | exact v_dj | convert v_dj using 1 <;> ring
      refine ⟨by change 29<30; decide,by change 0<30; decide,?_,?_⟩
      · change dj=dj
        first | rfl | exact v_dj | convert v_dj using 1 <;> ring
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
      · change (-e4)=(-e4)
        first | rfl | ring
      refine ⟨by change 38<39; decide,by change 7<39; decide,?_,?_⟩
      · change ((-e4)*e4)=(-(e4)^(2))
        first | rfl | ring
      refine ⟨by change 39<40; decide,by change 12<40; decide,?_,?_⟩
      · change ((-(e4)^(2))*e6)=((-(e4)^(2))*e6)
        first | rfl | ring
      refine ⟨by change 19<41; decide,by change 0<41; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 40<42; decide,by change 41<42; decide,?_,?_⟩
      · change (((-(e4)^(2))*e6)*(delta)⁻¹)=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 42<43; decide,by change 0<43; decide,?_,?_⟩
      · change jDot=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 0<44; decide,by change 0<44; decide,?_,?_⟩
      · change (((-12):Int):F)=(-(12:F))
        first | rfl | norm_num
      refine ⟨by change 44<45; decide,by change 12<45; decide,?_,?_⟩
      · change ((-(12:F))*e6)=((-(12:F))*e6)
        first | rfl | ring
      refine ⟨by change 45<46; decide,by change 30<46; decide,?_,?_⟩
      · change (((-(12:F))*e6)*dj)=(((-(12:F))*e6)*dj)
        first | rfl | ring
      refine ⟨by change 0<47; decide,by change 0<47; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 47<48; decide,by change 7<48; decide,?_,?_⟩
      · change ((s:F)*e4)=((s:F)*e4)
        first | rfl | ring
      refine ⟨by change 48<49; decide,by change 28<49; decide,?_,?_⟩
      · change (((s:F)*e4)*dg)=(((s:F)*e4)*dg)
        first | rfl | ring
      refine ⟨by change 49<50; decide,by change 0<50; decide,?_,?_⟩
      · change ((((s:F)*e4)*dg))⁻¹=((((s:F)*e4)*dg))⁻¹
        first | rfl | ring
      refine ⟨by change 46<51; decide,by change 50<51; decide,?_,?_⟩
      · change ((((-(12:F))*e6)*dj)*((((s:F)*e4)*dg))⁻¹)=e2
        first | rfl | exact v_e2 | convert v_e2 using 1 <;> ring
      refine ⟨by change 51<52; decide,by change 0<52; decide,?_,?_⟩
      · change e2=e2
        first | rfl | exact v_e2 | convert v_e2 using 1 <;> ring
      refine ⟨by change 0<53; decide,by change 0<53; decide,?_,?_⟩
      · change (((-(s : Int)):Int):F)=(-(s:F))
        first | rfl | norm_num
      refine ⟨by change 0<54; decide,by change 0<54; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 54<55; decide,by change 0<55; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 53<56; decide,by change 55<56; decide,?_,?_⟩
      · change ((-(s:F))*((12:F))⁻¹)=((-(s:F))*((12:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 56<57; decide,by change 52<57; decide,?_,?_⟩
      · change (((-(s:F))*((12:F))⁻¹)*e2)=(((-(s:F))*((12:F))⁻¹)*e2)
        first | rfl | ring
      refine ⟨by change 57<58; decide,by change 2<58; decide,?_,?_⟩
      · change ((((-(s:F))*((12:F))⁻¹)*e2)*g)=gDot
        first | rfl | exact v_gDot | convert v_gDot using 1 <;> ring
      refine ⟨by change 58<59; decide,by change 0<59; decide,?_,?_⟩
      · change gDot=gDot
        first | rfl | exact v_gDot | convert v_gDot using 1 <;> ring
      refine ⟨by change 7<60; decide,by change 52<60; decide,?_,?_⟩
      · change (e4*e2)=(e4*e2)
        first | rfl | ring
      refine ⟨by change 60<61; decide,by change 0<61; decide,?_,?_⟩
      · change ((e4*e2))⁻¹=((e4*e2))⁻¹
        first | rfl | ring
      refine ⟨by change 12<62; decide,by change 61<62; decide,?_,?_⟩
      · change (e6*((e4*e2))⁻¹)=e0
        first | rfl | exact v_e0 | convert v_e0 using 1 <;> ring
      refine ⟨by change 62<63; decide,by change 0<63; decide,?_,?_⟩
      · change e0=e0
        first | rfl | exact v_e0 | convert v_e0 using 1 <;> ring
      refine ⟨by change 59<64; decide,by change 24<64; decide,?_,?_⟩
      · change (gDot*eg)=(gDot*eg)
        first | rfl | ring
      refine ⟨by change 2<65; decide,by change 23<65; decide,?_,?_⟩
      · change (partials g j 2 0)=(partials g j 2 0)
        first | rfl | ring
      refine ⟨by change 59<66; decide,by change 65<66; decide,?_,?_⟩
      · change (gDot*(partials g j 2 0))=(gDot*(partials g j 2 0))
        first | rfl | ring
      refine ⟨by change 43<67; decide,by change 26<67; decide,?_,?_⟩
      · change (jDot*exy)=(jDot*exy)
        first | rfl | ring
      refine ⟨by change 66<68; decide,by change 67<68; decide,?_,?_⟩
      · change ((gDot*(partials g j 2 0))+(jDot*exy))=((gDot*(partials g j 2 0))+(jDot*exy))
        first | rfl | ring
      refine ⟨by change 2<69; decide,by change 68<69; decide,?_,?_⟩
      · change (g*((gDot*(partials g j 2 0))+(jDot*exy)))=(g*((gDot*(partials g j 2 0))+(jDot*exy)))
        first | rfl | ring
      refine ⟨by change 64<70; decide,by change 69<70; decide,?_,?_⟩
      · change ((gDot*eg)+(g*((gDot*(partials g j 2 0))+(jDot*exy))))=dgDot
        first | rfl | exact v_dgDot | convert v_dgDot using 1 <;> ring
      refine ⟨by change 70<71; decide,by change 0<71; decide,?_,?_⟩
      · change dgDot=dgDot
        first | rfl | exact v_dgDot | convert v_dgDot using 1 <;> ring
      refine ⟨by change 43<72; decide,by change 25<72; decide,?_,?_⟩
      · change (jDot*ej)=(jDot*ej)
        first | rfl | ring
      refine ⟨by change 2<73; decide,by change 23<73; decide,?_,?_⟩
      · change (partials g j 0 2)=(partials g j 0 2)
        first | rfl | ring
      refine ⟨by change 43<74; decide,by change 73<74; decide,?_,?_⟩
      · change (jDot*(partials g j 0 2))=(jDot*(partials g j 0 2))
        first | rfl | ring
      refine ⟨by change 59<75; decide,by change 26<75; decide,?_,?_⟩
      · change (gDot*exy)=(gDot*exy)
        first | rfl | ring
      refine ⟨by change 74<76; decide,by change 75<76; decide,?_,?_⟩
      · change ((jDot*(partials g j 0 2))+(gDot*exy))=((jDot*(partials g j 0 2))+(gDot*exy))
        first | rfl | ring
      refine ⟨by change 23<77; decide,by change 76<77; decide,?_,?_⟩
      · change (j*((jDot*(partials g j 0 2))+(gDot*exy)))=(j*((jDot*(partials g j 0 2))+(gDot*exy)))
        first | rfl | ring
      refine ⟨by change 72<78; decide,by change 77<78; decide,?_,?_⟩
      · change ((jDot*ej)+(j*((jDot*(partials g j 0 2))+(gDot*exy))))=djDot
        first | rfl | exact v_djDot | convert v_djDot using 1 <;> ring
      refine ⟨by change 78<79; decide,by change 0<79; decide,?_,?_⟩
      · change djDot=djDot
        first | rfl | exact v_djDot | convert v_djDot using 1 <;> ring
      refine ⟨by change 0<80; decide,by change 0<80; decide,?_,?_⟩
      · change (((-(s : Int)):Int):F)=(-(s:F))
        first | rfl | norm_num
      refine ⟨by change 80<81; decide,by change 71<81; decide,?_,?_⟩
      · change ((-(s:F))*dgDot)=((-(s:F))*dgDot)
        first | rfl | ring
      refine ⟨by change 0<82; decide,by change 0<82; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 82<83; decide,by change 0<83; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 81<84; decide,by change 83<84; decide,?_,?_⟩
      · change (((-(s:F))*dgDot)*((12:F))⁻¹)=(((-(s:F))*dgDot)*((12:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 63<85; decide,by change 79<85; decide,?_,?_⟩
      · change (e0*djDot)=(e0*djDot)
        first | rfl | ring
      refine ⟨by change 84<86; decide,by change 85<86; decide,?_,?_⟩
      · change ((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))=((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))
        first | rfl | ring
      refine ⟨by change 30<87; decide,by change 0<87; decide,?_,?_⟩
      · change (dj)⁻¹=(dj)⁻¹
        first | rfl | ring
      refine ⟨by change 86<88; decide,by change 87<88; decide,?_,?_⟩
      · change (((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))*(dj)⁻¹)=e0Dot
        first | rfl | exact v_e0Dot | convert v_e0Dot using 1 <;> ring
      refine ⟨by change 88<89; decide,by change 0<89; decide,?_,?_⟩
      · change e0Dot=e0Dot
        first | rfl | exact v_e0Dot | convert v_e0Dot using 1 <;> ring
      refine ⟨by change 0<90; decide,by change 0<90; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 90<91; decide,by change 89<91; decide,?_,?_⟩
      · change ((12:F)*e0Dot)=((12:F)*e0Dot)
        first | rfl | ring
      refine ⟨by change 63<92; decide,by change 0<92; decide,?_,?_⟩
      · change (e0)⁻¹=(e0)⁻¹
        first | rfl | ring
      refine ⟨by change 91<93; decide,by change 92<93; decide,?_,?_⟩
      · change (((12:F)*e0Dot)*(e0)⁻¹)=(((12:F)*e0Dot)*(e0)⁻¹)
        first | rfl | ring
      refine ⟨by change 0<94; decide,by change 0<94; decide,?_,?_⟩
      · change ((6:Int):F)=(6:F)
        first | rfl | norm_num
      refine ⟨by change 94<95; decide,by change 7<95; decide,?_,?_⟩
      · change ((6:F)*e4)=((6:F)*e4)
        first | rfl | ring
      refine ⟨by change 95<96; decide,by change 7<96; decide,?_,?_⟩
      · change (((6:F)*e4)*e4)=(((6:F)*e4)*e4)
        first | rfl | ring
      refine ⟨by change 12<97; decide,by change 0<97; decide,?_,?_⟩
      · change (e6)⁻¹=(e6)⁻¹
        first | rfl | ring
      refine ⟨by change 96<98; decide,by change 97<98; decide,?_,?_⟩
      · change ((((6:F)*e4)*e4)*(e6)⁻¹)=((((6:F)*e4)*e4)*(e6)⁻¹)
        first | rfl | ring
      refine ⟨by change 93<99; decide,by change 98<99; decide,?_,?_⟩
      · change ((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))=((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))
        first | rfl | ring
      refine ⟨by change 0<100; decide,by change 0<100; decide,?_,?_⟩
      · change ((4:Int):F)=(4:F)
        first | rfl | norm_num
      refine ⟨by change 100<101; decide,by change 12<101; decide,?_,?_⟩
      · change ((4:F)*e6)=((4:F)*e6)
        first | rfl | ring
      refine ⟨by change 7<102; decide,by change 0<102; decide,?_,?_⟩
      · change (e4)⁻¹=(e4)⁻¹
        first | rfl | ring
      refine ⟨by change 101<103; decide,by change 102<103; decide,?_,?_⟩
      · change (((4:F)*e6)*(e4)⁻¹)=(((4:F)*e6)*(e4)⁻¹)
        first | rfl | ring
      refine ⟨by change 99<104; decide,by change 103<104; decide,?_,?_⟩
      · change (((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))=(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))
        first | rfl | ring
      refine ⟨by change 52<105; decide,by change 104<105; decide,?_,?_⟩
      · change (e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))=(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))
        first | rfl | ring
      refine ⟨by change 7<106; decide,by change 105<106; decide,?_,?_⟩
      · change (e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))=(e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))
        first | rfl | ring
      refine ⟨by change 52<107; decide,by change 52<107; decide,?_,?_⟩
      · change (e2*e2)=(e2)^(2)
        first | rfl | ring
      refine ⟨by change 106<108; decide,by change 107<108; decide,?_,?_⟩
      · change ((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))=((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))
        first | rfl | ring
      refine ⟨by change 0<109; decide,by change 0<109; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 0<110; decide,by change 0<110; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 109<111; decide,by change 110<111; decide,?_,?_⟩
      · change ((ell:F)*(ell:F))=((ell:F))^(2)
        first | rfl | ring
      refine ⟨by change 111<112; decide,by change 0<112; decide,?_,?_⟩
      · change (((ell:F))^(2))⁻¹=(((ell:F))^(2))⁻¹
        first | rfl | ring
      refine ⟨by change 108<113; decide,by change 112<113; decide,?_,?_⟩
      · change (((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))*(((ell:F))^(2))⁻¹)=e4L
        first | rfl | exact v_e4L | convert v_e4L using 1 <;> ring
      refine ⟨by change 113<114; decide,by change 0<114; decide,?_,?_⟩
      · change e4L=e4L
        first | rfl | exact v_e4L | convert v_e4L using 1 <;> ring
      refine ⟨by change 114<115; decide,by change 0<115; decide,?_,?_⟩
      · change (e4L)^(3)=(e4L)^(3)
        first | rfl | ring
      refine ⟨by change 37<116; decide,by change 0<116; decide,?_,?_⟩
      · change (deltaL)⁻¹=(deltaL)⁻¹
        first | rfl | ring
      refine ⟨by change 115<117; decide,by change 116<117; decide,?_,?_⟩
      · change ((e4L)^(3)*(deltaL)⁻¹)=jL
        first | rfl | exact v_jL | convert v_jL using 1 <;> ring
      refine ⟨by change 117<118; decide,by change 0<118; decide,?_,?_⟩
      · change jL=jL
        first | rfl | exact v_jL | convert v_jL using 1 <;> ring
      refine ⟨by change 0<119; decide,by change 0<119; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 119<120; decide,by change 0<120; decide,?_,?_⟩
      · change ((ell:F))^(s)=((ell:F))^(s)
        first | rfl | ring
      refine ⟨by change 2<121; decide,by change 0<121; decide,?_,?_⟩
      · change (g)⁻¹=(g)⁻¹
        first | rfl | ring
      refine ⟨by change 120<122; decide,by change 121<122; decide,?_,?_⟩
      · change (((ell:F))^(s)*(g)⁻¹)=f
        first | rfl | exact v_f | convert v_f using 1 <;> ring
      refine ⟨by change 122<123; decide,by change 0<123; decide,?_,?_⟩
      · change f=f
        first | rfl | exact v_f | convert v_f using 1 <;> ring
      refine ⟨by change 0<124; decide,by change 0<124; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 124<125; decide,by change 52<125; decide,?_,?_⟩
      · change ((s:F)*e2)=((s:F)*e2)
        first | rfl | ring
      refine ⟨by change 125<126; decide,by change 123<126; decide,?_,?_⟩
      · change (((s:F)*e2)*f)=(((s:F)*e2)*f)
        first | rfl | ring
      refine ⟨by change 0<127; decide,by change 0<127; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 127<128; decide,by change 0<128; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 126<129; decide,by change 128<129; decide,?_,?_⟩
      · change ((((s:F)*e2)*f)*((12:F))⁻¹)=fDot
        first | rfl | exact v_fDot | convert v_fDot using 1 <;> ring
      refine ⟨by change 129<130; decide,by change 0<130; decide,?_,?_⟩
      · change fDot=fDot
        first | rfl | exact v_fDot | convert v_fDot using 1 <;> ring
      refine ⟨by change 130<131; decide,by change 0<131; decide,?_,?_⟩
      · change (-fDot)=(-fDot)
        first | rfl | ring
      refine ⟨by change 123<132; decide,by change 118<132; decide,?_,?_⟩
      · change (partials f jL 1 0)=(partials f jL 1 0)
        first | rfl | ring
      refine ⟨by change 131<133; decide,by change 132<133; decide,?_,?_⟩
      · change ((-fDot)*(partials f jL 1 0))=((-fDot)*(partials f jL 1 0))
        first | rfl | ring
      refine ⟨by change 0<134; decide,by change 0<134; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 123<135; decide,by change 118<135; decide,?_,?_⟩
      · change (partials f jL 0 1)=(partials f jL 0 1)
        first | rfl | ring
      refine ⟨by change 134<136; decide,by change 135<136; decide,?_,?_⟩
      · change ((ell:F)*(partials f jL 0 1))=((ell:F)*(partials f jL 0 1))
        first | rfl | ring
      refine ⟨by change 136<137; decide,by change 0<137; decide,?_,?_⟩
      · change (((ell:F)*(partials f jL 0 1)))⁻¹=(((ell:F)*(partials f jL 0 1)))⁻¹
        first | rfl | ring
      refine ⟨by change 133<138; decide,by change 137<138; decide,?_,?_⟩
      · change (((-fDot)*(partials f jL 1 0))*(((ell:F)*(partials f jL 0 1)))⁻¹)=jLDot
        first | rfl | exact v_jLDot | convert v_jLDot using 1 <;> ring
      refine ⟨by change 138<139; decide,by change 0<139; decide,?_,?_⟩
      · change jLDot=jLDot
        first | rfl | exact v_jLDot | convert v_jLDot using 1 <;> ring
      refine ⟨by change 114<140; decide,by change 0<140; decide,?_,?_⟩
      · change (-e4L)=(-e4L)
        first | rfl | ring
      refine ⟨by change 140<141; decide,by change 139<141; decide,?_,?_⟩
      · change ((-e4L)*jLDot)=((-e4L)*jLDot)
        first | rfl | ring
      refine ⟨by change 118<142; decide,by change 0<142; decide,?_,?_⟩
      · change (jL)⁻¹=(jL)⁻¹
        first | rfl | ring
      refine ⟨by change 141<143; decide,by change 142<143; decide,?_,?_⟩
      · change (((-e4L)*jLDot)*(jL)⁻¹)=e6L
        first | rfl | exact v_e6L | convert v_e6L using 1 <;> ring
      refine ⟨by change 143<144; decide,by change 0<144; decide,?_,?_⟩
      · change e6L=e6L
        first | rfl | exact v_e6L | convert v_e6L using 1 <;> ring
      refine ⟨by change 0<145; decide,by change 0<145; decide,?_,?_⟩
      · change (((-3):Int):F)=(-(3:F))
        first | rfl | norm_num
      refine ⟨by change 0<146; decide,by change 0<146; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 146<147; decide,by change 0<147; decide,?_,?_⟩
      · change ((ell:F))^(4)=((ell:F))^(4)
        first | rfl | ring
      refine ⟨by change 145<148; decide,by change 147<148; decide,?_,?_⟩
      · change ((-(3:F))*((ell:F))^(4))=((-(3:F))*((ell:F))^(4))
        first | rfl | ring
      refine ⟨by change 148<149; decide,by change 114<149; decide,?_,?_⟩
      · change (((-(3:F))*((ell:F))^(4))*e4L)=(((-(3:F))*((ell:F))^(4))*e4L)
        first | rfl | ring
      refine ⟨by change 149<150; decide,by change 0<150; decide,?_,?_⟩
      · change (((-(3:F))*((ell:F))^(4))*e4L)=(((-(3:F))*((ell:F))^(4))*e4L)
        first | rfl | ring
      refine ⟨by change 0<151; decide,by change 0<151; decide,?_,?_⟩
      · change (((-2):Int):F)=(-(2:F))
        first | rfl | norm_num
      refine ⟨by change 0<152; decide,by change 0<152; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 152<153; decide,by change 0<153; decide,?_,?_⟩
      · change ((ell:F))^(6)=((ell:F))^(6)
        first | rfl | ring
      refine ⟨by change 151<154; decide,by change 153<154; decide,?_,?_⟩
      · change ((-(2:F))*((ell:F))^(6))=((-(2:F))*((ell:F))^(6))
        first | rfl | ring
      refine ⟨by change 154<155; decide,by change 144<155; decide,?_,?_⟩
      · change (((-(2:F))*((ell:F))^(6))*e6L)=(((-(2:F))*((ell:F))^(6))*e6L)
        first | rfl | ring
      refine ⟨by change 155<156; decide,by change 0<156; decide,?_,?_⟩
      · change (((-(2:F))*((ell:F))^(6))*e6L)=(((-(2:F))*((ell:F))^(6))*e6L)
        first | rfl | ring
      refine ⟨by change 0<157; decide,by change 0<157; decide,?_,?_⟩
      · change (((-(ell : Int)):Int):F)=(-(ell:F))
        first | rfl | norm_num
      refine ⟨by change 157<158; decide,by change 52<158; decide,?_,?_⟩
      · change ((-(ell:F))*e2)=((-(ell:F))*e2)
        first | rfl | ring
      refine ⟨by change 0<159; decide,by change 0<159; decide,?_,?_⟩
      · change ((2:Int):F)=(2:F)
        first | rfl | norm_num
      refine ⟨by change 159<160; decide,by change 0<160; decide,?_,?_⟩
      · change ((2:F))⁻¹=((2:F))⁻¹
        first | rfl | ring
      refine ⟨by change 158<161; decide,by change 160<161; decide,?_,?_⟩
      · change (((-(ell:F))*e2)*((2:F))⁻¹)=(((-(ell:F))*e2)*((2:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 161<162; decide,by change 0<162; decide,?_,?_⟩
      · change (((-(ell:F))*e2)*((2:F))⁻¹)=(((-(ell:F))*e2)*((2:F))⁻¹)
        first | rfl | ring
      trivial
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.pythonPrepareCode ell s++SEAClassicTargetProgram.pythonRegularCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    have aValue := meaning 150 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have bValue := meaning 156 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have sumValue := meaning 162 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have joined := mk_congr aValue bValue sumValue
    have last : SEAClassicTargetValues.Target.mk (values 150) (values 156) (values 162)=
        SEAClassicTargetValues.Target.mk result.a result.b result.coordinateSum := by
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    exact joined.trans last
  · let values : Nat → F := fun
      | 0 => a
      | 1 => b
      | 2 => g
      | 3 => (-a)
      | 4 => (3:F)
      | 5 => ((3:F))⁻¹
      | 6 => e4
      | 7 => e4
      | 8 => (-b)
      | 9 => (2:F)
      | 10 => ((2:F))⁻¹
      | 11 => e6
      | 12 => e6
      | 13 => (e4)^(2)
      | 14 => (e4)^(3)
      | 15 => (e6)^(2)
      | 16 => ((e4)^(3)-(e6)^(2))
      | 17 => (1728:F)
      | 18 => ((1728:F))⁻¹
      | 19 => delta
      | 20 => delta
      | 21 => (e4)^(2)
      | 22 => (e4)^(3)
      | 23 => (delta)⁻¹
      | 24 => j
      | 25 => j
      | 26 => eg
      | 27 => ej
      | 28 => exy
      | 29 => dg
      | 30 => dg
      | 31 => dj
      | 32 => dj
      | 33 => (g)^(12/s)
      | 34 => (delta*(g)^(12/s))
      | 35 => (ell:F)
      | 36 => ((ell:F))^(12)
      | 37 => (((ell:F))^(12))⁻¹
      | 38 => deltaL
      | 39 => deltaL
      | 40 => (-e4)
      | 41 => (-(e4)^(2))
      | 42 => ((-(e4)^(2))*e6)
      | 43 => (delta)⁻¹
      | 44 => jDot
      | 45 => jDot
      | 46 => (-(12:F))
      | 47 => ((-(12:F))*e6)
      | 48 => (((-(12:F))*e6)*dj)
      | 49 => (s:F)
      | 50 => ((s:F)*e4)
      | 51 => (((s:F)*e4)*dg)
      | 52 => ((((s:F)*e4)*dg))⁻¹
      | 53 => e2
      | 54 => e2
      | 55 => (-(s:F))
      | 56 => (12:F)
      | 57 => ((12:F))⁻¹
      | 58 => ((-(s:F))*((12:F))⁻¹)
      | 59 => (((-(s:F))*((12:F))⁻¹)*e2)
      | 60 => gDot
      | 61 => gDot
      | 62 => (e4*e2)
      | 63 => ((e4*e2))⁻¹
      | 64 => e0
      | 65 => e0
      | 66 => (gDot*eg)
      | 67 => (partials g j 2 0)
      | 68 => (gDot*(partials g j 2 0))
      | 69 => (jDot*exy)
      | 70 => ((gDot*(partials g j 2 0))+(jDot*exy))
      | 71 => (g*((gDot*(partials g j 2 0))+(jDot*exy)))
      | 72 => dgDot
      | 73 => dgDot
      | 74 => (jDot*ej)
      | 75 => (partials g j 0 2)
      | 76 => (jDot*(partials g j 0 2))
      | 77 => (gDot*exy)
      | 78 => ((jDot*(partials g j 0 2))+(gDot*exy))
      | 79 => (j*((jDot*(partials g j 0 2))+(gDot*exy)))
      | 80 => djDot
      | 81 => djDot
      | 82 => (-(s:F))
      | 83 => ((-(s:F))*dgDot)
      | 84 => (12:F)
      | 85 => ((12:F))⁻¹
      | 86 => (((-(s:F))*dgDot)*((12:F))⁻¹)
      | 87 => (e0*djDot)
      | 88 => ((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))
      | 89 => (dj)⁻¹
      | 90 => e0Dot
      | 91 => e0Dot
      | 92 => (12:F)
      | 93 => ((12:F)*e0Dot)
      | 94 => (e0)⁻¹
      | 95 => (((12:F)*e0Dot)*(e0)⁻¹)
      | 96 => (6:F)
      | 97 => ((6:F)*e4)
      | 98 => (((6:F)*e4)*e4)
      | 99 => (e6)⁻¹
      | 100 => ((((6:F)*e4)*e4)*(e6)⁻¹)
      | 101 => ((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))
      | 102 => (4:F)
      | 103 => ((4:F)*e6)
      | 104 => (e4)⁻¹
      | 105 => (((4:F)*e6)*(e4)⁻¹)
      | 106 => (((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))
      | 107 => (e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))
      | 108 => (e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))
      | 109 => (e2)^(2)
      | 110 => ((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))
      | 111 => (ell:F)
      | 112 => (ell:F)
      | 113 => ((ell:F))^(2)
      | 114 => (((ell:F))^(2))⁻¹
      | 115 => e4L
      | 116 => e4L
      | 117 => (e4L)^(2)
      | 118 => (e4L)^(3)
      | 119 => (deltaL)⁻¹
      | 120 => jL
      | 121 => jL
      | 122 => (ell:F)
      | 123 => ((ell:F))^(s)
      | 124 => (g)⁻¹
      | 125 => f
      | 126 => f
      | 127 => (s:F)
      | 128 => ((s:F)*e2)
      | 129 => (((s:F)*e2)*f)
      | 130 => (12:F)
      | 131 => ((12:F))⁻¹
      | 132 => fDot
      | 133 => fDot
      | 134 => (-fDot)
      | 135 => (partials f jL 1 0)
      | 136 => ((-fDot)*(partials f jL 1 0))
      | 137 => (ell:F)
      | 138 => (partials f jL 0 1)
      | 139 => ((ell:F)*(partials f jL 0 1))
      | 140 => (((ell:F)*(partials f jL 0 1)))⁻¹
      | 141 => jLDot
      | 142 => jLDot
      | 143 => (-e4L)
      | 144 => ((-e4L)*jLDot)
      | 145 => (jL)⁻¹
      | 146 => e6L
      | 147 => e6L
      | 148 => (-(3:F))
      | 149 => (ell:F)
      | 150 => ((ell:F))^(4)
      | 151 => ((-(3:F))*((ell:F))^(4))
      | 152 => (((-(3:F))*((ell:F))^(4))*e4L)
      | 153 => (((-(3:F))*((ell:F))^(4))*e4L)
      | 154 => (-(2:F))
      | 155 => (ell:F)
      | 156 => ((ell:F))^(6)
      | 157 => ((-(2:F))*((ell:F))^(6))
      | 158 => (((-(2:F))*((ell:F))^(6))*e6L)
      | 159 => (((-(2:F))*((ell:F))^(6))*e6L)
      | 160 => (-(ell:F))
      | 161 => ((-(ell:F))*e2)
      | 162 => (2:F)
      | 163 => ((2:F))⁻¹
      | 164 => (((-(ell:F))*e2)*((2:F))⁻¹)
      | 165 => (((-(ell:F))*e2)*((2:F))⁻¹)
      | _ => 0
    have certificate : SEAHeightProgramCertificate.Certificate (operation partials) values (SEAClassicTargetProgram.csharpPrepareCode ell s++SEAClassicTargetProgram.csharpRegularCode ell s) 3 := by
      dsimp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.cons_append,List.nil_append]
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
      · change ((-a)*((3:F))⁻¹)=e4
        first | rfl | exact v_e4 | convert v_e4 using 1 <;> ring
      refine ⟨by change 6<7; decide,by change 0<7; decide,?_,?_⟩
      · change e4=e4
        first | rfl | exact v_e4 | convert v_e4 using 1 <;> ring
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
      · change ((-b)*((2:F))⁻¹)=e6
        first | rfl | exact v_e6 | convert v_e6 using 1 <;> ring
      refine ⟨by change 11<12; decide,by change 0<12; decide,?_,?_⟩
      · change e6=e6
        first | rfl | exact v_e6 | convert v_e6 using 1 <;> ring
      refine ⟨by change 7<13; decide,by change 7<13; decide,?_,?_⟩
      · change (e4*e4)=(e4)^(2)
        first | rfl | ring
      refine ⟨by change 13<14; decide,by change 7<14; decide,?_,?_⟩
      · change ((e4)^(2)*e4)=(e4)^(3)
        first | rfl | ring
      refine ⟨by change 12<15; decide,by change 12<15; decide,?_,?_⟩
      · change (e6*e6)=(e6)^(2)
        first | rfl | ring
      refine ⟨by change 14<16; decide,by change 15<16; decide,?_,?_⟩
      · change ((e4)^(3)-(e6)^(2))=((e4)^(3)-(e6)^(2))
        first | rfl | ring
      refine ⟨by change 0<17; decide,by change 0<17; decide,?_,?_⟩
      · change ((1728:Int):F)=(1728:F)
        first | rfl | norm_num
      refine ⟨by change 17<18; decide,by change 0<18; decide,?_,?_⟩
      · change ((1728:F))⁻¹=((1728:F))⁻¹
        first | rfl | ring
      refine ⟨by change 16<19; decide,by change 18<19; decide,?_,?_⟩
      · change (((e4)^(3)-(e6)^(2))*((1728:F))⁻¹)=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 19<20; decide,by change 0<20; decide,?_,?_⟩
      · change delta=delta
        first | rfl | exact v_delta | convert v_delta using 1 <;> ring
      refine ⟨by change 7<21; decide,by change 7<21; decide,?_,?_⟩
      · change (e4*e4)=(e4)^(2)
        first | rfl | ring
      refine ⟨by change 21<22; decide,by change 7<22; decide,?_,?_⟩
      · change ((e4)^(2)*e4)=(e4)^(3)
        first | rfl | ring
      refine ⟨by change 20<23; decide,by change 0<23; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 22<24; decide,by change 23<24; decide,?_,?_⟩
      · change ((e4)^(3)*(delta)⁻¹)=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 24<25; decide,by change 0<25; decide,?_,?_⟩
      · change j=j
        first | rfl | exact v_j | convert v_j using 1 <;> ring
      refine ⟨by change 2<26; decide,by change 25<26; decide,?_,?_⟩
      · change (partials g j 1 0)=eg
        first | rfl | exact v_eg | convert v_eg using 1 <;> ring
      refine ⟨by change 2<27; decide,by change 25<27; decide,?_,?_⟩
      · change (partials g j 0 1)=ej
        first | rfl | exact v_ej | convert v_ej using 1 <;> ring
      refine ⟨by change 2<28; decide,by change 25<28; decide,?_,?_⟩
      · change (partials g j 1 1)=exy
        first | rfl | exact v_exy | convert v_exy using 1 <;> ring
      refine ⟨by change 2<29; decide,by change 26<29; decide,?_,?_⟩
      · change (g*eg)=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 29<30; decide,by change 0<30; decide,?_,?_⟩
      · change dg=dg
        first | rfl | exact v_dg | convert v_dg using 1 <;> ring
      refine ⟨by change 25<31; decide,by change 27<31; decide,?_,?_⟩
      · change (j*ej)=dj
        first | rfl | exact v_dj | convert v_dj using 1 <;> ring
      refine ⟨by change 31<32; decide,by change 0<32; decide,?_,?_⟩
      · change dj=dj
        first | rfl | exact v_dj | convert v_dj using 1 <;> ring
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
      · change (-e4)=(-e4)
        first | rfl | ring
      refine ⟨by change 40<41; decide,by change 7<41; decide,?_,?_⟩
      · change ((-e4)*e4)=(-(e4)^(2))
        first | rfl | ring
      refine ⟨by change 41<42; decide,by change 12<42; decide,?_,?_⟩
      · change ((-(e4)^(2))*e6)=((-(e4)^(2))*e6)
        first | rfl | ring
      refine ⟨by change 20<43; decide,by change 0<43; decide,?_,?_⟩
      · change (delta)⁻¹=(delta)⁻¹
        first | rfl | ring
      refine ⟨by change 42<44; decide,by change 43<44; decide,?_,?_⟩
      · change (((-(e4)^(2))*e6)*(delta)⁻¹)=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 44<45; decide,by change 0<45; decide,?_,?_⟩
      · change jDot=jDot
        first | rfl | exact v_jDot | convert v_jDot using 1 <;> ring
      refine ⟨by change 0<46; decide,by change 0<46; decide,?_,?_⟩
      · change (((-12):Int):F)=(-(12:F))
        first | rfl | norm_num
      refine ⟨by change 46<47; decide,by change 12<47; decide,?_,?_⟩
      · change ((-(12:F))*e6)=((-(12:F))*e6)
        first | rfl | ring
      refine ⟨by change 47<48; decide,by change 32<48; decide,?_,?_⟩
      · change (((-(12:F))*e6)*dj)=(((-(12:F))*e6)*dj)
        first | rfl | ring
      refine ⟨by change 0<49; decide,by change 0<49; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 49<50; decide,by change 7<50; decide,?_,?_⟩
      · change ((s:F)*e4)=((s:F)*e4)
        first | rfl | ring
      refine ⟨by change 50<51; decide,by change 30<51; decide,?_,?_⟩
      · change (((s:F)*e4)*dg)=(((s:F)*e4)*dg)
        first | rfl | ring
      refine ⟨by change 51<52; decide,by change 0<52; decide,?_,?_⟩
      · change ((((s:F)*e4)*dg))⁻¹=((((s:F)*e4)*dg))⁻¹
        first | rfl | ring
      refine ⟨by change 48<53; decide,by change 52<53; decide,?_,?_⟩
      · change ((((-(12:F))*e6)*dj)*((((s:F)*e4)*dg))⁻¹)=e2
        first | rfl | exact v_e2 | convert v_e2 using 1 <;> ring
      refine ⟨by change 53<54; decide,by change 0<54; decide,?_,?_⟩
      · change e2=e2
        first | rfl | exact v_e2 | convert v_e2 using 1 <;> ring
      refine ⟨by change 0<55; decide,by change 0<55; decide,?_,?_⟩
      · change (((-(s : Int)):Int):F)=(-(s:F))
        first | rfl | norm_num
      refine ⟨by change 0<56; decide,by change 0<56; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 56<57; decide,by change 0<57; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 55<58; decide,by change 57<58; decide,?_,?_⟩
      · change ((-(s:F))*((12:F))⁻¹)=((-(s:F))*((12:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 58<59; decide,by change 54<59; decide,?_,?_⟩
      · change (((-(s:F))*((12:F))⁻¹)*e2)=(((-(s:F))*((12:F))⁻¹)*e2)
        first | rfl | ring
      refine ⟨by change 59<60; decide,by change 2<60; decide,?_,?_⟩
      · change ((((-(s:F))*((12:F))⁻¹)*e2)*g)=gDot
        first | rfl | exact v_gDot | convert v_gDot using 1 <;> ring
      refine ⟨by change 60<61; decide,by change 0<61; decide,?_,?_⟩
      · change gDot=gDot
        first | rfl | exact v_gDot | convert v_gDot using 1 <;> ring
      refine ⟨by change 7<62; decide,by change 54<62; decide,?_,?_⟩
      · change (e4*e2)=(e4*e2)
        first | rfl | ring
      refine ⟨by change 62<63; decide,by change 0<63; decide,?_,?_⟩
      · change ((e4*e2))⁻¹=((e4*e2))⁻¹
        first | rfl | ring
      refine ⟨by change 12<64; decide,by change 63<64; decide,?_,?_⟩
      · change (e6*((e4*e2))⁻¹)=e0
        first | rfl | exact v_e0 | convert v_e0 using 1 <;> ring
      refine ⟨by change 64<65; decide,by change 0<65; decide,?_,?_⟩
      · change e0=e0
        first | rfl | exact v_e0 | convert v_e0 using 1 <;> ring
      refine ⟨by change 61<66; decide,by change 26<66; decide,?_,?_⟩
      · change (gDot*eg)=(gDot*eg)
        first | rfl | ring
      refine ⟨by change 2<67; decide,by change 25<67; decide,?_,?_⟩
      · change (partials g j 2 0)=(partials g j 2 0)
        first | rfl | ring
      refine ⟨by change 61<68; decide,by change 67<68; decide,?_,?_⟩
      · change (gDot*(partials g j 2 0))=(gDot*(partials g j 2 0))
        first | rfl | ring
      refine ⟨by change 45<69; decide,by change 28<69; decide,?_,?_⟩
      · change (jDot*exy)=(jDot*exy)
        first | rfl | ring
      refine ⟨by change 68<70; decide,by change 69<70; decide,?_,?_⟩
      · change ((gDot*(partials g j 2 0))+(jDot*exy))=((gDot*(partials g j 2 0))+(jDot*exy))
        first | rfl | ring
      refine ⟨by change 2<71; decide,by change 70<71; decide,?_,?_⟩
      · change (g*((gDot*(partials g j 2 0))+(jDot*exy)))=(g*((gDot*(partials g j 2 0))+(jDot*exy)))
        first | rfl | ring
      refine ⟨by change 66<72; decide,by change 71<72; decide,?_,?_⟩
      · change ((gDot*eg)+(g*((gDot*(partials g j 2 0))+(jDot*exy))))=dgDot
        first | rfl | exact v_dgDot | convert v_dgDot using 1 <;> ring
      refine ⟨by change 72<73; decide,by change 0<73; decide,?_,?_⟩
      · change dgDot=dgDot
        first | rfl | exact v_dgDot | convert v_dgDot using 1 <;> ring
      refine ⟨by change 45<74; decide,by change 27<74; decide,?_,?_⟩
      · change (jDot*ej)=(jDot*ej)
        first | rfl | ring
      refine ⟨by change 2<75; decide,by change 25<75; decide,?_,?_⟩
      · change (partials g j 0 2)=(partials g j 0 2)
        first | rfl | ring
      refine ⟨by change 45<76; decide,by change 75<76; decide,?_,?_⟩
      · change (jDot*(partials g j 0 2))=(jDot*(partials g j 0 2))
        first | rfl | ring
      refine ⟨by change 61<77; decide,by change 28<77; decide,?_,?_⟩
      · change (gDot*exy)=(gDot*exy)
        first | rfl | ring
      refine ⟨by change 76<78; decide,by change 77<78; decide,?_,?_⟩
      · change ((jDot*(partials g j 0 2))+(gDot*exy))=((jDot*(partials g j 0 2))+(gDot*exy))
        first | rfl | ring
      refine ⟨by change 25<79; decide,by change 78<79; decide,?_,?_⟩
      · change (j*((jDot*(partials g j 0 2))+(gDot*exy)))=(j*((jDot*(partials g j 0 2))+(gDot*exy)))
        first | rfl | ring
      refine ⟨by change 74<80; decide,by change 79<80; decide,?_,?_⟩
      · change ((jDot*ej)+(j*((jDot*(partials g j 0 2))+(gDot*exy))))=djDot
        first | rfl | exact v_djDot | convert v_djDot using 1 <;> ring
      refine ⟨by change 80<81; decide,by change 0<81; decide,?_,?_⟩
      · change djDot=djDot
        first | rfl | exact v_djDot | convert v_djDot using 1 <;> ring
      refine ⟨by change 0<82; decide,by change 0<82; decide,?_,?_⟩
      · change (((-(s : Int)):Int):F)=(-(s:F))
        first | rfl | norm_num
      refine ⟨by change 82<83; decide,by change 73<83; decide,?_,?_⟩
      · change ((-(s:F))*dgDot)=((-(s:F))*dgDot)
        first | rfl | ring
      refine ⟨by change 0<84; decide,by change 0<84; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 84<85; decide,by change 0<85; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 83<86; decide,by change 85<86; decide,?_,?_⟩
      · change (((-(s:F))*dgDot)*((12:F))⁻¹)=(((-(s:F))*dgDot)*((12:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 65<87; decide,by change 81<87; decide,?_,?_⟩
      · change (e0*djDot)=(e0*djDot)
        first | rfl | ring
      refine ⟨by change 86<88; decide,by change 87<88; decide,?_,?_⟩
      · change ((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))=((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))
        first | rfl | ring
      refine ⟨by change 32<89; decide,by change 0<89; decide,?_,?_⟩
      · change (dj)⁻¹=(dj)⁻¹
        first | rfl | ring
      refine ⟨by change 88<90; decide,by change 89<90; decide,?_,?_⟩
      · change (((((-(s:F))*dgDot)*((12:F))⁻¹)-(e0*djDot))*(dj)⁻¹)=e0Dot
        first | rfl | exact v_e0Dot | convert v_e0Dot using 1 <;> ring
      refine ⟨by change 90<91; decide,by change 0<91; decide,?_,?_⟩
      · change e0Dot=e0Dot
        first | rfl | exact v_e0Dot | convert v_e0Dot using 1 <;> ring
      refine ⟨by change 0<92; decide,by change 0<92; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 92<93; decide,by change 91<93; decide,?_,?_⟩
      · change ((12:F)*e0Dot)=((12:F)*e0Dot)
        first | rfl | ring
      refine ⟨by change 65<94; decide,by change 0<94; decide,?_,?_⟩
      · change (e0)⁻¹=(e0)⁻¹
        first | rfl | ring
      refine ⟨by change 93<95; decide,by change 94<95; decide,?_,?_⟩
      · change (((12:F)*e0Dot)*(e0)⁻¹)=(((12:F)*e0Dot)*(e0)⁻¹)
        first | rfl | ring
      refine ⟨by change 0<96; decide,by change 0<96; decide,?_,?_⟩
      · change ((6:Int):F)=(6:F)
        first | rfl | norm_num
      refine ⟨by change 96<97; decide,by change 7<97; decide,?_,?_⟩
      · change ((6:F)*e4)=((6:F)*e4)
        first | rfl | ring
      refine ⟨by change 97<98; decide,by change 7<98; decide,?_,?_⟩
      · change (((6:F)*e4)*e4)=(((6:F)*e4)*e4)
        first | rfl | ring
      refine ⟨by change 12<99; decide,by change 0<99; decide,?_,?_⟩
      · change (e6)⁻¹=(e6)⁻¹
        first | rfl | ring
      refine ⟨by change 98<100; decide,by change 99<100; decide,?_,?_⟩
      · change ((((6:F)*e4)*e4)*(e6)⁻¹)=((((6:F)*e4)*e4)*(e6)⁻¹)
        first | rfl | ring
      refine ⟨by change 95<101; decide,by change 100<101; decide,?_,?_⟩
      · change ((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))=((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))
        first | rfl | ring
      refine ⟨by change 0<102; decide,by change 0<102; decide,?_,?_⟩
      · change ((4:Int):F)=(4:F)
        first | rfl | norm_num
      refine ⟨by change 102<103; decide,by change 12<103; decide,?_,?_⟩
      · change ((4:F)*e6)=((4:F)*e6)
        first | rfl | ring
      refine ⟨by change 7<104; decide,by change 0<104; decide,?_,?_⟩
      · change (e4)⁻¹=(e4)⁻¹
        first | rfl | ring
      refine ⟨by change 103<105; decide,by change 104<105; decide,?_,?_⟩
      · change (((4:F)*e6)*(e4)⁻¹)=(((4:F)*e6)*(e4)⁻¹)
        first | rfl | ring
      refine ⟨by change 101<106; decide,by change 105<106; decide,?_,?_⟩
      · change (((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))=(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))
        first | rfl | ring
      refine ⟨by change 54<107; decide,by change 106<107; decide,?_,?_⟩
      · change (e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))=(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹)))
        first | rfl | ring
      refine ⟨by change 7<108; decide,by change 107<108; decide,?_,?_⟩
      · change (e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))=(e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))
        first | rfl | ring
      refine ⟨by change 54<109; decide,by change 54<109; decide,?_,?_⟩
      · change (e2*e2)=(e2)^(2)
        first | rfl | ring
      refine ⟨by change 108<110; decide,by change 109<110; decide,?_,?_⟩
      · change ((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))=((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))
        first | rfl | ring
      refine ⟨by change 0<111; decide,by change 0<111; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 0<112; decide,by change 0<112; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 111<113; decide,by change 112<113; decide,?_,?_⟩
      · change ((ell:F)*(ell:F))=((ell:F))^(2)
        first | rfl | ring
      refine ⟨by change 113<114; decide,by change 0<114; decide,?_,?_⟩
      · change (((ell:F))^(2))⁻¹=(((ell:F))^(2))⁻¹
        first | rfl | ring
      refine ⟨by change 110<115; decide,by change 114<115; decide,?_,?_⟩
      · change (((e4-(e2*(((((12:F)*e0Dot)*(e0)⁻¹)+((((6:F)*e4)*e4)*(e6)⁻¹))-(((4:F)*e6)*(e4)⁻¹))))+(e2)^(2))*(((ell:F))^(2))⁻¹)=e4L
        first | rfl | exact v_e4L | convert v_e4L using 1 <;> ring
      refine ⟨by change 115<116; decide,by change 0<116; decide,?_,?_⟩
      · change e4L=e4L
        first | rfl | exact v_e4L | convert v_e4L using 1 <;> ring
      refine ⟨by change 116<117; decide,by change 116<117; decide,?_,?_⟩
      · change (e4L*e4L)=(e4L)^(2)
        first | rfl | ring
      refine ⟨by change 117<118; decide,by change 116<118; decide,?_,?_⟩
      · change ((e4L)^(2)*e4L)=(e4L)^(3)
        first | rfl | ring
      refine ⟨by change 39<119; decide,by change 0<119; decide,?_,?_⟩
      · change (deltaL)⁻¹=(deltaL)⁻¹
        first | rfl | ring
      refine ⟨by change 118<120; decide,by change 119<120; decide,?_,?_⟩
      · change ((e4L)^(3)*(deltaL)⁻¹)=jL
        first | rfl | exact v_jL | convert v_jL using 1 <;> ring
      refine ⟨by change 120<121; decide,by change 0<121; decide,?_,?_⟩
      · change jL=jL
        first | rfl | exact v_jL | convert v_jL using 1 <;> ring
      refine ⟨by change 0<122; decide,by change 0<122; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 122<123; decide,by change 0<123; decide,?_,?_⟩
      · change ((ell:F))^(s)=((ell:F))^(s)
        first | rfl | ring
      refine ⟨by change 2<124; decide,by change 0<124; decide,?_,?_⟩
      · change (g)⁻¹=(g)⁻¹
        first | rfl | ring
      refine ⟨by change 123<125; decide,by change 124<125; decide,?_,?_⟩
      · change (((ell:F))^(s)*(g)⁻¹)=f
        first | rfl | exact v_f | convert v_f using 1 <;> ring
      refine ⟨by change 125<126; decide,by change 0<126; decide,?_,?_⟩
      · change f=f
        first | rfl | exact v_f | convert v_f using 1 <;> ring
      refine ⟨by change 0<127; decide,by change 0<127; decide,?_,?_⟩
      · change (((s : Int):Int):F)=(s:F)
        first | rfl | norm_num
      refine ⟨by change 127<128; decide,by change 54<128; decide,?_,?_⟩
      · change ((s:F)*e2)=((s:F)*e2)
        first | rfl | ring
      refine ⟨by change 128<129; decide,by change 126<129; decide,?_,?_⟩
      · change (((s:F)*e2)*f)=(((s:F)*e2)*f)
        first | rfl | ring
      refine ⟨by change 0<130; decide,by change 0<130; decide,?_,?_⟩
      · change ((12:Int):F)=(12:F)
        first | rfl | norm_num
      refine ⟨by change 130<131; decide,by change 0<131; decide,?_,?_⟩
      · change ((12:F))⁻¹=((12:F))⁻¹
        first | rfl | ring
      refine ⟨by change 129<132; decide,by change 131<132; decide,?_,?_⟩
      · change ((((s:F)*e2)*f)*((12:F))⁻¹)=fDot
        first | rfl | exact v_fDot | convert v_fDot using 1 <;> ring
      refine ⟨by change 132<133; decide,by change 0<133; decide,?_,?_⟩
      · change fDot=fDot
        first | rfl | exact v_fDot | convert v_fDot using 1 <;> ring
      refine ⟨by change 133<134; decide,by change 0<134; decide,?_,?_⟩
      · change (-fDot)=(-fDot)
        first | rfl | ring
      refine ⟨by change 126<135; decide,by change 121<135; decide,?_,?_⟩
      · change (partials f jL 1 0)=(partials f jL 1 0)
        first | rfl | ring
      refine ⟨by change 134<136; decide,by change 135<136; decide,?_,?_⟩
      · change ((-fDot)*(partials f jL 1 0))=((-fDot)*(partials f jL 1 0))
        first | rfl | ring
      refine ⟨by change 0<137; decide,by change 0<137; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 126<138; decide,by change 121<138; decide,?_,?_⟩
      · change (partials f jL 0 1)=(partials f jL 0 1)
        first | rfl | ring
      refine ⟨by change 137<139; decide,by change 138<139; decide,?_,?_⟩
      · change ((ell:F)*(partials f jL 0 1))=((ell:F)*(partials f jL 0 1))
        first | rfl | ring
      refine ⟨by change 139<140; decide,by change 0<140; decide,?_,?_⟩
      · change (((ell:F)*(partials f jL 0 1)))⁻¹=(((ell:F)*(partials f jL 0 1)))⁻¹
        first | rfl | ring
      refine ⟨by change 136<141; decide,by change 140<141; decide,?_,?_⟩
      · change (((-fDot)*(partials f jL 1 0))*(((ell:F)*(partials f jL 0 1)))⁻¹)=jLDot
        first | rfl | exact v_jLDot | convert v_jLDot using 1 <;> ring
      refine ⟨by change 141<142; decide,by change 0<142; decide,?_,?_⟩
      · change jLDot=jLDot
        first | rfl | exact v_jLDot | convert v_jLDot using 1 <;> ring
      refine ⟨by change 116<143; decide,by change 0<143; decide,?_,?_⟩
      · change (-e4L)=(-e4L)
        first | rfl | ring
      refine ⟨by change 143<144; decide,by change 142<144; decide,?_,?_⟩
      · change ((-e4L)*jLDot)=((-e4L)*jLDot)
        first | rfl | ring
      refine ⟨by change 121<145; decide,by change 0<145; decide,?_,?_⟩
      · change (jL)⁻¹=(jL)⁻¹
        first | rfl | ring
      refine ⟨by change 144<146; decide,by change 145<146; decide,?_,?_⟩
      · change (((-e4L)*jLDot)*(jL)⁻¹)=e6L
        first | rfl | exact v_e6L | convert v_e6L using 1 <;> ring
      refine ⟨by change 146<147; decide,by change 0<147; decide,?_,?_⟩
      · change e6L=e6L
        first | rfl | exact v_e6L | convert v_e6L using 1 <;> ring
      refine ⟨by change 0<148; decide,by change 0<148; decide,?_,?_⟩
      · change (((-3):Int):F)=(-(3:F))
        first | rfl | norm_num
      refine ⟨by change 0<149; decide,by change 0<149; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 149<150; decide,by change 0<150; decide,?_,?_⟩
      · change ((ell:F))^(4)=((ell:F))^(4)
        first | rfl | ring
      refine ⟨by change 148<151; decide,by change 150<151; decide,?_,?_⟩
      · change ((-(3:F))*((ell:F))^(4))=((-(3:F))*((ell:F))^(4))
        first | rfl | ring
      refine ⟨by change 151<152; decide,by change 116<152; decide,?_,?_⟩
      · change (((-(3:F))*((ell:F))^(4))*e4L)=(((-(3:F))*((ell:F))^(4))*e4L)
        first | rfl | ring
      refine ⟨by change 152<153; decide,by change 0<153; decide,?_,?_⟩
      · change (((-(3:F))*((ell:F))^(4))*e4L)=(((-(3:F))*((ell:F))^(4))*e4L)
        first | rfl | ring
      refine ⟨by change 0<154; decide,by change 0<154; decide,?_,?_⟩
      · change (((-2):Int):F)=(-(2:F))
        first | rfl | norm_num
      refine ⟨by change 0<155; decide,by change 0<155; decide,?_,?_⟩
      · change (((ell : Int):Int):F)=(ell:F)
        first | rfl | norm_num
      refine ⟨by change 155<156; decide,by change 0<156; decide,?_,?_⟩
      · change ((ell:F))^(6)=((ell:F))^(6)
        first | rfl | ring
      refine ⟨by change 154<157; decide,by change 156<157; decide,?_,?_⟩
      · change ((-(2:F))*((ell:F))^(6))=((-(2:F))*((ell:F))^(6))
        first | rfl | ring
      refine ⟨by change 157<158; decide,by change 147<158; decide,?_,?_⟩
      · change (((-(2:F))*((ell:F))^(6))*e6L)=(((-(2:F))*((ell:F))^(6))*e6L)
        first | rfl | ring
      refine ⟨by change 158<159; decide,by change 0<159; decide,?_,?_⟩
      · change (((-(2:F))*((ell:F))^(6))*e6L)=(((-(2:F))*((ell:F))^(6))*e6L)
        first | rfl | ring
      refine ⟨by change 0<160; decide,by change 0<160; decide,?_,?_⟩
      · change (((-(ell : Int)):Int):F)=(-(ell:F))
        first | rfl | norm_num
      refine ⟨by change 160<161; decide,by change 54<161; decide,?_,?_⟩
      · change ((-(ell:F))*e2)=((-(ell:F))*e2)
        first | rfl | ring
      refine ⟨by change 0<162; decide,by change 0<162; decide,?_,?_⟩
      · change ((2:Int):F)=(2:F)
        first | rfl | norm_num
      refine ⟨by change 162<163; decide,by change 0<163; decide,?_,?_⟩
      · change ((2:F))⁻¹=((2:F))⁻¹
        first | rfl | ring
      refine ⟨by change 161<164; decide,by change 163<164; decide,?_,?_⟩
      · change (((-(ell:F))*e2)*((2:F))⁻¹)=(((-(ell:F))*e2)*((2:F))⁻¹)
        first | rfl | ring
      refine ⟨by change 164<165; decide,by change 0<165; decide,?_,?_⟩
      · change (((-(ell:F))*e2)*((2:F))⁻¹)=(((-(ell:F))*e2)*((2:F))⁻¹)
        first | rfl | ring
      trivial
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.csharpPrepareCode ell s++SEAClassicTargetProgram.csharpRegularCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    have aValue := meaning 153 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have bValue := meaning 159 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have sumValue := meaning 165 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)
    have joined := mk_congr aValue bValue sumValue
    have last : SEAClassicTargetValues.Target.mk (values 153) (values 159) (values 165)=
        SEAClassicTargetValues.Target.mk result.a result.b result.coordinateSum := by
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    exact joined.trans last

theorem regular_a (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).a=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).a :=
  congrArg SEAClassicTargetValues.Target.a (regular_exact partials csharp ell s a b g)

theorem regular_b (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).b=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).b :=
  congrArg SEAClassicTargetValues.Target.b (regular_exact partials csharp ell s a b g)

theorem regular_sum (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).sum=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).coordinateSum :=
  congrArg SEAClassicTargetValues.Target.sum (regular_exact partials csharp ell s a b g)

end Cryptopals.SEAClassicFieldProgram
