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
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      trivial
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.pythonPrepareCode ell s++SEAClassicTargetProgram.pythonRegularCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    simp only [regular,SEAClassicTargetValues.regular,SEAClassicBranchLayout.prepare,
      SEAClassicBranchLayout.suffix,ite_true,ite_false,Bool.false_eq_true]
    congr 1
    · rw [meaning 150 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    · rw [meaning 156 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    · rw [meaning 162 (by simp only [SEAClassicTargetProgram.pythonPrepareCode,SEAClassicTargetProgram.pythonRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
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
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      refine ⟨by decide,by decide,?_,?_⟩
      · simp only [values,operation,Nat.reduceAdd,Nat.reduceLT,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,Nat.cast_ofNat,squareForm,cubeForm,neg_mul,v_e4,v_e6,v_delta,v_j,v_eg,v_ej,v_exy,v_dg,v_dj,v_deltaL,v_e2,v_gDot,v_jDot,v_e0,v_dgDot,v_djDot,v_e0Dot,v_e4L,v_jL,v_f,v_fDot,v_jLDot,v_e6L,and_self,true_and]
      trivial
    have meaning := SEAHeightProgramCertificate.evaluate_agrees (operation partials) values (SEAClassicTargetProgram.csharpPrepareCode ell s++SEAClassicTargetProgram.csharpRegularCode ell s) 3 certificate
      (initial a b g) (by intro i bound; interval_cases i <;> rfl)
    simp only [regular,SEAClassicTargetValues.regular,SEAClassicBranchLayout.prepare,
      SEAClassicBranchLayout.suffix,ite_true,ite_false,Bool.false_eq_true]
    congr 1
    · rw [meaning 153 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    · rw [meaning 159 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]
    · rw [meaning 165 (by simp only [SEAClassicTargetProgram.csharpPrepareCode,SEAClassicTargetProgram.csharpRegularCode,List.length_append,List.length_cons,List.length_nil]; omega)]
      simp only [values,result,paper,Nat.cast_ofNat,div_eq_mul_inv]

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
