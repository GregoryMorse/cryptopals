import SEAVeluRowPrograms
import SEAVeluNewtonThree
import SEAHeightProgramCertificate

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! The literal row program returns the division-free Newton/Vélu target,
not merely three bounded registers. Input preparation and the public
shape/monic guard are separate composition obligations. -/
namespace Cryptopals.SEAVeluRowMeaning

open SEAHeightProgram SEAHeightProgramSemantics SEAVeluRowPrograms

def frame (c1 c2 c3 a b : Int) (d : Nat) : Environment := fun i =>
  if i=0 then c1 else if i=1 then c2 else if i=2 then c3 else
    if i=3 then a else if i=4 then b else if i=5 then d else 0

def target (answer : Environment) : Int × Int × Int := (answer 30,answer 44,answer 7)

noncomputable def values (p : Nat) (c1 c2 c3 a b : Int) (d : Nat) : Nat → ZMod p :=
  let v0 : ZMod p := (c1 : ZMod p)
  let v1 : ZMod p := (c2 : ZMod p)
  let v2 : ZMod p := (c3 : ZMod p)
  let v3 : ZMod p := (a : ZMod p)
  let v4 : ZMod p := (b : ZMod p)
  let v5 : ZMod p := (d : ZMod p)
  let v6 : ZMod p := -v0
  let v7 : ZMod p := v6
  let v8 : ZMod p := v0*v0
  let v9 : ZMod p := (2 : ZMod p)
  let v10 : ZMod p := v9*v1
  let v11 : ZMod p := v8-v10
  let v12 : ZMod p := v11
  let v13 : ZMod p := -v0
  let v14 : ZMod p := v13*v12
  let v15 : ZMod p := v1*v7
  let v16 : ZMod p := v14-v15
  let v17 : ZMod p := (3 : ZMod p)
  let v18 : ZMod p := v17*v2
  let v19 : ZMod p := v16-v18
  let v20 : ZMod p := v19
  let v21 : ZMod p := (6 : ZMod p)
  let v22 : ZMod p := v21*v12
  let v23 : ZMod p := (2 : ZMod p)
  let v24 : ZMod p := v23*v3
  let v25 : ZMod p := v24*v5
  let v26 : ZMod p := v22+v25
  let v27 : ZMod p := (5 : ZMod p)
  let v28 : ZMod p := v27*v26
  let v29 : ZMod p := v3-v28
  let v30 : ZMod p := v29
  let v31 : ZMod p := (10 : ZMod p)
  let v32 : ZMod p := v31*v20
  let v33 : ZMod p := (6 : ZMod p)
  let v34 : ZMod p := v33*v3
  let v35 : ZMod p := v34*v7
  let v36 : ZMod p := v32+v35
  let v37 : ZMod p := (4 : ZMod p)
  let v38 : ZMod p := v37*v4
  let v39 : ZMod p := v38*v5
  let v40 : ZMod p := v36+v39
  let v41 : ZMod p := (7 : ZMod p)
  let v42 : ZMod p := v41*v40
  let v43 : ZMod p := v4-v42
  let v44 : ZMod p := v43
  fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | 8 => v8
    | 9 => v9
    | 10 => v10
    | 11 => v11
    | 12 => v12
    | 13 => v13
    | 14 => v14
    | 15 => v15
    | 16 => v16
    | 17 => v17
    | 18 => v18
    | 19 => v19
    | 20 => v20
    | 21 => v21
    | 22 => v22
    | 23 => v23
    | 24 => v24
    | 25 => v25
    | 26 => v26
    | 27 => v27
    | 28 => v28
    | 29 => v29
    | 30 => v30
    | 31 => v31
    | 32 => v32
    | 33 => v33
    | 34 => v34
    | 35 => v35
    | 36 => v36
    | 37 => v37
    | 38 => v38
    | 39 => v39
    | 40 => v40
    | 41 => v41
    | 42 => v42
    | 43 => v43
    | 44 => v44
    | _ => 0

theorem certificate (p : Nat) (c1 c2 c3 a b : Int) (d : Nat) :
    SEAHeightProgramCertificate.Certificate (SEAClassicRawSemantics.mathematical p [])
      (values p c1 c2 c3 a b d) code 6 := by
  simp only [SEAHeightProgramCertificate.Certificate,code]
  dsimp only [values,SEAClassicRawSemantics.mathematical]
  norm_num

theorem evaluated_target (p : Nat) (c1 c2 c3 a b : Int) (d : Nat) :
    let answer := evaluate (SEAClassicRawSemantics.mathematical p []) code 6
      (fun i => (frame c1 c2 c3 a b d i : ZMod p))
    (answer 30,answer 44,answer 7)=SEAVeluNewtonThree.targetFromHead (a : ZMod p) (b : ZMod p) d
      ⟨(c1 : ZMod p),(c2 : ZMod p),(c3 : ZMod p)⟩ := by
  have agreed := SEAHeightProgramCertificate.evaluate_agrees
    (SEAClassicRawSemantics.mathematical p []) (values p c1 c2 c3 a b d) code 6
    (certificate p c1 c2 c3 a b d) (fun i => (frame c1 c2 c3 a b d i : ZMod p))
    (by intro i within; interval_cases i <;> simp [frame,values])
  dsimp only
  rw [agreed 30 (by rw [code_length]; omega),agreed 44 (by rw [code_length]; omega),
    agreed 7 (by rw [code_length]; omega)]
  simp [values,SEAVeluNewtonThree.targetFromHead,SEAVeluNewtonThree.secondSum,
    SEAVeluNewtonThree.thirdSum,pow_two]


theorem returned_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (c1 c2 c3 a b : Int) (d : Nat)
    (answer : Environment) (returned : (compute csharp p (frame c1 c2 c3 a b d) ()).value=some answer) :
    ((answer 30 : ZMod p),(answer 44 : ZMod p),(answer 7 : ZMod p))=
      SEAVeluNewtonThree.targetFromHead (a : ZMod p) (b : ZMod p) d
        ⟨(c1 : ZMod p),(c2 : ZMod p),(c3 : ZMod p)⟩ := by
  have decoded := returned_field_program csharp p (frame c1 c2 c3 a b d) answer returned
  exact (congrArg (fun values : Nat → ZMod p => (values 30,values 44,values 7)) decoded).trans
    (evaluated_target p c1 c2 c3 a b d)

theorem returned_targets_equal (leftHost rightHost : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (c1 c2 c3 a b : Int) (d : Nat) (left right : Environment)
    (first : (compute leftHost p (frame c1 c2 c3 a b d) ()).value=some left)
    (second : (compute rightHost p (frame c1 c2 c3 a b d) ()).value=some right) : target left=target right := by
  have same := (returned_target leftHost p c1 c2 c3 a b d left first).trans
    (returned_target rightHost p c1 c2 c3 a b d right second).symm
  have canonical (host : Bool) (answer : Environment)
      (returned : (compute host p (frame c1 c2 c3 a b d) ()).value=some answer)
      (register : Nat) (member : register∈outputs) :=
    returned_canonical host p (Fact.out : Nat.Prime p).pos (frame c1 c2 c3 a b d) answer returned register member
  apply Prod.ext
  · exact SEAElkiesPartialWork.canonical_int_eq p _ _ (canonical leftHost left first 30 (by simp [outputs]))
      (canonical rightHost right second 30 (by simp [outputs])) (congrArg Prod.fst same)
  · apply Prod.ext
    · exact SEAElkiesPartialWork.canonical_int_eq p _ _ (canonical leftHost left first 44 (by simp [outputs]))
        (canonical rightHost right second 44 (by simp [outputs])) (congrArg (fun value => value.2.1) same)
    · exact SEAElkiesPartialWork.canonical_int_eq p _ _ (canonical leftHost left first 7 (by simp [outputs]))
        (canonical rightHost right second 7 (by simp [outputs])) (congrArg (fun value => value.2.2) same)

end Cryptopals.SEAVeluRowMeaning
