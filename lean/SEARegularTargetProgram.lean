import SEAProgramSemantics

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 2000000

/-! Literal regular eta target schedules. Difference is deliberately
recomputed inside Fourth. The preparation includes the q=0 guard and
the construction of -j before calling Fourth on value/tangent inputs.
The finish uses one standalone inverse, rather than division by q. -/
namespace Cryptopals.SEARegularTargetProgram

open SEAStateResult SEAProgramWork SEAProgramSemantics

abbrev PureArithmetic := SEAProgramSemantics.Arithmetic

structure Prepared (T : Type) where
  q : T
  j : T
  h : T
  gDot : T
  jDot : T

def Prepared.map {T U : Type} (f : T → U) (v : Prepared T) : Prepared U :=
  ⟨f v.q,f v.j,f v.h,f v.gDot,f v.jDot⟩

structure Target (T : Type) where
  a : T
  b : T
  sum : T

def Target.map {T U : Type} (f : T → U) (v : Target T) : Target U := ⟨f v.a,f v.b,f v.sum⟩

def difference {T : Type} (ops : PureArithmetic T) (s : Nat) (g j : T) : T :=
  let c := ops.constant; let mul := ops.binary .mul; let div := ops.binary .div
  let four := div j (ops.binary .sub j (c 1728))
  let dg := mul g (ops.binary (.partialDerivative 1 0) g j)
  let dj := mul j (ops.binary (.partialDerivative 0 1) g j)
  div (mul (mul (c (-12)) four) dj) (mul (mul (c (s : Int)) four) dg)

def fourth {T : Type} (ops : PureArithmetic T) (ell s : Nat) (g j : T) : T :=
  let c := ops.constant; let add := ops.binary .add; let sub := ops.binary .sub
  let mul := ops.binary .mul; let div := ops.binary .div; let neg := ops.unary .neg
  let power := fun x n => ops.unary (.power n) x
  let pd := fun x y dx dy => ops.binary (.partialDerivative dx dy) x y
  let four := div j (sub j (c 1728))
  let eg := pd g j 1 0; let ej := pd g j 0 1; let exy := pd g j 1 1
  let dg := mul g eg; let dj := mul j ej
  let h := difference ops s g j
  let gDot := mul (mul (div (c (-(s : Int))) (c 12)) h) g
  let jDot := neg j
  let dgDot := add (mul gDot eg) (mul g (add (mul gDot (pd g j 2 0)) (mul jDot exy)))
  let djDot := add (mul jDot ej) (mul j (add (mul jDot (pd g j 0 2)) (mul gDot exy)))
  let serre := mul (div (c (-12)) (c (s : Int))) (add
    (div (mul (add (div (neg four) (c 2)) (div (power four 2) (mul (c 3) (power four 2)))) dj) dg)
    (div (mul (div four four) (sub (mul djDot dg) (mul dj dgDot))) (power dg 2)))
  div (add (add four (power h 2)) (mul (c 12) serre)) (power (c (ell : Int)) 2)

def prepare {T : Type} (ops : PureArithmetic T) (s : Nat) (a b g : T) : Prepared T :=
  let c := ops.constant; let mul := ops.binary .mul; let div := ops.binary .div
  let power := fun x n => ops.unary (.power n) x
  let q := div (mul (c 2) a) (mul (c 3) b)
  let j := div (mul (c 6912) (power a 3))
    (ops.binary .add (mul (c 4) (power a 3)) (mul (c 27) (power b 2)))
  let h := difference ops s g j
  let gDot := mul (mul (div (c (-(s : Int))) (c 12)) h) g
  ⟨q,j,h,gDot,ops.unary .neg j⟩

def finishFormula {T : Type} (ops : PureArithmetic T) (ell : Nat) (q j h four fourDot : T) : Target T :=
  let c := ops.constant; let sub := ops.binary .sub; let mul := ops.binary .mul; let div := ops.binary .div
  let power := fun x n => ops.unary (.power n) x
  let t := div j (sub j (c 1728))
  let six := div (sub (mul (sub (sub (mul (c 3) t) (c 2)) h) four) (mul (c 3) fourDot)) (c (ell : Int))
  let qInv := ops.unary .inverse q
  ⟨mul (mul (mul (c (-3)) (power (c (ell : Int)) 4)) four) (power qInv 2),
    mul (mul (mul (c (-2)) (power (c (ell : Int)) 6)) six) (power qInv 3),
    mul (div (mul (c (-(ell : Int))) h) (c 2)) qInv⟩

def differenceCode (_ell s : Nat) : List Instruction := [
  .constant (1728), -- register 2
  .binary .sub 1 2, -- register 3
  .binary .div 1 3, -- register 4
  .binary (.partialDerivative 1 0) 0 1, -- register 5
  .binary .mul 0 5, -- register 6
  .binary (.partialDerivative 0 1) 0 1, -- register 7
  .binary .mul 1 7, -- register 8
  .constant ((-12)), -- register 9
  .binary .mul 9 4, -- register 10
  .binary .mul 10 8, -- register 11
  .constant ((s : Int)), -- register 12
  .binary .mul 12 4, -- register 13
  .binary .mul 13 6, -- register 14
  .binary .div 11 14, -- register 15
]

def fourthCode (ell s : Nat) : List Instruction := [
  .constant (1728), -- register 2
  .binary .sub 1 2, -- register 3
  .binary .div 1 3, -- register 4
  .binary (.partialDerivative 1 0) 0 1, -- register 5
  .binary (.partialDerivative 0 1) 0 1, -- register 6
  .binary (.partialDerivative 1 1) 0 1, -- register 7
  .binary .mul 0 5, -- register 8
  .binary .mul 1 6, -- register 9
  .constant (1728), -- register 10
  .binary .sub 1 10, -- register 11
  .binary .div 1 11, -- register 12
  .binary (.partialDerivative 1 0) 0 1, -- register 13
  .binary .mul 0 13, -- register 14
  .binary (.partialDerivative 0 1) 0 1, -- register 15
  .binary .mul 1 15, -- register 16
  .constant ((-12)), -- register 17
  .binary .mul 17 12, -- register 18
  .binary .mul 18 16, -- register 19
  .constant ((s : Int)), -- register 20
  .binary .mul 20 12, -- register 21
  .binary .mul 21 14, -- register 22
  .binary .div 19 22, -- register 23
  .constant ((-(s : Int))), -- register 24
  .constant (12), -- register 25
  .binary .div 24 25, -- register 26
  .binary .mul 26 23, -- register 27
  .binary .mul 27 0, -- register 28
  .unary .neg 1, -- register 29
  .binary .mul 28 5, -- register 30
  .binary (.partialDerivative 2 0) 0 1, -- register 31
  .binary .mul 28 31, -- register 32
  .binary .mul 29 7, -- register 33
  .binary .add 32 33, -- register 34
  .binary .mul 0 34, -- register 35
  .binary .add 30 35, -- register 36
  .binary .mul 29 6, -- register 37
  .binary (.partialDerivative 0 2) 0 1, -- register 38
  .binary .mul 29 38, -- register 39
  .binary .mul 28 7, -- register 40
  .binary .add 39 40, -- register 41
  .binary .mul 1 41, -- register 42
  .binary .add 37 42, -- register 43
  .constant ((-12)), -- register 44
  .constant ((s : Int)), -- register 45
  .binary .div 44 45, -- register 46
  .unary .neg 4, -- register 47
  .constant (2), -- register 48
  .binary .div 47 48, -- register 49
  .unary (.power 2) 4, -- register 50
  .constant (3), -- register 51
  .unary (.power 2) 4, -- register 52
  .binary .mul 51 52, -- register 53
  .binary .div 50 53, -- register 54
  .binary .add 49 54, -- register 55
  .binary .mul 55 9, -- register 56
  .binary .div 56 8, -- register 57
  .binary .div 4 4, -- register 58
  .binary .mul 43 8, -- register 59
  .binary .mul 9 36, -- register 60
  .binary .sub 59 60, -- register 61
  .binary .mul 58 61, -- register 62
  .unary (.power 2) 8, -- register 63
  .binary .div 62 63, -- register 64
  .binary .add 57 64, -- register 65
  .binary .mul 46 65, -- register 66
  .unary (.power 2) 23, -- register 67
  .binary .add 4 67, -- register 68
  .constant (12), -- register 69
  .binary .mul 69 66, -- register 70
  .binary .add 68 70, -- register 71
  .constant ((ell : Int)), -- register 72
  .unary (.power 2) 72, -- register 73
  .binary .div 71 73, -- register 74
]

def prepareCode (_ell s : Nat) : List Instruction := [
  .constant (2), -- register 3
  .binary .mul 3 0, -- register 4
  .constant (3), -- register 5
  .binary .mul 5 1, -- register 6
  .binary .div 4 6, -- register 7
  .unary .guard 7, -- register 8
  .constant (6912), -- register 9
  .unary (.power 3) 0, -- register 10
  .binary .mul 9 10, -- register 11
  .constant (4), -- register 12
  .unary (.power 3) 0, -- register 13
  .binary .mul 12 13, -- register 14
  .constant (27), -- register 15
  .unary (.power 2) 1, -- register 16
  .binary .mul 15 16, -- register 17
  .binary .add 14 17, -- register 18
  .binary .div 11 18, -- register 19
  .constant (1728), -- register 20
  .binary .sub 19 20, -- register 21
  .binary .div 19 21, -- register 22
  .binary (.partialDerivative 1 0) 2 19, -- register 23
  .binary .mul 2 23, -- register 24
  .binary (.partialDerivative 0 1) 2 19, -- register 25
  .binary .mul 19 25, -- register 26
  .constant ((-12)), -- register 27
  .binary .mul 27 22, -- register 28
  .binary .mul 28 26, -- register 29
  .constant ((s : Int)), -- register 30
  .binary .mul 30 22, -- register 31
  .binary .mul 31 24, -- register 32
  .binary .div 29 32, -- register 33
  .constant ((-(s : Int))), -- register 34
  .constant (12), -- register 35
  .binary .div 34 35, -- register 36
  .binary .mul 36 33, -- register 37
  .binary .mul 37 2, -- register 38
  .unary .neg 19, -- register 39
]

def finishCode (ell _s : Nat) : List Instruction := [
  .constant (1728), -- register 5
  .binary .sub 1 5, -- register 6
  .binary .div 1 6, -- register 7
  .constant (3), -- register 8
  .binary .mul 8 7, -- register 9
  .constant (2), -- register 10
  .binary .sub 9 10, -- register 11
  .binary .sub 11 2, -- register 12
  .binary .mul 12 3, -- register 13
  .constant (3), -- register 14
  .binary .mul 14 4, -- register 15
  .binary .sub 13 15, -- register 16
  .constant ((ell : Int)), -- register 17
  .binary .div 16 17, -- register 18
  .unary .inverse 0, -- register 19
  .constant ((-3)), -- register 20
  .constant ((ell : Int)), -- register 21
  .unary (.power 4) 21, -- register 22
  .binary .mul 20 22, -- register 23
  .binary .mul 23 3, -- register 24
  .unary (.power 2) 19, -- register 25
  .binary .mul 24 25, -- register 26
  .constant ((-2)), -- register 27
  .constant ((ell : Int)), -- register 28
  .unary (.power 6) 28, -- register 29
  .binary .mul 27 29, -- register 30
  .binary .mul 30 18, -- register 31
  .unary (.power 3) 19, -- register 32
  .binary .mul 31 32, -- register 33
  .constant ((-(ell : Int))), -- register 34
  .binary .mul 34 2, -- register 35
  .constant (2), -- register 36
  .binary .div 35 36, -- register 37
  .binary .mul 37 19, -- register 38
]


def pairInput {T : Type} (g j : T) : Environment T := fun i => if i=0 then g else j
def tripleInput {T : Type} (a b g : T) : Environment T := fun i => if i=0 then a else if i=1 then b else g
def finishInput {T : Type} (q j h four fourDot : T) : Environment T := fun i =>
  match i with | 0 => q | 1 => j | 2 => h | 3 => four | _ => fourDot

def prepared {T : Type} (env : Environment T) : Prepared T := ⟨env 7,env 19,env 33,env 38,env 39⟩
def target {T : Type} (env : Environment T) : Target T := ⟨env 26,env 33,env 38⟩

def select {T S : Type} (ops : SEAProgramWork.Arithmetic T S) (code : List Instruction)
    (next : Nat) (env : Environment T) (output : Nat) : Action T S :=
  bind (run ops code next env) fun result => pure (result output)

theorem select_bounded {T S : Type} (ops : SEAProgramWork.Arithmetic T S) (prices : Prices) (safe : SEAProgramWork.Safe ops prices)
    (code : List Instruction) (next : Nat) (env : Environment T) (output : Nat) :
    Bounded (fun _ => True) (fun _ => True) (budget prices code+1) (select ops code next env output) := by
  have body := bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ 0 _ _
    (run_bounded ops prices safe code next env) (fun result _ => pure_bounded _ _ (result output) True.intro)
  simpa only [select,Nat.add_zero] using body

theorem select_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S) (pureOps : PureArithmetic D)
    (decode : T → D) (meaning : SEAProgramSemantics.Meaning ops pureOps decode)
    (code : List Instruction) (next : Nat) (env : Environment T) (output : Nat) (state : S) (answer : T)
    (returned : (select ops code next env output state).value=some answer) :
    decode answer=evaluate pureOps code next (fun i => decode (env i)) output := by
  obtain ⟨result,bodyReturned,done⟩ := returned_bind _ _ state answer returned
  have equal : result output=answer := Option.some.inj done
  have body := run_decodes ops pureOps decode meaning code next env result state bodyReturned
  rw [← equal]
  exact congrFun body output

theorem source_counts (ell s : Nat) :
    (differenceCode ell s).length=14 ∧ (fourthCode ell s).length=73 ∧
      (prepareCode ell s).length=37 ∧ (finishCode ell s).length=34 := ⟨rfl,rfl,rfl,rfl⟩

theorem difference_scoped (ell s : Nat) : Scoped 2 (differenceCode ell s) := by simp [differenceCode,Scoped,references]
theorem fourth_scoped (ell s : Nat) : Scoped 2 (fourthCode ell s) := by simp [fourthCode,Scoped,references]
theorem prepare_scoped (ell s : Nat) : Scoped 3 (prepareCode ell s) := by simp [prepareCode,Scoped,references]
theorem finish_scoped (ell s : Nat) : Scoped 5 (finishCode ell s) := by simp [finishCode,Scoped,references]

theorem difference_formula {T : Type} (ops : PureArithmetic T) (ell s : Nat) (g j : T) :
    evaluate ops (differenceCode ell s) 2 (pairInput g j) 15=difference ops s g j := by rfl
theorem fourth_formula {T : Type} (ops : PureArithmetic T) (ell s : Nat) (g j : T) :
    evaluate ops (fourthCode ell s) 2 (pairInput g j) 74=fourth ops ell s g j := by rfl
theorem prepare_formula {T : Type} (ops : PureArithmetic T) (ell s : Nat) (a b g : T) :
    prepared (evaluate ops (prepareCode ell s) 3 (tripleInput a b g))=prepare ops s a b g := by rfl
theorem finish_formula {T : Type} (ops : PureArithmetic T) (ell s : Nat) (q j h four fourDot : T) :
    target (evaluate ops (finishCode ell s) 5 (finishInput q j h four fourDot))=finishFormula ops ell q j h four fourDot := by rfl

def differenceOutput : Nat := 15
def fourthOutput : Nat := 74

theorem pair_input_map {T U : Type} (f : T → U) (g j : T) :
    (fun i => f (pairInput g j i))=pairInput (f g) (f j) := by
  funext i
  unfold pairInput
  split <;> rfl

theorem triple_input_map {T U : Type} (f : T → U) (a b g : T) :
    (fun i => f (tripleInput a b g i))=tripleInput (f a) (f b) (f g) := by
  funext i
  unfold tripleInput
  split <;> (try split) <;> rfl

theorem finish_input_map {T U : Type} (f : T → U) (q j h four fourDot : T) :
    (fun i => f (finishInput q j h four fourDot i))=finishInput (f q) (f j) (f h) (f four) (f fourDot) := by
  funext i
  unfold finishInput
  split <;> rfl

theorem prepared_map {T U : Type} (f : T → U) (env : Environment T) :
    (prepared env).map f=prepared (fun i => f (env i)) := rfl

theorem target_map {T U : Type} (f : T → U) (env : Environment T) :
    (target env).map f=target (fun i => f (env i)) := rfl

end Cryptopals.SEARegularTargetProgram
