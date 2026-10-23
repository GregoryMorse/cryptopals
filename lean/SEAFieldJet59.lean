import SEAEtaRationalExpression59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Finite forward differentiation of the same guarded rational syntax.
The tangent is linear in the input directions. It can itself be compiled
as rational syntax without adding any nonzero-value guards to the source. -/
namespace Cryptopals.SEAFieldJet59

open SEAEtaRationalExpression59

@[ext] structure Jet (T : Type*) where
  value : T
  tangent : T

variable {R F K : Type*} [CommRing R] [Field F] [Field K]

def add (a b : Jet F) : Jet F := ⟨a.value+b.value,a.tangent+b.tangent⟩
def mul (a b : Jet F) : Jet F := ⟨a.value*b.value,a.tangent*b.value+a.value*b.tangent⟩
def neg (a : Jet F) : Jet F := ⟨-a.value,-a.tangent⟩
def inv (a : Jet F) : Jet F := ⟨a.value⁻¹,-a.tangent/a.value^2⟩

def evaluate (f : R →+* F) (direction : R → F) : Expression R → Jet F
  | .atom a => ⟨f a,direction a⟩
  | .add a b => add (evaluate f direction a) (evaluate f direction b)
  | .mul a b => mul (evaluate f direction a) (evaluate f direction b)
  | .neg a => neg (evaluate f direction a)
  | .inv a => inv (evaluate f direction a)

theorem evaluate_value (f : R →+* F) (direction : R → F) (e : Expression R) :
    (evaluate f direction e).value=value f e := by
  induction e with
  | atom a => rfl
  | add a b ha hb => simp only [evaluate,add,value,ha,hb]
  | mul a b ha hb => simp only [evaluate,mul,value,ha,hb]
  | neg a ha => simp only [evaluate,neg,value,ha]
  | inv a ha => simp only [evaluate,inv,value,ha]

theorem evaluate_tangent_linear (f : R →+* F) (left right direction : R → F) (a b : F)
    (linear : ∀ r, direction r=a*left r+b*right r) (e : Expression R) :
    (evaluate f direction e).tangent=
      a*(evaluate f left e).tangent+b*(evaluate f right e).tangent := by
  induction e with
  | atom r => exact linear r
  | add x y hx hy => simp only [evaluate,add,hx,hy]; ring
  | mul x y hx hy => simp only [evaluate,mul,evaluate_value,hx,hy]; ring
  | neg x hx => simp only [evaluate,neg,hx]; ring
  | inv x hx => simp only [evaluate,inv,evaluate_value,hx]; ring

theorem evaluate_tangent_zero (f : R →+* F) (e : Expression R) :
    (evaluate f (fun _ => 0) e).tangent=0 := by
  have zero := evaluate_tangent_linear f (fun _ => 0) (fun _ => 0) (fun _ => 0) 0 0
    (fun _ => by ring) e
  simpa only [zero_mul,add_zero] using zero

def tangentExpression (direction : R → Expression R) : Expression R → Expression R
  | .atom a => direction a
  | .add a b => .add (tangentExpression direction a) (tangentExpression direction b)
  | .mul a b => .add (.mul (tangentExpression direction a) b) (.mul a (tangentExpression direction b))
  | .neg a => .neg (tangentExpression direction a)
  | .inv a => .neg (.mul (tangentExpression direction a) (.inv (.mul a a)))

theorem tangent_expression_value (f : R →+* F) (direction : R → Expression R) (e : Expression R) :
    value f (tangentExpression direction e)=
      (evaluate f (fun r => value f (direction r)) e).tangent := by
  induction e with
  | atom a => rfl
  | add a b ha hb => simp only [tangentExpression,value,evaluate,add,ha,hb]
  | mul a b ha hb => simp only [tangentExpression,value,evaluate,mul,evaluate_value,ha,hb]
  | neg a ha => simp only [tangentExpression,value,evaluate,neg,ha]
  | inv a ha =>
    simp only [tangentExpression,value,evaluate,inv,evaluate_value,ha,pow_two,div_eq_mul_inv]
    ring

theorem tangent_expression_good (f : R →+* F) (direction : R → Expression R)
    (directionsGood : ∀ r, Good f (direction r)) (e : Expression R) (sourceGood : Good f e) :
    Good f (tangentExpression direction e) := by
  induction e with
  | atom a => exact directionsGood a
  | add a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_add f a b).mp sourceGood
    exact (good_add f _ _).mpr ⟨ha aGood,hb bGood⟩
  | mul a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_mul f a b).mp sourceGood
    exact (good_add f _ _).mpr ⟨(good_mul f _ _).mpr ⟨ha aGood,bGood⟩,
      (good_mul f _ _).mpr ⟨aGood,hb bGood⟩⟩
  | neg a ha => exact (good_neg f _).mpr (ha ((good_neg f a).mp sourceGood))
  | inv a ha =>
    obtain ⟨aGood,nonzero⟩ := (inverse_guard_iff f a).mp sourceGood
    apply (good_neg f _).mpr
    apply (good_mul f _ _).mpr
    exact ⟨ha aGood,(inverse_guard_iff f (.mul a a)).mpr
      ⟨(good_mul f a a).mpr ⟨aGood,aGood⟩,by simpa only [value] using mul_ne_zero nonzero nonzero⟩⟩

def map (g : F →+* K) (a : Jet F) : Jet K := ⟨g a.value,g a.tangent⟩

theorem evaluate_map (f : R →+* F) (g : F →+* K) (direction : R → F) (e : Expression R) :
    evaluate (g.comp f) (fun r => g (direction r)) e=map g (evaluate f direction e) := by
  induction e with
  | atom a => rfl
  | add a b ha hb => rw [evaluate,ha,hb]; ext <;> simp [evaluate,add,map]
  | mul a b ha hb => rw [evaluate,ha,hb]; ext <;> simp [evaluate,mul,map]
  | neg a ha => rw [evaluate,ha]; ext <;> simp [evaluate,neg,map]
  | inv a ha => rw [evaluate,ha]; ext <;> simp [evaluate,inv,map]

end Cryptopals.SEAFieldJet59
